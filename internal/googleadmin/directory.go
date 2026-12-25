// Package googleadmin implements Google Workspace group membership lookup
// through the Admin SDK Directory API.
package googleadmin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/oauth2/google"
	admin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/option"
)

// GroupReadOnlyScope allows reading group membership only. It must be granted
// to the service account through domain-wide delegation in the Admin console.
const GroupReadOnlyScope = admin.AdminDirectoryGroupReadonlyScope

// Directory reads Google Workspace group membership as a service account with
// domain-wide delegation impersonating a Workspace admin.
type Directory struct {
	service *admin.Service
}

// NewDirectory creates a Directory client. The credentials file must be a
// service-account JSON key with domain-wide delegation for GroupReadOnlyScope.
// The adminSubject is the Workspace admin user the service account
// impersonates.
func NewDirectory(ctx context.Context, credentialsFile, adminSubject string) (*Directory, error) {
	if strings.TrimSpace(credentialsFile) == "" {
		return nil, errors.New("Google service account credentials file is required")
	}
	adminSubject = strings.TrimSpace(adminSubject)
	if adminSubject == "" {
		return nil, errors.New("Google admin subject is required")
	}

	credentials, err := os.ReadFile(credentialsFile)
	if err != nil {
		return nil, fmt.Errorf("read Google service account credentials file %q: %w", credentialsFile, err)
	}
	jwtConfig, err := google.JWTConfigFromJSON(credentials, GroupReadOnlyScope)
	if err != nil {
		return nil, fmt.Errorf("parse Google service account credentials file %q: %w", credentialsFile, err)
	}
	// Domain-wide delegation: sign the JWT for the impersonated Workspace admin.
	jwtConfig.Subject = adminSubject

	service, err := admin.NewService(ctx, option.WithHTTPClient(jwtConfig.Client(ctx)))
	if err != nil {
		return nil, fmt.Errorf("create Google Admin SDK client: %w", err)
	}
	return &Directory{service: service}, nil
}

// ListGroupMemberEmails returns the user email addresses in group, including
// users who are indirect members through nested groups. It asks the Admin SDK
// for derived membership and follows every page. Cloud Identity's
// checkTransitiveMembership is deliberately not used because it is restricted
// by Workspace/Cloud Identity edition.
func (d *Directory) ListGroupMemberEmails(ctx context.Context, group string) ([]string, error) {
	if d == nil || d.service == nil {
		return nil, errors.New("Google Admin SDK client is not configured")
	}
	group = strings.TrimSpace(group)
	if group == "" {
		return nil, errors.New("group address is required")
	}

	var emails []string
	pageToken := ""
	for {
		call := d.service.Members.List(group).
			IncludeDerivedMembership(true).
			Context(ctx)
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		response, err := call.Do()
		if err != nil {
			return nil, fmt.Errorf("list members of group %q: %w", group, err)
		}
		for _, member := range response.Members {
			// A nested group entry can appear in the result. Only user entries
			// can match an authenticated identity.
			if member.Type != "" && !strings.EqualFold(member.Type, "USER") {
				continue
			}
			email := strings.TrimSpace(member.Email)
			if email != "" {
				emails = append(emails, email)
			}
		}
		if response.NextPageToken == "" {
			break
		}
		if response.NextPageToken == pageToken {
			return nil, errors.New("Google Admin SDK returned the same page token twice")
		}
		pageToken = response.NextPageToken
	}
	return emails, nil
}
