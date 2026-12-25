// Package googleadmin implements Google Workspace group membership lookup
// through the Admin SDK Directory API.
package googleadmin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	admin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/option"
)

const (
	// requestTimeout bounds both the OAuth token request and each Admin API
	// request. The revalidation cycle and per-call timeouts provide additional
	// bounds above this client.
	requestTimeout = 15 * time.Second
	// maxMemberPages bounds a group listing so a broken pagination response
	// cannot keep the gateway calling the API forever.
	maxMemberPages = 1000
)

// GroupReadOnlyScope allows reading group membership only. It must be granted
// to the service account through domain-wide delegation in the Admin console.
const GroupReadOnlyScope = admin.AdminDirectoryGroupReadonlyScope

// Directory reads Google Workspace group membership as a service account with
// domain-wide delegation impersonating a Workspace admin.
type Directory struct {
	service *admin.Service
	// maxPages is overridable in tests; zero uses maxMemberPages.
	maxPages int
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

	// The token source and API client both use this context's HTTP client, so
	// token refreshes and directory requests share the same timeout.
	httpClient := &http.Client{Timeout: requestTimeout}
	requestCtx := context.WithValue(ctx, oauth2.HTTPClient, httpClient)
	service, err := admin.NewService(requestCtx, option.WithHTTPClient(jwtConfig.Client(requestCtx)))
	if err != nil {
		return nil, fmt.Errorf("create Google Admin SDK client: %w", err)
	}
	return &Directory{service: service, maxPages: maxMemberPages}, nil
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
	maxPages := d.maxPages
	if maxPages <= 0 {
		maxPages = maxMemberPages
	}
	pageToken := ""
	visitedTokens := map[string]struct{}{"": {}}
	pages := 0
	for {
		pages++
		if pages > maxPages {
			return nil, fmt.Errorf("list members of group %q: exceeded %d pages", group, maxPages)
		}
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
			if member == nil {
				continue
			}
			// A nested group or other non-user entry can appear in the result.
			// Only an exact USER entry can match an authenticated identity.
			if member.Type != "USER" {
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
		if _, seen := visitedTokens[response.NextPageToken]; seen {
			return nil, fmt.Errorf("list members of group %q: repeated page token", group)
		}
		visitedTokens[response.NextPageToken] = struct{}{}
		pageToken = response.NextPageToken
	}
	return emails, nil
}
