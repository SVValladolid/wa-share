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
)

// GroupReadOnlyScope allows reading group membership only. It must be granted
// to the service account through domain-wide delegation in the Admin console.
const GroupReadOnlyScope = admin.AdminDirectoryGroupReadonlyScope

// Directory checks Google Workspace group membership as a service account with
// domain-wide delegation impersonating a Workspace user.
type Directory struct {
	service *admin.Service
}

// NewDirectory creates a Directory client. The credentials file must be a
// service-account JSON key with domain-wide delegation for GroupReadOnlyScope.
// The adminSubject is the Workspace user the service account impersonates; a
// dedicated user with the prebuilt Groups Reader admin role is recommended.
func NewDirectory(ctx context.Context, credentialsFile, adminSubject string) (*Directory, error) {
	if strings.TrimSpace(credentialsFile) == "" {
		return nil, errors.New("google service account credentials file is required")
	}
	adminSubject = strings.TrimSpace(adminSubject)
	if adminSubject == "" {
		return nil, errors.New("google admin subject is required")
	}

	credentials, err := os.ReadFile(credentialsFile)
	if err != nil {
		return nil, fmt.Errorf("read Google service account credentials file %q: %w", credentialsFile, err)
	}
	jwtConfig, err := google.JWTConfigFromJSON(credentials, GroupReadOnlyScope)
	if err != nil {
		return nil, fmt.Errorf("parse Google service account credentials file %q: %w", credentialsFile, err)
	}
	// Domain-wide delegation: sign the JWT for the impersonated Workspace user.
	jwtConfig.Subject = adminSubject

	// The token source and API client both use this context's HTTP client, so
	// token refreshes and directory requests share the same timeout.
	httpClient := &http.Client{Timeout: requestTimeout}
	requestCtx := context.WithValue(ctx, oauth2.HTTPClient, httpClient)
	service, err := admin.NewService(requestCtx, option.WithHTTPClient(jwtConfig.Client(requestCtx)))
	if err != nil {
		return nil, fmt.Errorf("create Google Admin SDK client: %w", err)
	}
	return &Directory{service: service}, nil
}

// IsGroupMember reports whether email is a member of group. The Admin SDK
// members.hasMember endpoint resolves direct and same-domain nested
// membership. It rejects cross-domain nested membership with an Invalid input
// error; such an error is returned and the caller must fail closed. Cloud
// Identity's checkTransitiveMembership is deliberately not used because it is
// restricted by Workspace/Cloud Identity edition.
func (d *Directory) IsGroupMember(ctx context.Context, group, email string) (bool, error) {
	if d == nil || d.service == nil || d.service.Members == nil {
		return false, errors.New("google Admin SDK client is not configured")
	}
	group = strings.TrimSpace(group)
	if group == "" {
		return false, errors.New("group address is required")
	}
	email = strings.TrimSpace(email)
	if email == "" {
		return false, errors.New("member email is required")
	}

	response, err := d.service.Members.HasMember(group, email).Context(ctx).Do()
	if err != nil {
		return false, fmt.Errorf("check membership of %q in group %q: %w", email, group, err)
	}
	if response == nil {
		return false, errors.New("check membership: empty Admin SDK response")
	}
	return response.IsMember, nil
}
