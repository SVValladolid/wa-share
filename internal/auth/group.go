package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// GroupMembershipSource returns the email addresses of the members of a
// Google Workspace group. Implementations must include members of nested
// groups and must return an error rather than an incomplete list.
type GroupMembershipSource interface {
	ListGroupMemberEmails(ctx context.Context, group string) ([]string, error)
}

// FreshAuthorizer is implemented by authorizers that can bypass their cache
// for security-sensitive checks such as a new WebSocket or active-session
// revalidation.
type FreshAuthorizer interface {
	AuthorizeFresh(ctx context.Context, identity Identity) (bool, error)
}

type GroupAuthorizerConfig struct {
	Groups   []string
	CacheTTL time.Duration
	// Now defaults to time.Now. It is injectable so tests can control TTL
	// expiry without sleeping.
	Now func() time.Time
}

type GroupAuthorizer struct {
	source   GroupMembershipSource
	groups   []string
	cacheTTL time.Duration
	now      func() time.Time

	mu    sync.Mutex
	cache map[string]groupCacheEntry
}

type groupCacheEntry struct {
	members map[string]struct{}
	expires time.Time
}

// NewGroupAuthorizer builds an allowlist authorizer backed by groups queried
// through source. Membership results are cached per group for CacheTTL, but a
// cache entry is never valid at or beyond its expiry. Lookup errors are
// returned to the caller, which must treat them as a denial.
func NewGroupAuthorizer(source GroupMembershipSource, cfg GroupAuthorizerConfig) (*GroupAuthorizer, error) {
	if source == nil {
		return nil, errors.New("group membership source is required")
	}
	if cfg.CacheTTL <= 0 {
		return nil, errors.New("group cache TTL must be greater than zero")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	var groups []string
	seen := make(map[string]struct{})
	for _, raw := range cfg.Groups {
		group := strings.ToLower(strings.TrimSpace(raw))
		if group == "" {
			return nil, errors.New("group address must not be empty")
		}
		if _, ok := seen[group]; ok {
			continue
		}
		seen[group] = struct{}{}
		groups = append(groups, group)
	}
	if len(groups) == 0 {
		return nil, errors.New("at least one allowed group is required")
	}
	return &GroupAuthorizer{
		source:   source,
		groups:   groups,
		cacheTTL: cfg.CacheTTL,
		now:      cfg.Now,
		cache:    make(map[string]groupCacheEntry),
	}, nil
}

func (a *GroupAuthorizer) Authorize(ctx context.Context, identity Identity) (bool, error) {
	return a.authorize(ctx, identity, false)
}

func (a *GroupAuthorizer) AuthorizeFresh(ctx context.Context, identity Identity) (bool, error) {
	return a.authorize(ctx, identity, true)
}

func (a *GroupAuthorizer) authorize(ctx context.Context, identity Identity, fresh bool) (bool, error) {
	email := strings.ToLower(strings.TrimSpace(identity.Email))
	if email == "" {
		return false, errors.New("identity has no email address")
	}
	for _, group := range a.groups {
		members, err := a.members(ctx, group, fresh)
		if err != nil {
			return false, fmt.Errorf("list members of allowed group %q: %w", group, err)
		}
		if _, ok := members[email]; ok {
			return true, nil
		}
	}
	return false, nil
}

func (a *GroupAuthorizer) members(ctx context.Context, group string, fresh bool) (map[string]struct{}, error) {
	if !fresh {
		a.mu.Lock()
		entry, ok := a.cache[group]
		a.mu.Unlock()
		if ok && a.now().Before(entry.expires) {
			return entry.members, nil
		}
	}

	emails, err := a.source.ListGroupMemberEmails(ctx, group)
	if err != nil {
		// Do not let a previous allow survive a failed refresh. The next
		// request must ask the directory again and fail closed if it is still
		// unavailable.
		a.mu.Lock()
		delete(a.cache, group)
		a.mu.Unlock()
		return nil, err
	}

	members := make(map[string]struct{}, len(emails))
	for _, raw := range emails {
		email := strings.ToLower(strings.TrimSpace(raw))
		if email != "" {
			members[email] = struct{}{}
		}
	}

	a.mu.Lock()
	a.cache[group] = groupCacheEntry{
		members: members,
		expires: a.now().Add(a.cacheTTL),
	}
	a.mu.Unlock()
	return members, nil
}
