package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const defaultSourceCallTimeout = 15 * time.Second

// GroupMembershipSource returns the email addresses of the members of a
// Google Workspace group. Implementations must include members of nested
// groups and must return an error rather than an incomplete list.
type GroupMembershipSource interface {
	ListGroupMemberEmails(ctx context.Context, group string) ([]string, error)
}

type GroupAuthorizerConfig struct {
	Groups   []string
	CacheTTL time.Duration
	// SourceTimeout bounds one membership lookup. It defaults to 15s when
	// zero. The lookup is abandoned on timeout and the check fails closed.
	SourceTimeout time.Duration
	// Now defaults to time.Now. It is injectable so tests can control TTL
	// expiry without sleeping.
	Now func() time.Time
}

type GroupAuthorizer struct {
	source        GroupMembershipSource
	groups        []string
	cacheTTL      time.Duration
	sourceTimeout time.Duration
	now           func() time.Time

	mu          sync.Mutex
	cache       map[string]groupCacheEntry
	generations map[string]uint64
}

type groupCacheEntry struct {
	members map[string]struct{}
	expires time.Time
}

type groupResult struct {
	group   string
	members map[string]struct{}
	err     error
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
	if cfg.SourceTimeout < 0 {
		return nil, errors.New("group source timeout must not be negative")
	}
	if cfg.SourceTimeout == 0 {
		cfg.SourceTimeout = defaultSourceCallTimeout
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
		source:        source,
		groups:        groups,
		cacheTTL:      cfg.CacheTTL,
		sourceTimeout: cfg.SourceTimeout,
		now:           cfg.Now,
		cache:         make(map[string]groupCacheEntry),
		generations:   make(map[string]uint64),
	}, nil
}

// Authorize uses the cached per-group membership snapshot. A cached decision
// can therefore be used for up to CacheTTL; HTTP requests are bounded by that
// revocation window.
func (a *GroupAuthorizer) Authorize(ctx context.Context, identity Identity) (bool, error) {
	return a.authorize(ctx, identity, false)
}

// AuthorizeFresh bypasses the cache and checks current membership. It is
// required for new WebSocket connections. Each group lookup is bounded by
// SourceTimeout and fail-closed.
func (a *GroupAuthorizer) AuthorizeFresh(ctx context.Context, identity Identity) (bool, error) {
	return a.authorize(ctx, identity, true)
}

// AuthorizeFreshBatch fetches each configured group once, then evaluates every
// identity against that snapshot. Lookup errors for one group do not stop the
// other groups: a membership confirmation from any group grants access, and an
// error is returned only when no group confirms membership and at least one
// lookup failed. The returned slice is aligned with identities.
func (a *GroupAuthorizer) AuthorizeFreshBatch(ctx context.Context, identities []Identity) []FreshDecision {
	decisions := make([]FreshDecision, len(identities))
	if len(identities) == 0 {
		return decisions
	}

	results := make([]groupResult, 0, len(a.groups))
	for _, group := range a.groups {
		if err := ctx.Err(); err != nil {
			results = append(results, groupResult{group: group, err: err})
			continue
		}
		members, err := a.fetchMembers(ctx, group)
		results = append(results, groupResult{group: group, members: members, err: err})
	}

	for i, identity := range identities {
		email := normalizeIdentityEmail(identity)
		if email == "" {
			decisions[i] = FreshDecision{Err: errors.New("identity has no email address")}
			continue
		}
		var lookupErrors []error
		confirmed := false
		for _, result := range results {
			if result.err != nil {
				lookupErrors = append(lookupErrors, fmt.Errorf("list members of allowed group %q: %w", result.group, result.err))
				continue
			}
			if _, ok := result.members[email]; ok {
				confirmed = true
				break
			}
		}
		if confirmed {
			decisions[i] = FreshDecision{Allowed: true}
			continue
		}
		if err := ctx.Err(); err != nil {
			lookupErrors = append(lookupErrors, err)
		}
		if len(lookupErrors) > 0 {
			decisions[i] = FreshDecision{Err: errors.Join(lookupErrors...)}
			continue
		}
		decisions[i] = FreshDecision{}
	}
	return decisions
}

func (a *GroupAuthorizer) authorize(ctx context.Context, identity Identity, fresh bool) (bool, error) {
	email := normalizeIdentityEmail(identity)
	if email == "" {
		return false, errors.New("identity has no email address")
	}

	var lookupErrors []error
	for _, group := range a.groups {
		if err := ctx.Err(); err != nil {
			return false, errors.Join(append(lookupErrors, err)...)
		}
		members, err := a.members(ctx, group, fresh)
		if err != nil {
			// Continue so a later allowed group can still establish access.
			// The failed lookup is only reported if no group confirms
			// membership.
			lookupErrors = append(lookupErrors, fmt.Errorf("list members of allowed group %q: %w", group, err))
			continue
		}
		if _, ok := members[email]; ok {
			return true, nil
		}
	}
	if len(lookupErrors) > 0 {
		return false, errors.Join(lookupErrors...)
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
	return a.fetchMembers(ctx, group)
}

// fetchMembers performs one source lookup and stores it only if no newer
// lookup for the same group has started. The generation guard prevents a slow,
// older response from overwriting a newer membership snapshot.
func (a *GroupAuthorizer) fetchMembers(ctx context.Context, group string) (map[string]struct{}, error) {
	generation := a.nextGeneration(group)
	emails, err := a.callSource(ctx, group)
	if err != nil {
		a.invalidateIfLatest(group, generation)
		return nil, err
	}

	members := make(map[string]struct{}, len(emails))
	for _, raw := range emails {
		email := strings.ToLower(strings.TrimSpace(raw))
		if email != "" {
			members[email] = struct{}{}
		}
	}
	a.storeIfLatest(group, generation, members)
	return members, nil
}

// callSource bounds the source lookup with SourceTimeout. The source call runs
// in its own goroutine so a source that ignores context cancellation cannot
// wedge a revalidation cycle: the caller abandons it and fails closed. A
// well-behaved source, including the Google Admin SDK client, also observes
// cancellation and exits.
func (a *GroupAuthorizer) callSource(ctx context.Context, group string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	callCtx, cancel := context.WithTimeout(ctx, a.sourceTimeout)
	defer cancel()

	type result struct {
		emails []string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		emails, err := a.source.ListGroupMemberEmails(callCtx, group)
		done <- result{emails: emails, err: err}
	}()

	select {
	case result := <-done:
		if result.err != nil {
			return nil, result.err
		}
		if err := callCtx.Err(); err != nil {
			return nil, err
		}
		return result.emails, nil
	case <-callCtx.Done():
		return nil, callCtx.Err()
	}
}

func (a *GroupAuthorizer) nextGeneration(group string) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.generations[group]++
	return a.generations[group]
}

func (a *GroupAuthorizer) storeIfLatest(group string, generation uint64, members map[string]struct{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.generations[group] != generation {
		return
	}
	a.cache[group] = groupCacheEntry{
		members: members,
		expires: a.now().Add(a.cacheTTL),
	}
}

func (a *GroupAuthorizer) invalidateIfLatest(group string, generation uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.generations[group] == generation {
		delete(a.cache, group)
	}
}

func normalizeIdentityEmail(identity Identity) string {
	return strings.ToLower(strings.TrimSpace(identity.Email))
}
