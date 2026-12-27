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

// GroupMembershipSource reports whether one email address belongs to a group.
// Implementations must include direct and same-domain nested membership and
// must return an error rather than an incomplete or guessed result. The Google
// Admin SDK members.hasMember endpoint does not support cross-domain nested
// membership; implementations must report that lookup as an error so the
// decision fails closed.
type GroupMembershipSource interface {
	IsGroupMember(ctx context.Context, group, email string) (bool, error)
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
	cache       map[groupEmail]groupCacheEntry
	generations map[groupEmail]uint64
}

type groupEmail struct {
	group string
	email string
}

type groupCacheEntry struct {
	member  bool
	expires time.Time
}

// NewGroupAuthorizer builds an allowlist authorizer backed by per-user group
// membership checks through source. Membership decisions are cached per
// (group, email) for CacheTTL, but a cache entry is never valid at or beyond
// its expiry. Lookup errors are returned to the caller, which must treat them
// as a denial.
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
		cache:         make(map[groupEmail]groupCacheEntry),
		generations:   make(map[groupEmail]uint64),
	}, nil
}

// Authorize uses the cached per-(group, email) membership decisions. A cached
// decision can therefore be used for up to CacheTTL; HTTP requests are bounded
// by that revocation window.
func (a *GroupAuthorizer) Authorize(ctx context.Context, identity Identity) (bool, error) {
	return a.authorize(ctx, identity, false)
}

// AuthorizeFresh bypasses the cache and checks current membership. It is
// required for new WebSocket connections and active-bridge revalidation. Each
// lookup is bounded by SourceTimeout and fails closed.
func (a *GroupAuthorizer) AuthorizeFresh(ctx context.Context, identity Identity) (bool, error) {
	return a.authorize(ctx, identity, true)
}

// AuthorizeFreshBatch performs a fresh membership check for every identity
// without using cached decisions. Each identity is evaluated independently:
// every allowed group is checked until one confirms membership, and a lookup
// error for one group does not stop the other groups or other identities. An
// error is returned for an identity only when no group confirms membership and
// at least one lookup failed. The returned slice is aligned with identities.
func (a *GroupAuthorizer) AuthorizeFreshBatch(ctx context.Context, identities []Identity) []FreshDecision {
	decisions := make([]FreshDecision, len(identities))
	for i, identity := range identities {
		allowed, err := a.authorize(ctx, identity, true)
		decisions[i] = FreshDecision{Allowed: allowed, Err: err}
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
		member, err := a.isMember(ctx, group, email, fresh)
		if err != nil {
			// Continue so a later allowed group can still establish access.
			// The failed lookup is only reported if no group confirms
			// membership.
			lookupErrors = append(lookupErrors, fmt.Errorf("check membership in allowed group %q: %w", group, err))
			continue
		}
		if member {
			return true, nil
		}
	}
	if err := ctx.Err(); err != nil {
		lookupErrors = append(lookupErrors, err)
	}
	if len(lookupErrors) > 0 {
		return false, errors.Join(lookupErrors...)
	}
	return false, nil
}

func (a *GroupAuthorizer) isMember(ctx context.Context, group, email string, fresh bool) (bool, error) {
	key := groupEmail{group: group, email: email}
	if !fresh {
		a.mu.Lock()
		entry, ok := a.cache[key]
		a.mu.Unlock()
		if ok && a.now().Before(entry.expires) {
			return entry.member, nil
		}
	}
	return a.fetchMember(ctx, key)
}

// fetchMember performs one source lookup and stores the decision only if no
// newer lookup for the same (group, email) has started. The generation guard
// prevents a slow, older response or failure from overwriting or removing a
// newer decision.
func (a *GroupAuthorizer) fetchMember(ctx context.Context, key groupEmail) (bool, error) {
	generation := a.nextGeneration(key)
	member, err := a.callSource(ctx, key)
	if err != nil {
		a.invalidateIfLatest(key, generation)
		return false, err
	}
	a.storeIfLatest(key, generation, member)
	return member, nil
}

// callSource bounds the source lookup with SourceTimeout. The source call runs
// in its own goroutine so a source that ignores context cancellation cannot
// wedge a check or revalidation cycle: the caller abandons it and fails closed.
// A well-behaved source, including the Google Admin SDK client, also observes
// cancellation and exits.
func (a *GroupAuthorizer) callSource(ctx context.Context, key groupEmail) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	callCtx, cancel := context.WithTimeout(ctx, a.sourceTimeout)
	defer cancel()

	type result struct {
		member bool
		err    error
	}
	done := make(chan result, 1)
	go func() {
		member, err := a.source.IsGroupMember(callCtx, key.group, key.email)
		done <- result{member: member, err: err}
	}()

	select {
	case result := <-done:
		if result.err != nil {
			return false, result.err
		}
		if err := callCtx.Err(); err != nil {
			return false, err
		}
		return result.member, nil
	case <-callCtx.Done():
		return false, callCtx.Err()
	}
}

func (a *GroupAuthorizer) nextGeneration(key groupEmail) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.generations[key]++
	return a.generations[key]
}

func (a *GroupAuthorizer) storeIfLatest(key groupEmail, generation uint64, member bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.generations[key] != generation {
		return
	}
	a.cache[key] = groupCacheEntry{
		member:  member,
		expires: a.now().Add(a.cacheTTL),
	}
}

func (a *GroupAuthorizer) invalidateIfLatest(key groupEmail, generation uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.generations[key] == generation {
		delete(a.cache, key)
	}
}

func normalizeIdentityEmail(identity Identity) string {
	return strings.ToLower(strings.TrimSpace(identity.Email))
}
