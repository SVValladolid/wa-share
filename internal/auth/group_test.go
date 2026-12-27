package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeMembership struct {
	email string
	group bool
}

type lookupCall struct {
	group string
	email string
}

// fakeDirectory models Google Workspace groups and nested groups. Its
// IsGroupMember resolves nested groups the way members.hasMember does for
// same-domain nested membership.
type fakeDirectory struct {
	mu          sync.Mutex
	entries     map[string][]fakeMembership
	calls       []lookupCall
	err         error
	groupErrors map[string]error
}

func newFakeDirectory(entries map[string][]fakeMembership) *fakeDirectory {
	return &fakeDirectory{entries: entries}
}

func (f *fakeDirectory) IsGroupMember(_ context.Context, group, email string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, lookupCall{group: group, email: email})
	err := f.err
	if groupErr, ok := f.groupErrors[group]; ok {
		err = groupErr
	}
	if err != nil {
		return false, err
	}
	return f.isMemberLocked(group, email), nil
}

func (f *fakeDirectory) isMemberLocked(group, email string) bool {
	target := strings.ToLower(strings.TrimSpace(email))
	visited := make(map[string]struct{})
	var walk func(string) bool
	walk = func(current string) bool {
		if _, seen := visited[current]; seen {
			return false
		}
		visited[current] = struct{}{}
		for _, member := range f.entries[current] {
			if member.group {
				if walk(member.email) {
					return true
				}
				continue
			}
			if strings.ToLower(strings.TrimSpace(member.email)) == target {
				return true
			}
		}
		return false
	}
	return walk(group)
}

func (f *fakeDirectory) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeDirectory) setGroupError(group string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.groupErrors == nil {
		f.groupErrors = make(map[string]error)
	}
	f.groupErrors[group] = err
}

func (f *fakeDirectory) setEntries(group string, entries []fakeMembership) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.entries == nil {
		f.entries = make(map[string][]fakeMembership)
	}
	f.entries[group] = entries
}

func (f *fakeDirectory) callCount(group, email string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, call := range f.calls {
		if call.group == group && call.email == email {
			count++
		}
	}
	return count
}

func (f *fakeDirectory) totalCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func newTestGroupAuthorizer(t *testing.T, directory *fakeDirectory, groups []string, ttl time.Duration, now func() time.Time) *GroupAuthorizer {
	t.Helper()
	authorizer, err := NewGroupAuthorizer(directory, GroupAuthorizerConfig{
		Groups:   groups,
		CacheTTL: ttl,
		Now:      now,
	})
	if err != nil {
		t.Fatalf("NewGroupAuthorizer: %v", err)
	}
	return authorizer
}

func cacheContains(authorizer *GroupAuthorizer, group, email string) bool {
	authorizer.mu.Lock()
	defer authorizer.mu.Unlock()
	_, ok := authorizer.cache[groupEmail{group: group, email: email}]
	return ok
}

func cacheEntryCount(authorizer *GroupAuthorizer) int {
	authorizer.mu.Lock()
	defer authorizer.mu.Unlock()
	return len(authorizer.cache)
}

func lookupStateCount(authorizer *GroupAuthorizer) int {
	authorizer.mu.Lock()
	defer authorizer.mu.Unlock()
	return len(authorizer.lookups)
}

func TestGroupAuthorizerMembership(t *testing.T) {
	const allowed = "wa-share-users@example.org"
	const nested = "engineering@example.org"
	const user = "person@example.org"

	tests := []struct {
		name     string
		entries  map[string][]fakeMembership
		groups   []string
		identity Identity
		want     bool
	}{
		{
			name: "direct member",
			entries: map[string][]fakeMembership{
				allowed: {{email: user}},
			},
			groups:   []string{allowed},
			identity: Identity{Email: user},
			want:     true,
		},
		{
			name: "same-domain nested member",
			entries: map[string][]fakeMembership{
				allowed: {{email: nested, group: true}},
				nested:  {{email: user}},
			},
			groups:   []string{allowed},
			identity: Identity{Email: user},
			want:     true,
		},
		{
			name: "non-member",
			entries: map[string][]fakeMembership{
				allowed: {{email: "someone-else@example.org"}},
			},
			groups:   []string{allowed},
			identity: Identity{Email: user},
			want:     false,
		},
		{
			name: "member of second allowed group",
			entries: map[string][]fakeMembership{
				allowed: {{email: "someone-else@example.org"}},
				nested:  {{email: user}},
			},
			groups:   []string{allowed, nested},
			identity: Identity{Email: user},
			want:     true,
		},
		{
			name: "match ignores case",
			entries: map[string][]fakeMembership{
				allowed: {{email: "Person@Example.org"}},
			},
			groups:   []string{"WA-SHARE-USERS@EXAMPLE.ORG"},
			identity: Identity{Email: "PERSON@EXAMPLE.ORG"},
			want:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			directory := newFakeDirectory(tc.entries)
			authorizer := newTestGroupAuthorizer(t, directory, tc.groups, time.Minute, time.Now)
			got, err := authorizer.Authorize(context.Background(), tc.identity)
			if err != nil {
				t.Fatalf("Authorize returned error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("Authorize = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGroupAuthorizerCachesPerGroupEmailDecisions(t *testing.T) {
	const (
		groupA = "group-a@example.org"
		groupB = "group-b@example.org"
		userA  = "a@example.org"
		userB  = "b@example.org"
		nobody = "nobody@example.org"
	)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	directory := newFakeDirectory(map[string][]fakeMembership{
		groupA: {{email: userA}},
		groupB: {{email: userB}},
	})
	authorizer := newTestGroupAuthorizer(t, directory, []string{groupA, groupB}, time.Minute, func() time.Time {
		return now
	})
	ctx := context.Background()

	// A confirmation from the first group stops the check for that identity.
	for i := 0; i < 3; i++ {
		got, err := authorizer.Authorize(ctx, Identity{Email: userA})
		if err != nil || !got {
			t.Fatalf("Authorize user A call %d = %v, %v; want true, nil", i+1, got, err)
		}
	}
	if got := directory.callCount(groupA, userA); got != 1 {
		t.Fatalf("group A calls for user A = %d, want 1 while cached", got)
	}
	if got := directory.callCount(groupB, userA); got != 0 {
		t.Fatalf("group B calls for user A = %d, want 0 after group A confirmed", got)
	}

	// A second identity that misses the first group gets its own decision.
	for i := 0; i < 2; i++ {
		got, err := authorizer.Authorize(ctx, Identity{Email: userB})
		if err != nil || !got {
			t.Fatalf("Authorize user B call %d = %v, %v; want true, nil", i+1, got, err)
		}
	}
	if got := directory.callCount(groupA, userB); got != 1 {
		t.Fatalf("group A calls for user B = %d, want 1", got)
	}
	if got := directory.callCount(groupB, userB); got != 1 {
		t.Fatalf("group B calls for user B = %d, want 1", got)
	}

	// Negative decisions are cached per (group, email) as well.
	for i := 0; i < 2; i++ {
		got, err := authorizer.Authorize(ctx, Identity{Email: nobody})
		if err != nil || got {
			t.Fatalf("Authorize non-member call %d = %v, %v; want false, nil", i+1, got, err)
		}
	}
	if got := directory.callCount(groupA, nobody); got != 1 {
		t.Fatalf("group A calls for non-member = %d, want 1 while cached", got)
	}
	if got := directory.callCount(groupB, nobody); got != 1 {
		t.Fatalf("group B calls for non-member = %d, want 1 while cached", got)
	}

	now = now.Add(59 * time.Second)
	if got, err := authorizer.Authorize(ctx, Identity{Email: userB}); err != nil || !got {
		t.Fatalf("Authorize before expiry = %v, %v; want true, nil", got, err)
	}
	if got := directory.callCount(groupA, userB); got != 1 {
		t.Fatalf("group A calls before expiry = %d, want 1", got)
	}
	if got := directory.callCount(groupB, userB); got != 1 {
		t.Fatalf("group B calls before expiry = %d, want 1", got)
	}

	// At the TTL boundary each stale decision is checked again.
	now = now.Add(time.Second)
	if got, err := authorizer.Authorize(ctx, Identity{Email: userB}); err != nil || !got {
		t.Fatalf("Authorize at expiry = %v, %v; want true, nil", got, err)
	}
	if got := directory.callCount(groupA, userB); got != 2 {
		t.Fatalf("group A calls after expiry = %d, want 2", got)
	}
	if got := directory.callCount(groupB, userB); got != 2 {
		t.Fatalf("group B calls after expiry = %d, want 2", got)
	}
}

func TestGroupAuthorizerFreshBypassesCache(t *testing.T) {
	const allowed = "wa-share-users@example.org"
	const user = "person@example.org"
	directory := newFakeDirectory(map[string][]fakeMembership{
		allowed: {{email: user}},
	})
	authorizer := newTestGroupAuthorizer(t, directory, []string{allowed}, time.Hour, time.Now)
	ctx := context.Background()
	identity := Identity{Email: user}

	if got, err := authorizer.Authorize(ctx, identity); err != nil || !got {
		t.Fatalf("initial Authorize = %v, %v; want true, nil", got, err)
	}
	directory.setEntries(allowed, nil)

	if got, err := authorizer.Authorize(ctx, identity); err != nil || !got {
		t.Fatalf("cached Authorize = %v, %v; want true, nil", got, err)
	}
	if got, err := authorizer.AuthorizeFresh(ctx, identity); err != nil || got {
		t.Fatalf("AuthorizeFresh = %v, %v; want false, nil", got, err)
	}
	if got, err := authorizer.Authorize(ctx, identity); err != nil || got {
		t.Fatalf("Authorize after fresh refresh = %v, %v; want false, nil", got, err)
	}
	if got := directory.callCount(allowed, user); got != 2 {
		t.Fatalf("source calls = %d, want 2 (cached checks did not call the source)", got)
	}
}

func TestGroupAuthorizerCacheIsBoundedAndPrunesExpiredEntries(t *testing.T) {
	const group = "wa-share-users@example.org"
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	directory := newFakeDirectory(nil)
	authorizer := newTestGroupAuthorizer(t, directory, []string{group}, time.Minute, func() time.Time {
		return now
	})
	authorizer.maxCacheEntries = 2
	ctx := context.Background()
	authorize := func(email string) {
		t.Helper()
		got, err := authorizer.Authorize(ctx, Identity{Email: email})
		if err != nil || got {
			t.Fatalf("Authorize(%s) = %v, %v; want false, nil", email, got, err)
		}
	}

	// An expired entry is pruned when a later decision is stored, even while
	// the cache is below its capacity.
	authorize("user1@example.org")
	if !cacheContains(authorizer, group, "user1@example.org") {
		t.Fatal("initial decision was not cached")
	}
	now = now.Add(time.Minute)
	authorize("user2@example.org")
	if cacheContains(authorizer, group, "user1@example.org") {
		t.Fatal("expired decision was not pruned")
	}
	if !cacheContains(authorizer, group, "user2@example.org") {
		t.Fatal("new decision was not cached")
	}
	if got := cacheEntryCount(authorizer); got != 1 {
		t.Fatalf("cache entries after pruning = %d, want 1", got)
	}

	// At capacity the decision closest to expiry is evicted.
	now = now.Add(time.Second)
	authorize("user3@example.org")
	now = now.Add(time.Second)
	authorize("user4@example.org")
	if cacheContains(authorizer, group, "user2@example.org") {
		t.Fatal("oldest decision was not evicted at capacity")
	}
	for _, email := range []string{"user3@example.org", "user4@example.org"} {
		if !cacheContains(authorizer, group, email) {
			t.Fatalf("decision for %s missing after capacity eviction", email)
		}
	}
	if got := cacheEntryCount(authorizer); got != 2 {
		t.Fatalf("cache entries at capacity = %d, want 2", got)
	}

	// Sustained inserts never exceed the bound.
	for i := 0; i < 8; i++ {
		now = now.Add(time.Second)
		authorize(fmt.Sprintf("extra-%d@example.org", i))
		if got := cacheEntryCount(authorizer); got > 2 {
			t.Fatalf("cache entries after extra insert %d = %d, want at most 2", i, got)
		}
	}
	if got := lookupStateCount(authorizer); got != 0 {
		t.Fatalf("lookup state entries after completed checks = %d, want 0", got)
	}
}

func TestGroupAuthorizerDirectoryErrorFailsClosed(t *testing.T) {
	const allowed = "wa-share-users@example.org"
	const user = "person@example.org"
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	directory := newFakeDirectory(map[string][]fakeMembership{
		allowed: {{email: user}},
	})
	authorizer := newTestGroupAuthorizer(t, directory, []string{allowed}, time.Minute, func() time.Time {
		return now
	})
	ctx := context.Background()
	identity := Identity{Email: user}

	if got, err := authorizer.Authorize(ctx, identity); err != nil || !got {
		t.Fatalf("initial Authorize = %v, %v; want true, nil", got, err)
	}

	// After the TTL expires, a failed refresh must not leave a cached allow.
	now = now.Add(time.Minute)
	directory.setError(errors.New("directory unavailable"))
	got, err := authorizer.Authorize(ctx, identity)
	if err == nil {
		t.Fatal("Authorize with directory error returned nil error")
	}
	if got {
		t.Fatal("Authorize with directory error granted access")
	}

	// The failed lookup left no cached allow, so a request before the TTL
	// would have expired still asks the directory and fails closed.
	if got, err := authorizer.Authorize(ctx, identity); err == nil || got {
		t.Fatalf("second Authorize with directory error = %v, %v; want false and error", got, err)
	}
	if calls := directory.callCount(allowed, user); calls != 3 {
		t.Fatalf("directory calls = %d, want 3", calls)
	}
}

func TestGroupAuthorizerFreshFailureInvalidatesStillValidCachedAllow(t *testing.T) {
	const allowed = "wa-share-users@example.org"
	const user = "person@example.org"
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	directory := newFakeDirectory(map[string][]fakeMembership{
		allowed: {{email: user}},
	})
	authorizer := newTestGroupAuthorizer(t, directory, []string{allowed}, time.Minute, func() time.Time {
		return now
	})
	ctx := context.Background()
	identity := Identity{Email: user}

	if got, err := authorizer.Authorize(ctx, identity); err != nil || !got {
		t.Fatalf("initial Authorize = %v, %v; want true, nil", got, err)
	}
	if got := directory.callCount(allowed, user); got != 1 {
		t.Fatalf("initial directory calls = %d, want 1", got)
	}

	// The cached allow is still valid because the TTL has not advanced.
	directory.setError(errors.New("directory unavailable"))
	if got, err := authorizer.AuthorizeFresh(ctx, identity); err == nil || got {
		t.Fatalf("AuthorizeFresh with directory error = %v, %v; want false and error", got, err)
	}
	if got := directory.callCount(allowed, user); got != 2 {
		t.Fatalf("directory calls after failed fresh check = %d, want 2", got)
	}

	// The failure must remove the still-valid cached allow, so the next
	// ordinary check consults the source again and fails closed.
	if got, err := authorizer.Authorize(ctx, identity); err == nil || got {
		t.Fatalf("Authorize after failed fresh check = %v, %v; want false and error", got, err)
	}
	if got := directory.callCount(allowed, user); got != 3 {
		t.Fatalf("directory calls after cached check = %d, want 3", got)
	}
}

func TestGroupAuthorizerParsesAndDeduplicatesGroupConfiguration(t *testing.T) {
	directory := newFakeDirectory(nil)
	authorizer := newTestGroupAuthorizer(t, directory,
		[]string{" Wa-Share-Users@Example.org ", "wa-share-users@example.org"},
		time.Minute, time.Now)
	if len(authorizer.groups) != 1 || authorizer.groups[0] != "wa-share-users@example.org" {
		t.Fatalf("groups = %v, want one normalized group", authorizer.groups)
	}
}

func TestNewGroupAuthorizerValidation(t *testing.T) {
	directory := newFakeDirectory(nil)
	if _, err := NewGroupAuthorizer(nil, GroupAuthorizerConfig{Groups: []string{"a@example.org"}, CacheTTL: time.Minute}); err == nil {
		t.Fatal("NewGroupAuthorizer with nil source returned nil error")
	}
	if _, err := NewGroupAuthorizer(directory, GroupAuthorizerConfig{Groups: []string{"a@example.org"}}); err == nil {
		t.Fatal("NewGroupAuthorizer with zero cache TTL returned nil error")
	}
	if _, err := NewGroupAuthorizer(directory, GroupAuthorizerConfig{CacheTTL: time.Minute}); err == nil {
		t.Fatal("NewGroupAuthorizer without groups returned nil error")
	}
	if _, err := NewGroupAuthorizer(directory, GroupAuthorizerConfig{
		Groups:        []string{"a@example.org"},
		CacheTTL:      time.Minute,
		SourceTimeout: -time.Second,
	}); err == nil {
		t.Fatal("NewGroupAuthorizer with negative source timeout returned nil error")
	}
}

func TestGroupAuthorizerMultiGroupErrorHandling(t *testing.T) {
	const (
		groupA = "group-a@example.org"
		groupB = "group-b@example.org"
		groupC = "group-c@example.org"
		user   = "person@example.org"
	)
	directoryErr := errors.New("directory unavailable")

	tests := []struct {
		name        string
		groups      []string
		entries     map[string][]fakeMembership
		groupErrors map[string]error
		wantAllowed bool
		wantErr     bool
	}{
		{
			name:   "first group error later group confirms",
			groups: []string{groupA, groupB},
			entries: map[string][]fakeMembership{
				groupB: {{email: user}},
			},
			groupErrors: map[string]error{groupA: directoryErr},
			wantAllowed: true,
		},
		{
			name:   "first group error no group confirms",
			groups: []string{groupA, groupB},
			entries: map[string][]fakeMembership{
				groupB: {{email: "someone-else@example.org"}},
			},
			groupErrors: map[string]error{groupA: directoryErr},
			wantErr:     true,
		},
		{
			name:   "later group error after no match",
			groups: []string{groupA, groupB},
			entries: map[string][]fakeMembership{
				groupA: {{email: "someone-else@example.org"}},
			},
			groupErrors: map[string]error{groupB: directoryErr},
			wantErr:     true,
		},
		{
			name:   "two errors third group confirms",
			groups: []string{groupA, groupB, groupC},
			entries: map[string][]fakeMembership{
				groupC: {{email: user}},
			},
			groupErrors: map[string]error{groupA: directoryErr, groupB: directoryErr},
			wantAllowed: true,
		},
	}

	for _, tc := range tests {
		for _, fresh := range []bool{false, true} {
			name := tc.name
			if fresh {
				name += " fresh"
			}
			t.Run(name, func(t *testing.T) {
				directory := newFakeDirectory(tc.entries)
				for group, err := range tc.groupErrors {
					directory.setGroupError(group, err)
				}
				authorizer := newTestGroupAuthorizer(t, directory, tc.groups, time.Minute, time.Now)
				var (
					got bool
					err error
				)
				if fresh {
					got, err = authorizer.AuthorizeFresh(context.Background(), Identity{Email: user})
				} else {
					got, err = authorizer.Authorize(context.Background(), Identity{Email: user})
				}
				if got != tc.wantAllowed {
					t.Fatalf("allowed = %v, want %v (err: %v)", got, tc.wantAllowed, err)
				}
				if (err != nil) != tc.wantErr {
					t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
				}
			})
		}
	}
}

func TestGroupAuthorizerFreshBatchReportsPerIdentityDecisions(t *testing.T) {
	const (
		groupA = "group-a@example.org"
		groupB = "group-b@example.org"
	)
	directory := newFakeDirectory(map[string][]fakeMembership{
		groupA: {{email: "a@example.org"}},
		groupB: {{email: "b@example.org"}},
	})
	authorizer := newTestGroupAuthorizer(t, directory, []string{groupA, groupB}, time.Hour, time.Now)
	ctx := context.Background()

	decisions := authorizer.AuthorizeFreshBatch(ctx, []Identity{
		{Email: "a@example.org"},
		{Email: "b@example.org"},
		{Email: "nobody@example.org"},
		{},
	})
	if len(decisions) != 4 {
		t.Fatalf("decisions = %d, want 4", len(decisions))
	}
	if !decisions[0].Allowed || decisions[0].Err != nil {
		t.Fatalf("decision for a@example.org = %+v, want allowed", decisions[0])
	}
	if !decisions[1].Allowed || decisions[1].Err != nil {
		t.Fatalf("decision for b@example.org = %+v, want allowed", decisions[1])
	}
	if decisions[2].Allowed || decisions[2].Err != nil {
		t.Fatalf("decision for nobody@example.org = %+v, want denied", decisions[2])
	}
	if decisions[3].Allowed || decisions[3].Err == nil {
		t.Fatalf("decision for empty identity = %+v, want error", decisions[3])
	}

	// The check stops at the first confirming group for each identity and
	// stays aligned even when one identity is confirmed early.
	if got := directory.callCount(groupA, "a@example.org"); got != 1 {
		t.Fatalf("group A calls for a@example.org = %d, want 1", got)
	}
	if got := directory.callCount(groupB, "a@example.org"); got != 0 {
		t.Fatalf("group B calls for a@example.org = %d, want 0", got)
	}
	if got := directory.callCount(groupA, "b@example.org"); got != 1 {
		t.Fatalf("group A calls for b@example.org = %d, want 1", got)
	}
	if got := directory.callCount(groupB, "b@example.org"); got != 1 {
		t.Fatalf("group B calls for b@example.org = %d, want 1", got)
	}
	if got := directory.callCount(groupA, "nobody@example.org"); got != 1 {
		t.Fatalf("group A calls for nobody@example.org = %d, want 1", got)
	}
	if got := directory.callCount(groupB, "nobody@example.org"); got != 1 {
		t.Fatalf("group B calls for nobody@example.org = %d, want 1", got)
	}
	if got := directory.totalCalls(); got != 5 {
		t.Fatalf("total source calls = %d, want 5", got)
	}

	// Fresh batch results populate the per-decision cache.
	if got, err := authorizer.Authorize(ctx, Identity{Email: "b@example.org"}); err != nil || !got {
		t.Fatalf("cached Authorize after batch = %v, %v; want true, nil", got, err)
	}
	if got := directory.totalCalls(); got != 5 {
		t.Fatalf("total source calls after cached check = %d, want 5", got)
	}
}

func TestGroupAuthorizerFreshBatchContinuesAfterGroupError(t *testing.T) {
	const (
		groupA = "group-a@example.org"
		groupB = "group-b@example.org"
	)
	directory := newFakeDirectory(map[string][]fakeMembership{
		groupB: {{email: "b@example.org"}},
	})
	directory.setGroupError(groupA, errors.New("group A unavailable"))
	authorizer := newTestGroupAuthorizer(t, directory, []string{groupA, groupB}, time.Hour, time.Now)

	decisions := authorizer.AuthorizeFreshBatch(context.Background(), []Identity{
		{Email: "b@example.org"},
		{Email: "nobody@example.org"},
	})
	if len(decisions) != 2 {
		t.Fatalf("decisions = %d, want 2", len(decisions))
	}
	if !decisions[0].Allowed || decisions[0].Err != nil {
		t.Fatalf("decision for b@example.org = %+v, want allowed despite group A error", decisions[0])
	}
	if decisions[1].Allowed || decisions[1].Err == nil {
		t.Fatalf("decision for nobody@example.org = %+v, want fail-closed error", decisions[1])
	}
	if got := directory.callCount(groupA, "b@example.org"); got != 1 {
		t.Fatalf("group A calls for b@example.org = %d, want 1", got)
	}
	if got := directory.callCount(groupB, "b@example.org"); got != 1 {
		t.Fatalf("group B calls for b@example.org = %d, want 1", got)
	}
	if got := directory.callCount(groupA, "nobody@example.org"); got != 1 {
		t.Fatalf("group A calls for nobody@example.org = %d, want 1", got)
	}
	if got := directory.callCount(groupB, "nobody@example.org"); got != 1 {
		t.Fatalf("group B calls for nobody@example.org = %d, want 1", got)
	}
}

func TestGroupAuthorizerFreshBatchDeduplicatesNormalizedEmails(t *testing.T) {
	const (
		groupA = "group-a@example.org"
		groupB = "group-b@example.org"
	)
	directory := newFakeDirectory(map[string][]fakeMembership{
		groupA: {{email: "a@example.org"}},
		groupB: {{email: "b@example.org"}},
	})
	authorizer := newTestGroupAuthorizer(t, directory, []string{groupA, groupB}, time.Hour, time.Now)

	decisions := authorizer.AuthorizeFreshBatch(context.Background(), []Identity{
		{Email: "a@example.org"},
		{Email: " A@Example.org "},
		{Email: "b@example.org"},
		{Email: "a@example.org"},
		{Email: "b@example.org"},
		{},
	})
	if len(decisions) != 6 {
		t.Fatalf("decisions = %d, want 6", len(decisions))
	}
	for i := 0; i < 5; i++ {
		if !decisions[i].Allowed || decisions[i].Err != nil {
			t.Fatalf("decision %d = %+v, want allowed", i, decisions[i])
		}
	}
	if decisions[5].Allowed || decisions[5].Err == nil {
		t.Fatalf("decision for empty identity = %+v, want error", decisions[5])
	}

	if got := directory.callCount(groupA, "a@example.org"); got != 1 {
		t.Fatalf("group A calls for a@example.org = %d, want 1", got)
	}
	if got := directory.callCount(groupB, "a@example.org"); got != 0 {
		t.Fatalf("group B calls for a@example.org = %d, want 0", got)
	}
	if got := directory.callCount(groupA, "b@example.org"); got != 1 {
		t.Fatalf("group A calls for b@example.org = %d, want 1", got)
	}
	if got := directory.callCount(groupB, "b@example.org"); got != 1 {
		t.Fatalf("group B calls for b@example.org = %d, want 1", got)
	}
	if got := directory.totalCalls(); got != 3 {
		t.Fatalf("total source calls = %d, want 3 after deduplication", got)
	}
}

type stagedDirectory struct {
	mu           sync.Mutex
	calls        int
	firstStarted chan struct{}
	releaseFirst chan struct{}
}

func (s *stagedDirectory) IsGroupMember(_ context.Context, _, _ string) (bool, error) {
	s.mu.Lock()
	call := s.calls
	s.calls++
	s.mu.Unlock()
	if call == 0 {
		close(s.firstStarted)
		<-s.releaseFirst
		return true, nil
	}
	return false, nil
}

func (s *stagedDirectory) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func TestGroupAuthorizerCacheGenerationRejectsOlderResponse(t *testing.T) {
	const allowed = "wa-share-users@example.org"
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

	directory := &stagedDirectory{
		firstStarted: make(chan struct{}),
		releaseFirst: release,
	}
	authorizer, err := NewGroupAuthorizer(directory, GroupAuthorizerConfig{
		Groups:        []string{allowed},
		CacheTTL:      time.Hour,
		SourceTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGroupAuthorizer: %v", err)
	}
	ctx := context.Background()
	identity := Identity{Email: "person@example.org"}

	type decision struct {
		allowed bool
		err     error
	}
	oldDone := make(chan decision, 1)
	go func() {
		allowed, err := authorizer.AuthorizeFresh(ctx, identity)
		oldDone <- decision{allowed: allowed, err: err}
	}()
	<-directory.firstStarted

	// The newer lookup says the user is not a member and is cached.
	if got, err := authorizer.AuthorizeFresh(ctx, identity); err != nil || got {
		t.Fatalf("newer AuthorizeFresh = %v, %v; want false, nil", got, err)
	}

	releaseOnce.Do(func() { close(release) })
	old := <-oldDone
	if old.err != nil || !old.allowed {
		t.Fatalf("older AuthorizeFresh = %+v; want true, nil", old)
	}

	// The older response must not have overwritten the newer decision.
	if got, err := authorizer.Authorize(ctx, identity); err != nil || got {
		t.Fatalf("cached check after older response = %v, %v; want false, nil", got, err)
	}
	if got := directory.callCount(); got != 2 {
		t.Fatalf("source calls after cached check = %d, want 2", got)
	}
	if got := lookupStateCount(authorizer); got != 0 {
		t.Fatalf("lookup state entries after concurrent lookups = %d, want 0", got)
	}
}

type blockingFirstSource struct {
	mu      sync.Mutex
	calls   int
	started chan struct{}
	release chan struct{}
}

func (s *blockingFirstSource) IsGroupMember(_ context.Context, _, _ string) (bool, error) {
	s.mu.Lock()
	call := s.calls
	s.calls++
	s.mu.Unlock()
	if call == 0 {
		close(s.started)
		<-s.release
	}
	return true, nil
}

func TestGroupAuthorizerBlockingSourceTimesOutAndDoesNotWedge(t *testing.T) {
	const allowed = "wa-share-users@example.org"
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

	directory := &blockingFirstSource{
		started: make(chan struct{}),
		release: release,
	}
	authorizer, err := NewGroupAuthorizer(directory, GroupAuthorizerConfig{
		Groups:        []string{allowed},
		CacheTTL:      time.Hour,
		SourceTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGroupAuthorizer: %v", err)
	}
	ctx := context.Background()

	start := time.Now()
	decisions := authorizer.AuthorizeFreshBatch(ctx, []Identity{{Email: "person@example.org"}})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("batch with blocking source took %s, want bounded timeout", elapsed)
	}
	if len(decisions) != 1 || decisions[0].Allowed || decisions[0].Err == nil {
		t.Fatalf("decision with blocking source = %+v, want fail-closed error", decisions)
	}
	if got := lookupStateCount(authorizer); got != 0 {
		t.Fatalf("lookup state entries after abandoned source call = %d, want 0", got)
	}

	// A later check must not wait for the abandoned source call.
	got, err := authorizer.AuthorizeFresh(ctx, Identity{Email: "person@example.org"})
	if err != nil || !got {
		t.Fatalf("later AuthorizeFresh = %v, %v; want true, nil", got, err)
	}
	if got := lookupStateCount(authorizer); got != 0 {
		t.Fatalf("lookup state entries after later check = %d, want 0", got)
	}
	releaseOnce.Do(func() { close(release) })
}

func TestGroupAuthorizerRemovesLookupStateWhenNoLookupIsActive(t *testing.T) {
	const allowed = "wa-share-users@example.org"
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

	directory := &blockingFirstSource{
		started: make(chan struct{}),
		release: release,
	}
	authorizer, err := NewGroupAuthorizer(directory, GroupAuthorizerConfig{
		Groups:        []string{allowed},
		CacheTTL:      time.Hour,
		SourceTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGroupAuthorizer: %v", err)
	}
	ctx := context.Background()
	identity := Identity{Email: "person@example.org"}

	done := make(chan error, 1)
	go func() {
		_, err := authorizer.AuthorizeFresh(ctx, identity)
		done <- err
	}()
	<-directory.started

	if got := lookupStateCount(authorizer); got != 1 {
		t.Fatalf("lookup state entries while a lookup is active = %d, want 1", got)
	}
	releaseOnce.Do(func() { close(release) })
	if err := <-done; err != nil {
		t.Fatalf("AuthorizeFresh returned error: %v", err)
	}
	if got := lookupStateCount(authorizer); got != 0 {
		t.Fatalf("lookup state entries after lookup completion = %d, want 0", got)
	}
	if !cacheContains(authorizer, allowed, "person@example.org") {
		t.Fatal("completed lookup did not populate the cache")
	}
}
