package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type fakeMembership struct {
	email string
	group bool
}

// fakeDirectory models Google Workspace groups and nested groups. Its
// ListGroupMemberEmails resolves nested groups the way members.list with
// includeDerivedMembership does.
type fakeDirectory struct {
	mu          sync.Mutex
	entries     map[string][]fakeMembership
	calls       []string
	err         error
	groupErrors map[string]error
}

func newFakeDirectory(entries map[string][]fakeMembership) *fakeDirectory {
	return &fakeDirectory{entries: entries}
}

func (f *fakeDirectory) ListGroupMemberEmails(_ context.Context, group string) ([]string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, group)
	err := f.err
	if groupErr, ok := f.groupErrors[group]; ok {
		err = groupErr
	}
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	var emails []string
	visited := make(map[string]struct{})
	var walk func(string)
	walk = func(current string) {
		if _, seen := visited[current]; seen {
			return
		}
		visited[current] = struct{}{}
		for _, member := range f.entries[current] {
			if member.group {
				walk(member.email)
			} else {
				emails = append(emails, member.email)
			}
		}
	}
	walk(group)
	return emails, nil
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

func (f *fakeDirectory) callCount(group string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, call := range f.calls {
		if call == group {
			count++
		}
	}
	return count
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
			name: "nested member",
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

func TestGroupAuthorizerCachesPerGroup(t *testing.T) {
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

	for i := 0; i < 3; i++ {
		got, err := authorizer.Authorize(ctx, identity)
		if err != nil || !got {
			t.Fatalf("Authorize call %d = %v, %v; want true, nil", i+1, got, err)
		}
	}
	if got := directory.callCount(allowed); got != 1 {
		t.Fatalf("directory calls = %d, want 1 while cached", got)
	}

	now = now.Add(59 * time.Second)
	if got, err := authorizer.Authorize(ctx, identity); err != nil || !got {
		t.Fatalf("Authorize before expiry = %v, %v; want true, nil", got, err)
	}
	if got := directory.callCount(allowed); got != 1 {
		t.Fatalf("directory calls = %d, want 1 before expiry", got)
	}

	// At the TTL boundary the entry is stale and must be fetched again.
	now = now.Add(time.Second)
	if got, err := authorizer.Authorize(ctx, identity); err != nil || !got {
		t.Fatalf("Authorize at expiry = %v, %v; want true, nil", got, err)
	}
	if got := directory.callCount(allowed); got != 2 {
		t.Fatalf("directory calls = %d, want 2 after expiry", got)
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

	// A failed refresh must not preserve the previously cached allow.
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
	if calls := directory.callCount(allowed); calls != 3 {
		t.Fatalf("directory calls = %d, want 3", calls)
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

func TestGroupAuthorizerFreshBatchFetchesEachGroupOnce(t *testing.T) {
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
	if got := directory.callCount(groupA); got != 1 {
		t.Fatalf("group A calls = %d, want 1 per batch", got)
	}
	if got := directory.callCount(groupB); got != 1 {
		t.Fatalf("group B calls = %d, want 1 per batch", got)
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
}

type stagedDirectory struct {
	mu           sync.Mutex
	calls        int
	firstStarted chan struct{}
	releaseFirst chan struct{}
}

func (s *stagedDirectory) ListGroupMemberEmails(_ context.Context, _ string) ([]string, error) {
	s.mu.Lock()
	call := s.calls
	s.calls++
	s.mu.Unlock()
	if call == 0 {
		close(s.firstStarted)
		<-s.releaseFirst
		return []string{"old@example.org"}, nil
	}
	return []string{"new@example.org"}, nil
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

	oldDone := make(chan error, 1)
	go func() {
		_, err := authorizer.AuthorizeFresh(ctx, Identity{Email: "old@example.org"})
		oldDone <- err
	}()
	<-directory.firstStarted

	got, err := authorizer.AuthorizeFresh(ctx, Identity{Email: "new@example.org"})
	if err != nil || !got {
		t.Fatalf("newer AuthorizeFresh = %v, %v; want true, nil", got, err)
	}

	releaseOnce.Do(func() { close(release) })
	if err := <-oldDone; err != nil {
		t.Fatalf("older AuthorizeFresh returned error: %v", err)
	}

	// The older response must not have overwritten the newer snapshot.
	if got, err := authorizer.Authorize(ctx, Identity{Email: "old@example.org"}); err != nil || got {
		t.Fatalf("cached check for old@example.org = %v, %v; want false, nil", got, err)
	}
	if got, err := authorizer.Authorize(ctx, Identity{Email: "new@example.org"}); err != nil || !got {
		t.Fatalf("cached check for new@example.org = %v, %v; want true, nil", got, err)
	}
	if got := directory.callCount(); got != 2 {
		t.Fatalf("source calls = %d, want 2", got)
	}
}

type blockingFirstSource struct {
	mu      sync.Mutex
	calls   int
	started chan struct{}
	release chan struct{}
}

func (s *blockingFirstSource) ListGroupMemberEmails(_ context.Context, _ string) ([]string, error) {
	s.mu.Lock()
	call := s.calls
	s.calls++
	s.mu.Unlock()
	if call == 0 {
		close(s.started)
		<-s.release
	}
	return []string{"person@example.org"}, nil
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

	// A later check must not wait for the abandoned source call.
	got, err := authorizer.AuthorizeFresh(ctx, Identity{Email: "person@example.org"})
	if err != nil || !got {
		t.Fatalf("later AuthorizeFresh = %v, %v; want true, nil", got, err)
	}
	releaseOnce.Do(func() { close(release) })
}
