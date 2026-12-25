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
	mu      sync.Mutex
	entries map[string][]fakeMembership
	calls   []string
	err     error
}

func newFakeDirectory(entries map[string][]fakeMembership) *fakeDirectory {
	return &fakeDirectory{entries: entries}
}

func (f *fakeDirectory) ListGroupMemberEmails(_ context.Context, group string) ([]string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, group)
	err := f.err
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
}
