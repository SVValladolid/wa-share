package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestNewGroupAuthorizerRejectsEmptyGroupAddress(t *testing.T) {
	directory := newFakeDirectory(nil)
	if _, err := NewGroupAuthorizer(directory, GroupAuthorizerConfig{
		Groups:   []string{"team@example.org", "  "},
		CacheTTL: time.Minute,
	}); err == nil {
		t.Fatal("NewGroupAuthorizer accepted an empty group address")
	}
}

func TestGroupAuthorizerRejectsIdentityWithoutEmail(t *testing.T) {
	directory := newFakeDirectory(map[string][]fakeMembership{
		"team@example.org": {{email: "person@example.org"}},
	})
	authorizer := newTestGroupAuthorizer(t, directory, []string{"team@example.org"}, time.Minute, time.Now)

	for _, fresh := range []bool{false, true} {
		var (
			allowed bool
			err     error
		)
		if fresh {
			allowed, err = authorizer.AuthorizeFresh(context.Background(), Identity{})
		} else {
			allowed, err = authorizer.Authorize(context.Background(), Identity{})
		}
		if allowed || err == nil {
			t.Fatalf("identity without email (fresh=%v) = %v, %v; want false and error", fresh, allowed, err)
		}
	}
	if calls := directory.callCount("team@example.org"); calls != 0 {
		t.Fatalf("source calls for an identity without email = %d, want 0", calls)
	}
}

func TestGroupAuthorizerHonorsCanceledContext(t *testing.T) {
	directory := newFakeDirectory(map[string][]fakeMembership{
		"team@example.org": {{email: "person@example.org"}},
	})
	authorizer := newTestGroupAuthorizer(t, directory, []string{"team@example.org"}, time.Minute, time.Now)
	identity := Identity{Email: "person@example.org"}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for _, fresh := range []bool{false, true} {
		var (
			allowed bool
			err     error
		)
		if fresh {
			allowed, err = authorizer.AuthorizeFresh(ctx, identity)
		} else {
			allowed, err = authorizer.Authorize(ctx, identity)
		}
		if allowed || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled context check (fresh=%v) = %v, %v; want false and context.Canceled", fresh, allowed, err)
		}
	}

	decisions := authorizer.AuthorizeFreshBatch(ctx, []Identity{identity})
	if len(decisions) != 1 || decisions[0].Allowed || !errors.Is(decisions[0].Err, context.Canceled) {
		t.Fatalf("AuthorizeFreshBatch with canceled context = %+v; want a denial with context.Canceled", decisions)
	}
	if calls := directory.callCount("team@example.org"); calls != 0 {
		t.Fatalf("source calls with a canceled context = %d, want 0", calls)
	}
}

func TestGroupAuthorizerFreshBatchEmptyIdentities(t *testing.T) {
	directory := newFakeDirectory(nil)
	authorizer := newTestGroupAuthorizer(t, directory, []string{"team@example.org"}, time.Minute, time.Now)
	decisions := authorizer.AuthorizeFreshBatch(context.Background(), nil)
	if len(decisions) != 0 {
		t.Fatalf("decisions for no identities = %v, want none", decisions)
	}
	if calls := directory.callCount("team@example.org"); calls != 0 {
		t.Fatalf("source calls for no identities = %d, want 0", calls)
	}
}

func TestGroupAuthorizerCallSourceWithCanceledContext(t *testing.T) {
	directory := newFakeDirectory(map[string][]fakeMembership{
		"team@example.org": {{email: "person@example.org"}},
	})
	authorizer := newTestGroupAuthorizer(t, directory, []string{"team@example.org"}, time.Minute, time.Now)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	emails, err := authorizer.callSource(ctx, "team@example.org")
	if emails != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("callSource with canceled context = %v, %v; want nil and context.Canceled", emails, err)
	}
	if calls := directory.callCount("team@example.org"); calls != 0 {
		t.Fatalf("source calls with a canceled context = %d, want 0", calls)
	}
}

func TestGroupAuthorizerNormalizesSourceEmails(t *testing.T) {
	directory := newFakeDirectory(map[string][]fakeMembership{
		"team@example.org": {
			{email: " Person@Example.org "},
			{email: ""},
			{email: "person@example.org"},
		},
	})
	authorizer := newTestGroupAuthorizer(t, directory, []string{"team@example.org"}, time.Minute, time.Now)

	allowed, err := authorizer.AuthorizeFresh(context.Background(), Identity{Email: "PERSON@EXAMPLE.ORG"})
	if err != nil || !allowed {
		t.Fatalf("AuthorizeFresh = %v, %v; want true, nil", allowed, err)
	}
}

type stagedErrorSource struct {
	mu           sync.Mutex
	calls        int
	firstStarted chan struct{}
	releaseFirst chan struct{}
}

func (s *stagedErrorSource) ListGroupMemberEmails(_ context.Context, _ string) ([]string, error) {
	s.mu.Lock()
	call := s.calls
	s.calls++
	s.mu.Unlock()
	if call == 0 {
		close(s.firstStarted)
		<-s.releaseFirst
		return nil, errors.New("older lookup failed")
	}
	return []string{"new@example.org"}, nil
}

func (s *stagedErrorSource) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func TestGroupAuthorizerOlderFailureDoesNotInvalidateNewerSnapshot(t *testing.T) {
	const allowed = "team@example.org"
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })

	source := &stagedErrorSource{
		firstStarted: make(chan struct{}),
		releaseFirst: release,
	}
	authorizer, err := NewGroupAuthorizer(source, GroupAuthorizerConfig{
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
		_, err := authorizer.AuthorizeFresh(ctx, Identity{Email: "new@example.org"})
		oldDone <- err
	}()
	<-source.firstStarted

	if got, err := authorizer.AuthorizeFresh(ctx, Identity{Email: "new@example.org"}); err != nil || !got {
		t.Fatalf("newer AuthorizeFresh = %v, %v; want true, nil", got, err)
	}

	releaseOnce.Do(func() { close(release) })
	if err := <-oldDone; err == nil {
		t.Fatal("older AuthorizeFresh unexpectedly succeeded")
	}

	// The older failed lookup must not remove the newer successful snapshot.
	if got, err := authorizer.Authorize(ctx, Identity{Email: "new@example.org"}); err != nil || !got {
		t.Fatalf("cached check after older failure = %v, %v; want true, nil", got, err)
	}
	if got := source.callCount(); got != 2 {
		t.Fatalf("source calls after cached check = %d, want 2 (cache was re-fetched)", got)
	}
}
