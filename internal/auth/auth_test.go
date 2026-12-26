package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIdentityDisplayName(t *testing.T) {
	tests := []struct {
		name     string
		identity Identity
		want     string
	}{
		{name: "name", identity: Identity{Name: "Test User", Email: "person@example.org"}, want: "Test User"},
		{name: "email fallback", identity: Identity{Email: "person@example.org"}, want: "person@example.org"},
		{name: "empty", identity: Identity{}, want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.identity.DisplayName(); got != tc.want {
				t.Fatalf("DisplayName() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIdentityContextHelpers(t *testing.T) {
	ctx := context.Background()
	if _, ok := IdentityFromContext(ctx); ok {
		t.Fatal("IdentityFromContext found an identity in an empty context")
	}

	identity := Identity{Subject: "subject-1", Email: "person@example.org", Name: "Test User"}
	ctx = WithIdentity(ctx, identity)
	got, ok := IdentityFromContext(ctx)
	if !ok || got != identity {
		t.Fatalf("IdentityFromContext = %+v, %v; want %+v", got, ok, identity)
	}

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, ok := IdentityFromRequest(request); ok {
		t.Fatal("IdentityFromRequest found an identity on an empty request")
	}
	request = request.WithContext(WithIdentity(request.Context(), identity))
	got, ok = IdentityFromRequest(request)
	if !ok || got != identity {
		t.Fatalf("IdentityFromRequest = %+v, %v; want %+v", got, ok, identity)
	}
}

func TestSessionIDContextHelpers(t *testing.T) {
	ctx := context.Background()
	if _, ok := SessionIDFromContext(ctx); ok {
		t.Fatal("SessionIDFromContext found a session ID in an empty context")
	}

	ctx = WithSessionID(ctx, "")
	if _, ok := SessionIDFromContext(ctx); ok {
		t.Fatal("SessionIDFromContext accepted an empty session ID")
	}

	ctx = WithSessionID(ctx, "session-1")
	got, ok := SessionIDFromContext(ctx)
	if !ok || got != "session-1" {
		t.Fatalf("SessionIDFromContext = %q, %v; want session-1", got, ok)
	}

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if _, ok := SessionIDFromRequest(request); ok {
		t.Fatal("SessionIDFromRequest found a session ID on an empty request")
	}
	request = request.WithContext(WithSessionID(request.Context(), "session-2"))
	got, ok = SessionIDFromRequest(request)
	if !ok || got != "session-2" {
		t.Fatalf("SessionIDFromRequest = %q, %v; want session-2", got, ok)
	}
}

func TestAuthorizerFunc(t *testing.T) {
	var gotIdentity Identity
	var called bool
	var authorizer Authorizer = AuthorizerFunc(func(ctx context.Context, identity Identity) (bool, error) {
		called = true
		gotIdentity = identity
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return identity.Email == "person@example.org", nil
	})

	identity := Identity{Email: "person@example.org"}
	allowed, err := authorizer.Authorize(context.Background(), identity)
	if err != nil || !allowed {
		t.Fatalf("Authorize = %v, %v; want true, nil", allowed, err)
	}
	if !called || gotIdentity != identity {
		t.Fatalf("AuthorizerFunc received called=%v identity=%+v, want %+v", called, gotIdentity, identity)
	}

	// The adapter must not satisfy the full server contract because it has no
	// fresh checks; a WebSocket or revalidation path must not silently use it.
	if _, ok := any(authorizer).(FreshAuthorizer); ok {
		t.Fatal("AuthorizerFunc unexpectedly implements FreshAuthorizer")
	}
}

func TestGroupAuthorizerSatisfiesServerAuthorizer(t *testing.T) {
	var _ ServerAuthorizer = (*GroupAuthorizer)(nil)
}
