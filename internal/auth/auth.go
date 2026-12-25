package auth

import (
	"context"
	"net/http"
	"time"
)

type Identity struct {
	Subject string
	Email   string
	Name    string
}

func (i Identity) DisplayName() string {
	if i.Name != "" {
		return i.Name
	}
	return i.Email
}

type Session struct {
	Identity Identity
	Expires  time.Time
}

// Authorizer decides whether an authenticated identity may use the shared
// session. Implementations are expected to cache Google API results and to fail
// closed when membership cannot be established.
type Authorizer interface {
	Authorize(ctx context.Context, identity Identity) (bool, error)
}

type AuthorizerFunc func(ctx context.Context, identity Identity) (bool, error)

func (f AuthorizerFunc) Authorize(ctx context.Context, identity Identity) (bool, error) {
	return f(ctx, identity)
}

type identityKey struct{}

func WithIdentity(ctx context.Context, identity Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, identity)
}

func IdentityFromContext(ctx context.Context) (Identity, bool) {
	identity, ok := ctx.Value(identityKey{}).(Identity)
	return identity, ok
}

func IdentityFromRequest(r *http.Request) (Identity, bool) {
	return IdentityFromContext(r.Context())
}
