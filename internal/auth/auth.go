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

// FreshAuthorizer can bypass its cache for security-sensitive checks such as a
// new WebSocket connection.
type FreshAuthorizer interface {
	AuthorizeFresh(ctx context.Context, identity Identity) (bool, error)
}

// FreshDecision is the outcome of one identity in a fresh batch check.
type FreshDecision struct {
	Allowed bool
	Err     error
}

// BatchFreshAuthorizer performs independent fresh membership checks for a set
// of identities without using cached decisions. Implementations may
// deduplicate identities by normalized email. The returned slice is aligned
// with identities. Per-identity errors must be treated as a denial.
type BatchFreshAuthorizer interface {
	AuthorizeFreshBatch(ctx context.Context, identities []Identity) []FreshDecision
}

// ServerAuthorizer is the full authorizer contract required by the HTTP server.
// Fresh single and batch checks are mandatory: there is no fallback to the
// cached Authorize method for WebSockets or active-session revalidation.
type ServerAuthorizer interface {
	Authorizer
	FreshAuthorizer
	BatchFreshAuthorizer
}

// AuthorizerFunc adapts a cached-only authorization function. It does not
// satisfy ServerAuthorizer and therefore cannot be used for WebSocket checks
// or active-session revalidation.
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

// sessionIDKey carries the opaque server-side session ID to handlers that
// must associate an active connection with its session.
type sessionIDKey struct{}

func WithSessionID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, sessionIDKey{}, id)
}

func SessionIDFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(sessionIDKey{}).(string)
	return id, ok && id != ""
}

func SessionIDFromRequest(r *http.Request) (string, bool) {
	return SessionIDFromContext(r.Context())
}
