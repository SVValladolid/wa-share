package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SVValladolid/wa-share/internal/auth"
	"github.com/coder/websocket"
)

func dialSessionWebSocket(t *testing.T, serverURL string, cookie *http.Cookie, origin string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	headers := http.Header{}
	headers.Set("Cookie", cookie.String())
	if origin != "" {
		headers.Set("Origin", origin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return websocket.Dial(ctx, websocketURL(serverURL), &websocket.DialOptions{HTTPHeader: headers})
}

func TestWebSocketHandlerRequiresIdentityAndSessionContext(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)

	recorder := httptest.NewRecorder()
	env.app.websocket(recorder, httptest.NewRequest(http.MethodGet, "/websockify", nil))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("websocket without identity = %d, want 401", recorder.Code)
	}

	request := httptest.NewRequest(http.MethodGet, "/websockify", nil)
	request = request.WithContext(auth.WithIdentity(request.Context(), auth.Identity{Email: testUserEmail}))
	recorder = httptest.NewRecorder()
	env.app.websocket(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("websocket without session ID = %d, want 401", recorder.Code)
	}
}

func TestWebSocketFreshAuthorizationErrorFailsClosed(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	authorizer.setFresh(false, errors.New("directory unavailable"))
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)
	identity := auth.Identity{Subject: "subject-1", Email: testUserEmail, Name: "Test User"}
	cookie := startTestSession(t, env.auth, identity)

	conn, response, err := dialSessionWebSocket(t, env.serverURL, cookie, env.serverURL)
	if err == nil {
		conn.CloseNow()
		t.Fatal("WebSocket was accepted when the fresh authorization check failed")
	}
	if response == nil || response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("WebSocket response = %v, want HTTP 503", response)
	}
	if _, busy := env.leases.Current(); busy {
		t.Fatal("lease was acquired after a fresh authorization error")
	}
	if _, ok := service.SessionByID(cookie.Value); !ok {
		t.Fatal("fresh authorization error invalidated the session")
	}
}

func TestWebSocketBusyLeaseReturnsConflict(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	authorizer.setFresh(true, nil)
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)

	firstCookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-1", Email: testUserEmail, Name: "Test User"})
	first, response, err := dialSessionWebSocket(t, env.serverURL, firstCookie, env.serverURL)
	if err != nil {
		t.Fatalf("first WebSocket dial: %v (response: %v)", err, response)
	}
	t.Cleanup(func() { _ = first.CloseNow() })
	waitForLease(t, env)
	assertLeaseHeld(t, env, testUserEmail)

	secondCookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-2", Email: "other@example.org", Name: "Other User"})
	second, secondResponse, err := dialSessionWebSocket(t, env.serverURL, secondCookie, env.serverURL)
	if err == nil {
		second.CloseNow()
		t.Fatal("second WebSocket was accepted while the lease was held")
	}
	if secondResponse == nil || secondResponse.StatusCode != http.StatusConflict {
		t.Fatalf("second WebSocket response = %v, want HTTP 409", secondResponse)
	}
	waitFor(t, 2*time.Second, func() bool {
		for _, id := range env.bridge.ActiveSessionIDs() {
			if id == secondCookie.Value {
				return false
			}
		}
		return true
	})
	assertLeaseHeld(t, env, testUserEmail)

	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelWrite()
	if err := first.Write(writeCtx, websocket.MessageBinary, []byte("still-open")); err != nil {
		t.Fatalf("first WebSocket write after rejected connection: %v", err)
	}
}

func TestWebSocketCrossOriginRejectedBeforeUpgrade(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	authorizer.setFresh(true, nil)
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)
	cookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-1", Email: testUserEmail})

	conn, response, err := dialSessionWebSocket(t, env.serverURL, cookie, "http://evil.example")
	if err == nil {
		conn.CloseNow()
		t.Fatal("cross-origin WebSocket was accepted")
	}
	if response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin WebSocket response = %v, want HTTP 403", response)
	}
	waitForLeaseRelease(t, env)
	if _, ok := service.SessionByID(cookie.Value); !ok {
		t.Fatal("cross-origin rejection invalidated the session")
	}
	if ids := env.bridge.ActiveSessionIDs(); len(ids) != 0 {
		t.Fatalf("active sessions after cross-origin rejection = %v, want none", ids)
	}
}

func newRevalidationTestEnv(t *testing.T, authorizer auth.ServerAuthorizer) *testEnv {
	t.Helper()
	service := newTestAuthService(t, time.Hour)
	return newTestEnvWithDependencies(t, service, authorizer, time.Minute)
}

func TestRevalidateSessionsWithNoActiveBridges(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	env := newRevalidationTestEnv(t, authorizer)
	cookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-1", Email: testUserEmail})

	env.app.revalidateSessions(context.Background())
	if _, ok := env.auth.SessionByID(cookie.Value); !ok {
		t.Fatal("revalidation without active bridges invalidated an idle session")
	}
	if calls := authorizer.batchCallCount(); calls != 0 {
		t.Fatalf("batch authorization calls without active bridges = %d, want 0", calls)
	}
}

func TestRevalidateSessionsHonorsCanceledCycleContext(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	authorizer.setFresh(true, nil)
	env := newRevalidationTestEnv(t, authorizer)
	cookie, conn := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-1", Email: testUserEmail})
	waitForLease(t, env)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	env.app.revalidateSessions(ctx)

	if _, ok := env.auth.SessionByID(cookie.Value); ok {
		t.Fatal("canceled revalidation cycle left the session valid")
	}
	assertWebSocketClosed(t, conn)
	waitForLeaseRelease(t, env)
	if calls := authorizer.batchCallCount(); calls != 0 {
		t.Fatalf("batch authorization calls with a canceled cycle = %d, want 0", calls)
	}
}

func TestRevalidateSessionsClosesBridgeWithoutStoredSession(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	authorizer.setFresh(true, nil)
	env := newRevalidationTestEnv(t, authorizer)
	cookie, conn := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-1", Email: testUserEmail})
	waitForLease(t, env)

	env.auth.InvalidateSession(cookie.Value)
	env.app.revalidateSessions(context.Background())

	assertWebSocketClosed(t, conn)
	waitForLeaseRelease(t, env)
	if sessions := env.auth.ListSessions(); len(sessions) != 0 {
		t.Fatalf("sessions after bridge cleanup = %d, want 0", len(sessions))
	}
	if ids := env.bridge.ActiveSessionIDs(); len(ids) != 0 {
		t.Fatalf("active sessions after bridge cleanup = %v, want none", ids)
	}
}

func TestRevalidateSessionsRevokesShortDecisionSlice(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	authorizer.setFresh(true, nil)
	authorizer.setBatch()
	env := newRevalidationTestEnv(t, authorizer)
	cookie, conn := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-1", Email: testUserEmail})
	waitForLease(t, env)

	env.app.revalidateSessions(context.Background())

	if _, ok := env.auth.SessionByID(cookie.Value); ok {
		t.Fatal("short decision slice left the session valid")
	}
	assertWebSocketClosed(t, conn)
	waitForLeaseRelease(t, env)
	if calls := authorizer.batchCallCount(); calls != 1 {
		t.Fatalf("batch authorization calls = %d, want 1", calls)
	}
}

func TestRevalidateSessionsAppliesBatchDecisions(t *testing.T) {
	tests := []struct {
		name       string
		decision   auth.FreshDecision
		wantValid  bool
		wantLease  bool
		wantConnUp bool
	}{
		{
			name:       "allowed",
			decision:   auth.FreshDecision{Allowed: true},
			wantValid:  true,
			wantLease:  true,
			wantConnUp: true,
		},
		{
			name:      "denied",
			decision:  auth.FreshDecision{},
			wantValid: false,
			wantLease: false,
		},
		{
			name:      "lookup error",
			decision:  auth.FreshDecision{Err: errors.New("lookup failed")},
			wantValid: false,
			wantLease: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			authorizer := &fakeAuthorizer{}
			authorizer.setCached(true, nil)
			authorizer.setFresh(true, nil)
			authorizer.setBatch(tc.decision)
			env := newRevalidationTestEnv(t, authorizer)
			cookie, conn := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-1", Email: testUserEmail})
			waitForLease(t, env)

			env.app.revalidateSessions(context.Background())

			if _, ok := env.auth.SessionByID(cookie.Value); ok != tc.wantValid {
				t.Fatalf("session valid = %v, want %v", ok, tc.wantValid)
			}
			_, busy := env.leases.Current()
			if busy != tc.wantLease {
				t.Fatalf("lease busy = %v, want %v", busy, tc.wantLease)
			}
			if tc.wantConnUp {
				writeCtx, cancelWrite := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancelWrite()
				if err := conn.Write(writeCtx, websocket.MessageBinary, []byte("still-open")); err != nil {
					t.Fatalf("allowed revalidation closed the WebSocket: %v", err)
				}
				return
			}
			assertWebSocketClosed(t, conn)
			waitForLeaseRelease(t, env)
		})
	}
}

type blockingBatchAuthorizer struct {
	*fakeAuthorizer
	started chan struct{}
}

func (a *blockingBatchAuthorizer) AuthorizeFreshBatch(ctx context.Context, identities []auth.Identity) []auth.FreshDecision {
	close(a.started)
	<-ctx.Done()
	return make([]auth.FreshDecision, len(identities))
}

func TestRevalidateSessionsRevokesWhenCycleDeadlineExpiresDuringBatch(t *testing.T) {
	base := &fakeAuthorizer{}
	base.setCached(true, nil)
	base.setFresh(true, nil)
	authorizer := &blockingBatchAuthorizer{fakeAuthorizer: base, started: make(chan struct{})}
	env := newRevalidationTestEnv(t, authorizer)
	cookie, conn := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-1", Email: testUserEmail})
	waitForLease(t, env)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		env.app.revalidateSessions(ctx)
	}()
	select {
	case <-authorizer.started:
	case <-time.After(2 * time.Second):
		t.Fatal("revalidation did not reach the batch authorization call")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("revalidation did not return after its context was canceled")
	}

	if _, ok := env.auth.SessionByID(cookie.Value); ok {
		t.Fatal("deadline-expired revalidation left the session valid")
	}
	assertWebSocketClosed(t, conn)
	waitForLeaseRelease(t, env)
}
