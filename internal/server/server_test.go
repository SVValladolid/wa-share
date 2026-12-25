package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SVValladolid/wa-share/internal/auth"
	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/SVValladolid/wa-share/internal/vnc"
)

type fakeAuthorizer struct {
	mu sync.Mutex

	cachedAllowed bool
	cachedErr     error
	freshAllowed  bool
	freshErr      error
	batch         []auth.FreshDecision

	cachedIdentities []auth.Identity
	freshIdentities  []auth.Identity
	batchIdentities  []auth.Identity
	cachedCalls      int
	freshCalls       int
	batchCalls       int
}

func (f *fakeAuthorizer) setCached(allowed bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cachedAllowed = allowed
	f.cachedErr = err
}

func (f *fakeAuthorizer) setFresh(allowed bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.freshAllowed = allowed
	f.freshErr = err
}

func (f *fakeAuthorizer) setBatch(decisions ...auth.FreshDecision) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batch = decisions
}

func (f *fakeAuthorizer) Authorize(_ context.Context, identity auth.Identity) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cachedCalls++
	f.cachedIdentities = append(f.cachedIdentities, identity)
	return f.cachedAllowed, f.cachedErr
}

func (f *fakeAuthorizer) AuthorizeFresh(_ context.Context, identity auth.Identity) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.freshCalls++
	f.freshIdentities = append(f.freshIdentities, identity)
	return f.freshAllowed, f.freshErr
}

func (f *fakeAuthorizer) AuthorizeFreshBatch(_ context.Context, identities []auth.Identity) []auth.FreshDecision {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batchCalls++
	f.batchIdentities = append(f.batchIdentities, identities...)
	return append([]auth.FreshDecision(nil), f.batch...)
}

func (f *fakeAuthorizer) lastCachedIdentity() (auth.Identity, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cachedIdentities) == 0 {
		return auth.Identity{}, false
	}
	return f.cachedIdentities[len(f.cachedIdentities)-1], true
}

func (f *fakeAuthorizer) batchCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.batchCalls
}

func newNoRedirectClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newValidDependencies(t *testing.T) Dependencies {
	t.Helper()
	service := newTestAuthService(t, time.Hour)
	leases := lease.New()
	downloadsDir := t.TempDir()
	downloads, err := os.OpenRoot(downloadsDir)
	if err != nil {
		t.Fatalf("open downloads root: %v", err)
	}
	t.Cleanup(func() { _ = downloads.Close() })
	return Dependencies{
		Auth:            service,
		Authorizer:      &fakeAuthorizer{},
		Lease:           leases,
		Bridge:          vnc.New("127.0.0.1:1", leases, time.Minute, time.Second),
		Downloads:       downloads,
		RecheckInterval: time.Minute,
	}
}

func TestNewRequiresCompleteDependencies(t *testing.T) {
	tests := []struct {
		name   string
		remove func(*Dependencies)
	}{
		{name: "auth", remove: func(d *Dependencies) { d.Auth = nil }},
		{name: "authorizer", remove: func(d *Dependencies) { d.Authorizer = nil }},
		{name: "lease", remove: func(d *Dependencies) { d.Lease = nil }},
		{name: "bridge", remove: func(d *Dependencies) { d.Bridge = nil }},
		{name: "downloads", remove: func(d *Dependencies) { d.Downloads = nil }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			deps := newValidDependencies(t)
			tc.remove(&deps)
			app, err := New(deps)
			if app != nil || err == nil {
				t.Fatalf("New = %v, %v; want nil server and error", app, err)
			}
			if !strings.Contains(err.Error(), "server dependencies are incomplete") {
				t.Fatalf("New error = %q, want incomplete dependencies", err)
			}
		})
	}

	deps := newValidDependencies(t)
	deps.RecheckInterval = 0
	if app, err := New(deps); app != nil || err == nil {
		t.Fatalf("New with zero recheck interval = %v, %v; want error", app, err)
	} else if !strings.Contains(err.Error(), "session recheck interval") {
		t.Fatalf("New error = %q, want recheck interval error", err)
	}
}

func TestNewBoundsRevalidationTimeout(t *testing.T) {
	tests := []struct {
		name        string
		recheck     time.Duration
		wantTimeout time.Duration
	}{
		{name: "below maximum", recheck: 10 * time.Second, wantTimeout: 10 * time.Second},
		{name: "above maximum clamps", recheck: time.Minute, wantTimeout: maxRevalidationTimeout},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			deps := newValidDependencies(t)
			deps.RecheckInterval = tc.recheck
			app, err := New(deps)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if app.revalidateTimeout != tc.wantTimeout {
				t.Fatalf("revalidateTimeout = %s, want %s", app.revalidateTimeout, tc.wantTimeout)
			}
			if app.recheck != tc.recheck {
				t.Fatalf("recheck = %s, want %s", app.recheck, tc.recheck)
			}
		})
	}
}

func TestRoutesSecurityHeadersAndProtectedRoutes(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)
	identity := auth.Identity{Subject: "subject-1", Email: testUserEmail, Name: "Test User"}
	cookie := startTestSession(t, env.auth, identity)

	t.Run("authorized private page has security headers", func(t *testing.T) {
		response, body := requestWithSession(t, http.MethodGet, env.serverURL+"/", cookie, "text/html")
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET / = %d, want 200", response.StatusCode)
		}
		checkSecurityHeaders(t, response)
		if !strings.Contains(body, `<iframe src="/novnc/vnc.html"`) {
			t.Fatalf("GET / did not render the noVNC view:\n%s", body)
		}
	})

	t.Run("login route starts OIDC and has security headers", func(t *testing.T) {
		client := newNoRedirectClient()
		response, err := client.Get(env.serverURL + "/auth/login")
		if err != nil {
			t.Fatalf("GET /auth/login: %v", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusFound {
			t.Fatalf("GET /auth/login = %d, want 302", response.StatusCode)
		}
		checkSecurityHeaders(t, response)
		location, err := url.Parse(response.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse login Location: %v", err)
		}
		if location.Path != "/authorize" {
			t.Fatalf("login Location path = %q, want /authorize", location.Path)
		}
		if location.Query().Get("state") == "" || location.Query().Get("code_challenge") == "" {
			t.Fatalf("login Location is missing state or PKCE: %s", response.Header.Get("Location"))
		}
		cookies := response.Cookies()
		for _, name := range []string{"wa_share_oidc_state", "wa_share_oidc_nonce", "wa_share_oidc_pkce"} {
			if findCookie(cookies, name) == nil {
				t.Fatalf("GET /auth/login did not set %s", name)
			}
		}
		if findCookie(cookies, "wa_share_session") != nil {
			t.Fatal("GET /auth/login set a session cookie")
		}
	})

	t.Run("unauthenticated HTML redirects to login", func(t *testing.T) {
		client := newNoRedirectClient()
		request, err := http.NewRequest(http.MethodGet, env.serverURL+"/", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		request.Header.Set("Accept", "text/html")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("GET / without session: %v", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusFound {
			t.Fatalf("GET / without session = %d, want 302", response.StatusCode)
		}
		if got := response.Header.Get("Location"); got != "/auth/login" {
			t.Fatalf("redirect Location = %q, want /auth/login", got)
		}
	})

	t.Run("unauthenticated API requests get 401", func(t *testing.T) {
		for _, path := range []string{"/", "/downloads", "/websockify", "/novnc/vnc.html"} {
			response, _ := requestWithSession(t, http.MethodGet, env.serverURL+path, nil, "application/json")
			if response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("GET %s without session = %d, want 401", path, response.StatusCode)
			}
		}
	})

	t.Run("noVNC assets are protected and uncached", func(t *testing.T) {
		response, body := requestWithSession(t, http.MethodGet, env.serverURL+"/novnc/vnc.html", cookie, "text/html")
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET /novnc/vnc.html = %d, want 200", response.StatusCode)
		}
		checkSecurityHeaders(t, response)
		if got := response.Header.Get("Cache-Control"); got != "no-cache" {
			t.Fatalf("noVNC Cache-Control = %q, want no-cache", got)
		}
		if !strings.Contains(body, "noVNC") {
			t.Fatalf("GET /novnc/vnc.html did not serve the embedded noVNC page")
		}

		client := newNoRedirectClient()
		request, err := http.NewRequest(http.MethodGet, env.serverURL+"/novnc/", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		request.AddCookie(cookie)
		redirect, err := client.Do(request)
		if err != nil {
			t.Fatalf("GET /novnc/: %v", err)
		}
		defer redirect.Body.Close()
		if redirect.StatusCode != http.StatusFound || redirect.Header.Get("Location") != "/" {
			t.Fatalf("GET /novnc/ = %d %q, want 302 /", redirect.StatusCode, redirect.Header.Get("Location"))
		}
	})
}

func checkSecurityHeaders(t *testing.T, response *http.Response) {
	t.Helper()
	headers := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "SAMEORIGIN",
		"Referrer-Policy":        "no-referrer",
	}
	for name, want := range headers {
		if got := response.Header.Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func TestRequireAuthorized(t *testing.T) {
	type testCase struct {
		name             string
		withSession      bool
		accept           string
		allowed          bool
		authorizerErr    error
		wantStatus       int
		wantLocation     string
		wantBody         string
		wantCalled       bool
		wantSessionValid bool
	}

	tests := []testCase{
		{
			name:         "no session on HTML request",
			withSession:  false,
			accept:       "text/html",
			wantStatus:   http.StatusFound,
			wantLocation: "/auth/login",
			wantCalled:   false,
		},
		{
			name:        "no session on API request",
			withSession: false,
			accept:      "application/json",
			wantStatus:  http.StatusUnauthorized,
			wantBody:    "unauthorized",
			wantCalled:  false,
		},
		{
			name:             "authorization error fails closed",
			withSession:      true,
			accept:           "text/html",
			allowed:          false,
			authorizerErr:    errors.New("directory unavailable"),
			wantStatus:       http.StatusServiceUnavailable,
			wantBody:         "authorization unavailable",
			wantCalled:       false,
			wantSessionValid: true,
		},
		{
			name:             "denied HTML session gets the unauthorized page",
			withSession:      true,
			accept:           "text/html",
			allowed:          false,
			wantStatus:       http.StatusForbidden,
			wantBody:         "not a member of an authorised group",
			wantCalled:       false,
			wantSessionValid: false,
		},
		{
			name:             "denied API session gets 403",
			withSession:      true,
			accept:           "application/json",
			allowed:          false,
			wantStatus:       http.StatusForbidden,
			wantBody:         "forbidden",
			wantCalled:       false,
			wantSessionValid: false,
		},
		{
			name:             "authorized session reaches the handler with identity and session ID",
			withSession:      true,
			accept:           "text/html",
			allowed:          true,
			wantStatus:       http.StatusNoContent,
			wantCalled:       true,
			wantSessionValid: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			authorizer := &fakeAuthorizer{}
			authorizer.setCached(tc.allowed, tc.authorizerErr)
			service := newTestAuthService(t, time.Hour)
			env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)
			identity := auth.Identity{Subject: "subject-1", Email: testUserEmail, Name: "Test User"}
			cookie := startTestSession(t, env.auth, identity)

			var (
				called       bool
				gotIdentity  auth.Identity
				gotSessionID string
			)
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				gotIdentity, _ = auth.IdentityFromRequest(r)
				gotSessionID, _ = auth.SessionIDFromRequest(r)
				w.WriteHeader(http.StatusNoContent)
			})
			handler := env.app.requireAuthorized(inner)

			request := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.accept != "" {
				request.Header.Set("Accept", tc.accept)
			}
			if tc.withSession {
				request.AddCookie(cookie)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)

			response := recorder.Result()
			if response.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", response.StatusCode, tc.wantStatus, recorder.Body.String())
			}
			if tc.wantLocation != "" && response.Header.Get("Location") != tc.wantLocation {
				t.Fatalf("Location = %q, want %q", response.Header.Get("Location"), tc.wantLocation)
			}
			if tc.wantBody != "" && !strings.Contains(recorder.Body.String(), tc.wantBody) {
				t.Fatalf("body = %q, want it to contain %q", recorder.Body.String(), tc.wantBody)
			}
			if called != tc.wantCalled {
				t.Fatalf("inner handler called = %v, want %v", called, tc.wantCalled)
			}
			if tc.wantCalled {
				if gotIdentity != identity {
					t.Fatalf("handler identity = %+v, want %+v", gotIdentity, identity)
				}
				if gotSessionID != cookie.Value {
					t.Fatalf("handler session ID = %q, want %q", gotSessionID, cookie.Value)
				}
			}
			if tc.withSession {
				_, valid := service.SessionByID(cookie.Value)
				if valid != tc.wantSessionValid {
					t.Fatalf("session valid = %v, want %v", valid, tc.wantSessionValid)
				}
			}
		})
	}
}

func TestIndexViewerStates(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)
	identity := auth.Identity{Subject: "subject-1", Email: testUserEmail, Name: "Test User"}
	cookie := startTestSession(t, env.auth, identity)

	response, body := requestWithSession(t, http.MethodGet, env.serverURL+"/", cookie, "text/html")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("idle GET / = %d, want 200", response.StatusCode)
	}
	if !strings.Contains(body, `<iframe src="/novnc/vnc.html"`) {
		t.Fatalf("idle GET / did not embed noVNC:\n%s", body)
	}

	other, ok := env.leases.TryAcquire(lease.Holder{Name: "Other User", Email: "other@example.org"})
	if !ok {
		t.Fatal("could not acquire the lease for the other holder")
	}
	response, body = requestWithSession(t, http.MethodGet, env.serverURL+"/", cookie, "text/html")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("busy GET / = %d, want 200", response.StatusCode)
	}
	if !strings.Contains(body, "Other User is currently working.") {
		t.Fatalf("busy GET / did not name the holder:\n%s", body)
	}
	if strings.Contains(body, `<iframe src="/novnc/vnc.html"`) {
		t.Fatalf("busy GET / still embedded noVNC:\n%s", body)
	}
	env.leases.Release(other)

	own, ok := env.leases.TryAcquire(lease.Holder{Name: "Test User", Email: testUserEmail})
	if !ok {
		t.Fatal("could not acquire the lease for the current user")
	}
	t.Cleanup(func() { env.leases.Release(own) })
	response, body = requestWithSession(t, http.MethodGet, env.serverURL+"/", cookie, "text/html")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("own-session GET / = %d, want 200", response.StatusCode)
	}
	if !strings.Contains(body, "You are currently working in the shared session.") {
		t.Fatalf("own-session GET / did not explain exclusivity:\n%s", body)
	}
}

func TestIndexRequiresIdentityContext(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)

	recorder := httptest.NewRecorder()
	env.app.index(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("index without identity = %d, want 401", recorder.Code)
	}
}

func TestRenderTemplateErrorReturnsInternalError(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)

	recorder := httptest.NewRecorder()
	env.app.render(recorder, httptest.NewRequest(http.MethodGet, "/", nil), http.StatusOK, "viewer.html", struct{}{})
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("render with incompatible data = %d, want 500", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), "internal error") {
		t.Fatalf("render error body = %q, want internal error", recorder.Body.String())
	}
}

func TestRevokeSessionIgnoresEmptyID(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)
	cookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-1", Email: testUserEmail})

	env.app.revokeSession("", auth.Identity{Email: testUserEmail}, "test")
	if _, ok := service.SessionByID(cookie.Value); !ok {
		t.Fatal("revokeSession with an empty ID invalidated a session")
	}
}

func TestWantsHTML(t *testing.T) {
	tests := []struct {
		name   string
		method string
		accept string
		want   bool
	}{
		{name: "GET HTML", method: http.MethodGet, accept: "text/html", want: true},
		{name: "GET browser accept", method: http.MethodGet, accept: "text/html,application/xhtml+xml", want: true},
		{name: "GET JSON", method: http.MethodGet, accept: "application/json", want: false},
		{name: "GET no accept", method: http.MethodGet, accept: "", want: false},
		{name: "POST HTML", method: http.MethodPost, accept: "text/html", want: false},
		{name: "HEAD HTML", method: http.MethodHead, accept: "text/html", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, "/", nil)
			if tc.accept != "" {
				request.Header.Set("Accept", tc.accept)
			}
			if got := wantsHTML(request); got != tc.want {
				t.Fatalf("wantsHTML = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCallbackRejectsLoginFailures(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)

	t.Run("missing state cookie", func(t *testing.T) {
		client := newNoRedirectClient()
		response, err := client.Get(env.serverURL + "/auth/callback?state=missing&code=code")
		if err != nil {
			t.Fatalf("GET callback: %v", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("callback without cookies = %d, want 403", response.StatusCode)
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatalf("read callback body: %v", err)
		}
		if !strings.Contains(string(body), "login failed") {
			t.Fatalf("callback body = %q, want login failed", body)
		}
		if len(service.ListSessions()) != 0 {
			t.Fatal("failed callback created a session")
		}
	})

	t.Run("state mismatch", func(t *testing.T) {
		login := beginServerLogin(t, env.serverURL)
		client := newNoRedirectClient()
		request, err := http.NewRequest(http.MethodGet, env.serverURL+"/auth/callback?state=wrong&code=code", nil)
		if err != nil {
			t.Fatalf("new callback request: %v", err)
		}
		for _, cookie := range login.cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("GET callback: %v", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("callback with mismatched state = %d, want 403", response.StatusCode)
		}
		if len(service.ListSessions()) != 0 {
			t.Fatal("callback with mismatched state created a session")
		}
	})
}

func TestCloseConnectionsClosesActiveBridge(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	authorizer.setFresh(true, nil)
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)

	_, conn := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-1", Email: testUserEmail, Name: "Test User"})
	waitForLease(t, env)

	env.app.CloseConnections()
	assertWebSocketClosed(t, conn)
	waitForLeaseRelease(t, env)
	if ids := env.bridge.ActiveSessionIDs(); len(ids) != 0 {
		t.Fatalf("active sessions after CloseConnections = %v, want none", ids)
	}
}

func waitForLease(t *testing.T, env *testEnv) {
	t.Helper()
	waitFor(t, 2*time.Second, func() bool {
		_, busy := env.leases.Current()
		return busy
	})
}
