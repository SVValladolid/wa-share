package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SVValladolid/wa-share/internal/auth"
	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/SVValladolid/wa-share/internal/vnc"
	"github.com/coder/websocket"
)

const (
	testAllowedGroup = "wa-share-users@example.org"
	testUserEmail    = "person@example.org"
)

type fakeGroupDirectory struct {
	mu      sync.Mutex
	members map[string][]string
	err     error
	calls   int

	blockNext    bool
	blockStarted chan struct{}
	blockRelease chan struct{}
}

func (f *fakeGroupDirectory) IsGroupMember(_ context.Context, group, email string) (bool, error) {
	f.mu.Lock()
	f.calls++
	block := f.blockNext
	if block {
		f.blockNext = false
	}
	started := f.blockStarted
	release := f.blockRelease
	f.blockStarted = nil
	f.blockRelease = nil
	members := append([]string(nil), f.members[group]...)
	err := f.err
	f.mu.Unlock()

	if block {
		if started != nil {
			close(started)
		}
		// Intentionally ignore the context to model a hung directory/token call.
		<-release
	}
	if err != nil {
		return false, err
	}
	for _, member := range members {
		if strings.EqualFold(strings.TrimSpace(member), strings.TrimSpace(email)) {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeGroupDirectory) setMembers(group string, members []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.members[group] = members
}

func (f *fakeGroupDirectory) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeGroupDirectory) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeGroupDirectory) armBlock() (<-chan struct{}, func()) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	f.mu.Lock()
	f.blockNext = true
	f.blockStarted = started
	f.blockRelease = release
	f.mu.Unlock()
	return started, func() { once.Do(func() { close(release) }) }
}

type testEnv struct {
	serverURL    string
	auth         *auth.Service
	leases       *lease.Manager
	bridge       *vnc.Bridge
	app          *Server
	downloadsDir string
}

func newTestEnv(t *testing.T, directory auth.GroupMembershipSource, recheck, sessionTTL time.Duration) *testEnv {
	t.Helper()
	service := newTestAuthService(t, sessionTTL)
	authorizer, err := auth.NewGroupAuthorizer(directory, auth.GroupAuthorizerConfig{
		Groups:        []string{testAllowedGroup},
		CacheTTL:      time.Hour,
		SourceTimeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGroupAuthorizer: %v", err)
	}
	return newTestEnvWithDependencies(t, service, authorizer, recheck)
}

func newTestEnvWithDependencies(t *testing.T, service *auth.Service, authorizer auth.ServerAuthorizer, recheck time.Duration) *testEnv {
	t.Helper()
	leases := lease.New()
	bridge := vnc.New(startFakeVNC(t), leases, time.Minute, time.Second)

	downloadsDir := t.TempDir()
	downloads, err := os.OpenRoot(downloadsDir)
	if err != nil {
		t.Fatalf("open downloads root: %v", err)
	}
	t.Cleanup(func() { _ = downloads.Close() })

	app, err := New(Dependencies{
		Auth:            service,
		Authorizer:      authorizer,
		Lease:           leases,
		Bridge:          bridge,
		Downloads:       downloads,
		RecheckInterval: recheck,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	httpServer := httptest.NewServer(app.Routes())
	t.Cleanup(httpServer.Close)
	return &testEnv{
		serverURL:    httpServer.URL,
		auth:         service,
		leases:       leases,
		bridge:       bridge,
		app:          app,
		downloadsDir: downloadsDir,
	}
}

func newTestAuthService(t *testing.T, sessionTTL time.Duration) *auth.Service {
	t.Helper()
	var issuer string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuer,
			"authorization_endpoint":                issuer + "/authorize",
			"token_endpoint":                        issuer + "/token",
			"jwks_uri":                              issuer + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}))
	t.Cleanup(provider.Close)
	issuer = provider.URL

	service, err := auth.New(context.Background(), auth.Config{
		Issuer:        issuer,
		ClientID:      "test-client",
		ClientSecret:  "test-secret",
		RedirectURL:   "http://localhost/auth/callback",
		Scopes:        []string{"openid", "email", "profile"},
		SessionTTL:    sessionTTL,
		SecureCookies: false,
	})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	return service
}

func startTestSession(t *testing.T, service *auth.Service, identity auth.Identity) *http.Cookie {
	t.Helper()
	recorder := httptest.NewRecorder()
	service.StartSession(recorder, identity)
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == "wa_share_session" {
			return cookie
		}
	}
	t.Fatal("StartSession did not set a session cookie")
	return nil
}

func startFakeVNC(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake VNC: %v", err)
	}
	var mu sync.Mutex
	var connections []net.Conn
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connections = append(connections, conn)
			mu.Unlock()
			go func() {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range connections {
			_ = conn.Close()
		}
	})
	return listener.Addr().String()
}

func websocketURL(httpURL string) string {
	return "ws" + strings.TrimPrefix(httpURL, "http") + "/websockify"
}

func waitFor(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition was not met before timeout")
}

func startMonitor(t *testing.T, env *testEnv) {
	t.Helper()
	monitorCtx, stopMonitor := context.WithCancel(context.Background())
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		env.app.MonitorSessions(monitorCtx)
	}()
	t.Cleanup(func() {
		stopMonitor()
		<-monitorDone
	})
}

func connectTestWebSocket(t *testing.T, env *testEnv, identity auth.Identity) (*http.Cookie, *websocket.Conn) {
	t.Helper()
	cookie := startTestSession(t, env.auth, identity)
	headers := http.Header{}
	headers.Set("Cookie", cookie.String())
	headers.Set("Origin", env.serverURL)
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDial()
	conn, response, err := websocket.Dial(dialCtx, websocketURL(env.serverURL), &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatalf("dial WebSocket: %v (response: %v)", err, response)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	waitFor(t, 2*time.Second, func() bool {
		for _, sessionID := range env.bridge.ActiveSessionIDs() {
			if sessionID == cookie.Value {
				return true
			}
		}
		return false
	})
	return cookie, conn
}

func assertLeaseHeld(t *testing.T, env *testEnv, email string) {
	t.Helper()
	current, busy := env.leases.Current()
	if !busy || current.Holder.Email != email {
		t.Fatalf("lease = %+v, %v; want held by %s", current, busy, email)
	}
}

func waitForLeaseRelease(t *testing.T, env *testEnv) {
	t.Helper()
	waitFor(t, 5*time.Second, func() bool {
		_, busy := env.leases.Current()
		return !busy
	})
}

// assertWebSocketClosed fails if the read times out; a timeout is not evidence
// that revocation closed the connection.
func assertWebSocketClosed(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	readCtx, cancelRead := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelRead()
	_, _, err := conn.Read(readCtx)
	if err == nil {
		t.Fatal("WebSocket stayed open")
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("WebSocket was not closed before the read timeout: %v", err)
	}
}

func requestWithSession(t *testing.T, method, url string, cookie *http.Cookie, accept string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return response, string(body)
}

func TestActiveWebSocketRevokedWhenAuthorizationIsDenied(t *testing.T) {
	directory := &fakeGroupDirectory{members: map[string][]string{
		testAllowedGroup: {testUserEmail},
	}}
	env := newTestEnv(t, directory, 20*time.Millisecond, time.Hour)
	startMonitor(t, env)
	cookie, conn := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-1", Email: testUserEmail, Name: "Test User"})
	assertLeaseHeld(t, env, testUserEmail)

	directory.setMembers(testAllowedGroup, nil)

	assertWebSocketClosed(t, conn)
	waitForLeaseRelease(t, env)
	if sessions := env.auth.ListSessions(); len(sessions) != 0 {
		t.Fatalf("sessions after revocation = %d, want 0", len(sessions))
	}

	// The invalidated session must not be able to open a new WebSocket.
	headers := http.Header{}
	headers.Set("Cookie", cookie.String())
	headers.Set("Origin", env.serverURL)
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDial()
	newConn, newResponse, err := websocket.Dial(dialCtx, websocketURL(env.serverURL), &websocket.DialOptions{HTTPHeader: headers})
	if err == nil {
		newConn.CloseNow()
		t.Fatal("new WebSocket with an invalidated session was accepted")
	}
	if newResponse == nil || newResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("new WebSocket response = %v, want HTTP 401", newResponse)
	}
}

func TestActiveWebSocketRevokedWhenSessionExpires(t *testing.T) {
	directory := &fakeGroupDirectory{members: map[string][]string{
		testAllowedGroup: {testUserEmail},
	}}
	env := newTestEnv(t, directory, 20*time.Millisecond, time.Second)
	startMonitor(t, env)
	_, conn := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-3", Email: testUserEmail})

	assertWebSocketClosed(t, conn)
	waitForLeaseRelease(t, env)
	if sessions := env.auth.ListSessions(); len(sessions) != 0 {
		t.Fatalf("sessions after expiry = %d, want 0", len(sessions))
	}
}

func TestWebSocketFreshCheckRejectsRemovedMemberWithPrimedCache(t *testing.T) {
	directory := &fakeGroupDirectory{members: map[string][]string{
		testAllowedGroup: {testUserEmail},
	}}
	env := newTestEnv(t, directory, time.Minute, time.Hour)
	cookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-4", Email: testUserEmail})

	// Prime the positive authorization cache through an ordinary request.
	response, _ := requestWithSession(t, http.MethodGet, env.serverURL+"/", cookie, "text/html")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("initial GET / = %d, want 200", response.StatusCode)
	}
	directory.setMembers(testAllowedGroup, nil)
	response, _ = requestWithSession(t, http.MethodGet, env.serverURL+"/", cookie, "text/html")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("cached GET / after removal = %d, want 200 within cache TTL", response.StatusCode)
	}

	// No monitor is running. The new WebSocket must still perform a fresh
	// check, reject the removed member, invalidate the session and not take
	// the lease.
	headers := http.Header{}
	headers.Set("Cookie", cookie.String())
	headers.Set("Origin", env.serverURL)
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDial()
	conn, dialResponse, err := websocket.Dial(dialCtx, websocketURL(env.serverURL), &websocket.DialOptions{HTTPHeader: headers})
	if err == nil {
		conn.CloseNow()
		t.Fatal("new WebSocket with a removed member was accepted")
	}
	if dialResponse == nil || dialResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("new WebSocket response = %v, want HTTP 403", dialResponse)
	}
	if _, busy := env.leases.Current(); busy {
		t.Fatal("lease was acquired for a removed member")
	}
	if sessions := env.auth.ListSessions(); len(sessions) != 0 {
		t.Fatalf("sessions after fresh denial = %d, want 0", len(sessions))
	}
}

func TestDirectoryErrorRevokesActiveSessionAndMonitorContinues(t *testing.T) {
	directory := &fakeGroupDirectory{members: map[string][]string{
		testAllowedGroup: {testUserEmail},
	}}
	env := newTestEnv(t, directory, 20*time.Millisecond, time.Hour)
	startMonitor(t, env)
	_, conn := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-5", Email: testUserEmail})
	assertLeaseHeld(t, env, testUserEmail)

	directory.setError(errors.New("directory unavailable"))

	assertWebSocketClosed(t, conn)
	waitForLeaseRelease(t, env)
	if sessions := env.auth.ListSessions(); len(sessions) != 0 {
		t.Fatalf("sessions after directory error = %d, want 0", len(sessions))
	}

	// The monitor must keep ticking after a failed cycle.
	directory.setError(nil)
	_, conn2 := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-6", Email: testUserEmail})
	assertLeaseHeld(t, env, testUserEmail)
	before := directory.callCount()
	waitFor(t, 2*time.Second, func() bool { return directory.callCount() > before })
	waitFor(t, 2*time.Second, func() bool { return directory.callCount() > before+1 })
	assertLeaseHeld(t, env, testUserEmail)

	directory.setMembers(testAllowedGroup, nil)
	assertWebSocketClosed(t, conn2)
	waitForLeaseRelease(t, env)
}

func TestMonitorContinuesAfterBlockingSource(t *testing.T) {
	directory := &fakeGroupDirectory{members: map[string][]string{
		testAllowedGroup: {testUserEmail},
	}}
	env := newTestEnv(t, directory, 20*time.Millisecond, time.Hour)
	startMonitor(t, env)
	_, conn := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-7", Email: testUserEmail})
	assertLeaseHeld(t, env, testUserEmail)

	started, releaseBlocked := directory.armBlock()
	t.Cleanup(releaseBlocked)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("monitor did not call the blocking directory source")
	}

	assertWebSocketClosed(t, conn)
	waitForLeaseRelease(t, env)
	if sessions := env.auth.ListSessions(); len(sessions) != 0 {
		t.Fatalf("sessions after blocked lookup = %d, want 0", len(sessions))
	}
	releaseBlocked()

	// Later cycles must still be able to revalidate a new connection.
	_, conn2 := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-8", Email: testUserEmail})
	assertLeaseHeld(t, env, testUserEmail)
	before := directory.callCount()
	waitFor(t, 2*time.Second, func() bool { return directory.callCount() > before })
	assertLeaseHeld(t, env, testUserEmail)

	directory.setMembers(testAllowedGroup, nil)
	assertWebSocketClosed(t, conn2)
	waitForLeaseRelease(t, env)
}

func TestWebSocketRequiresCurrentAuthorization(t *testing.T) {
	directory := &fakeGroupDirectory{members: map[string][]string{}}
	env := newTestEnv(t, directory, time.Minute, time.Hour)
	cookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-2", Email: testUserEmail})

	headers := http.Header{}
	headers.Set("Cookie", cookie.String())
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDial()
	conn, response, err := websocket.Dial(dialCtx, websocketURL(env.serverURL), &websocket.DialOptions{HTTPHeader: headers})
	if err == nil {
		conn.CloseNow()
		t.Fatal("WebSocket for a non-member was accepted")
	}
	if response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("WebSocket response = %v, want HTTP 403", response)
	}
	if _, busy := env.leases.Current(); busy {
		t.Fatal("lease was acquired for a non-member")
	}
}

func TestDownloadsExcludeHiddenAndPartialFiles(t *testing.T) {
	directory := &fakeGroupDirectory{members: map[string][]string{
		testAllowedGroup: {testUserEmail},
	}}
	env := newTestEnv(t, directory, time.Minute, time.Hour)
	for name, contents := range map[string]string{
		"ok.txt":             "ok",
		".hidden":            "hidden",
		"partial.crdownload": "partial",
	} {
		if err := os.WriteFile(filepath.Join(env.downloadsDir, name), []byte(contents), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(env.downloadsDir, "nested"), 0o700); err != nil {
		t.Fatalf("create nested directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(env.downloadsDir, "nested", ".hidden"), []byte("nested"), 0o600); err != nil {
		t.Fatalf("write nested hidden file: %v", err)
	}
	cookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-9", Email: testUserEmail})

	response, body := requestWithSession(t, http.MethodGet, env.serverURL+"/downloads/ok.txt", cookie, "")
	if response.StatusCode != http.StatusOK || body != "ok" {
		t.Fatalf("GET visible download = %d %q, want 200 ok", response.StatusCode, body)
	}
	for _, name := range []string{".hidden", "partial.crdownload", "nested%2F.hidden"} {
		response, _ := requestWithSession(t, http.MethodGet, env.serverURL+"/downloads/"+name, cookie, "")
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", name, response.StatusCode)
		}
	}
}
