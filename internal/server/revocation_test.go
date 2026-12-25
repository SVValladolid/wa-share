package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
}

func (f *fakeGroupDirectory) ListGroupMemberEmails(_ context.Context, group string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.members[group]...), nil
}

func (f *fakeGroupDirectory) setMembers(group string, members []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.members[group] = members
}

type testEnv struct {
	serverURL string
	auth      *auth.Service
	leases    *lease.Manager
	bridge    *vnc.Bridge
	app       *Server
}

func newTestEnv(t *testing.T, directory auth.GroupMembershipSource, recheck, sessionTTL time.Duration) *testEnv {
	t.Helper()
	service := newTestAuthService(t, sessionTTL)
	leases := lease.New()
	bridge := vnc.New(startFakeVNC(t), leases, time.Minute, time.Second)
	downloads, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatalf("open downloads root: %v", err)
	}
	t.Cleanup(func() { _ = downloads.Close() })

	authorizer, err := auth.NewGroupAuthorizer(directory, auth.GroupAuthorizerConfig{
		Groups:   []string{testAllowedGroup},
		CacheTTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewGroupAuthorizer: %v", err)
	}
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
		serverURL: httpServer.URL,
		auth:      service,
		leases:    leases,
		bridge:    bridge,
		app:       app,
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

func TestActiveWebSocketRevokedWhenAuthorizationIsDenied(t *testing.T) {
	directory := &fakeGroupDirectory{members: map[string][]string{
		testAllowedGroup: {testUserEmail},
	}}
	env := newTestEnv(t, directory, 20*time.Millisecond, time.Hour)
	identity := auth.Identity{Subject: "subject-1", Email: testUserEmail, Name: "Test User"}
	cookie := startTestSession(t, env.auth, identity)
	startMonitor(t, env)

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
	if current, busy := env.leases.Current(); !busy || current.Holder.Email != testUserEmail {
		t.Fatalf("lease = %+v, %v; want held by %s", current, busy, testUserEmail)
	}

	directory.setMembers(testAllowedGroup, nil)

	readCtx, cancelRead := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelRead()
	if _, _, err := conn.Read(readCtx); err == nil {
		t.Fatal("active WebSocket stayed open after authorization was denied")
	}
	waitFor(t, 5*time.Second, func() bool {
		_, busy := env.leases.Current()
		return !busy
	})
	if sessions := env.auth.ListSessions(); len(sessions) != 0 {
		t.Fatalf("sessions after revocation = %d, want 0", len(sessions))
	}

	// The invalidated session must not be able to open a new WebSocket.
	dialCtx2, cancelDial2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDial2()
	newConn, newResponse, err := websocket.Dial(dialCtx2, websocketURL(env.serverURL), &websocket.DialOptions{HTTPHeader: headers})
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
	cookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-3", Email: testUserEmail})
	startMonitor(t, env)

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

	readCtx, cancelRead := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelRead()
	if _, _, err := conn.Read(readCtx); err == nil {
		t.Fatal("active WebSocket stayed open after the session expired")
	}
	waitFor(t, 2*time.Second, func() bool {
		_, busy := env.leases.Current()
		return !busy
	})
	if sessions := env.auth.ListSessions(); len(sessions) != 0 {
		t.Fatalf("sessions after expiry = %d, want 0", len(sessions))
	}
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
