package vnc

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/coder/websocket"
)

func startBridgeEnv(t *testing.T) (*Bridge, *lease.Manager, *httptest.Server) {
	t.Helper()
	vncAddr := startFakeVNC(t)
	leases := lease.New()
	bridge := New(vncAddr, leases, time.Minute, time.Second)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sessionID := r.Header.Get("X-Test-Session")
		bridge.ServeWS(w, r, lease.Holder{Name: "Test User", Email: "user@example.org"}, sessionID)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(bridge.CloseAll)
	return bridge, leases, server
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

func bridgeWebsocketURL(server *httptest.Server) string {
	return "ws" + strings.TrimPrefix(server.URL, "http")
}

func dialBridge(ctx context.Context, server *httptest.Server, sessionID string) (*websocket.Conn, *http.Response, error) {
	headers := http.Header{}
	headers.Set("X-Test-Session", sessionID)
	return websocket.Dial(ctx, bridgeWebsocketURL(server), &websocket.DialOptions{HTTPHeader: headers})
}

func dialTestBridge(t *testing.T, server *httptest.Server, sessionID string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, response, err := dialBridge(ctx, server, sessionID)
	if err != nil {
		t.Fatalf("dial bridge: %v (response: %v)", err, response)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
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

func waitForActiveSession(t *testing.T, bridge *Bridge, sessionID string) {
	t.Helper()
	waitFor(t, 2*time.Second, func() bool {
		for _, id := range bridge.ActiveSessionIDs() {
			if id == sessionID {
				return true
			}
		}
		return false
	})
}

func closeAsync(fn func()) chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	return done
}

func waitClosed(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s blocked", what)
	}
}

func TestCloseAllWaitsForHandlersAndReleasesLease(t *testing.T) {
	bridge, leases, server := startBridgeEnv(t)
	dialTestBridge(t, server, "session-1")
	waitForActiveSession(t, bridge, "session-1")
	if _, busy := leases.Current(); !busy {
		t.Fatal("lease was not acquired")
	}

	waitClosed(t, closeAsync(bridge.CloseAll), "CloseAll")
	if _, busy := leases.Current(); busy {
		t.Fatal("lease was still held after CloseAll returned")
	}
	if ids := bridge.ActiveSessionIDs(); len(ids) != 0 {
		t.Fatalf("active sessions after CloseAll = %v, want none", ids)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, response, err := dialBridge(ctx, server, "session-2")
	if err == nil {
		conn.CloseNow()
		t.Fatal("new WebSocket was accepted after CloseAll")
	}
	if response == nil || response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("new WebSocket response = %v, want HTTP 503", response)
	}
}

func TestCloseSessionFencesSameSessionAndReleasesLease(t *testing.T) {
	bridge, leases, server := startBridgeEnv(t)
	dialTestBridge(t, server, "session-1")
	waitForActiveSession(t, bridge, "session-1")

	waitClosed(t, closeAsync(func() { bridge.CloseSession("session-1") }), "CloseSession")
	if _, busy := leases.Current(); busy {
		t.Fatal("lease was still held after CloseSession returned")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, response, err := dialBridge(ctx, server, "session-1")
	if err == nil {
		conn.CloseNow()
		t.Fatal("new WebSocket for a fenced session was accepted")
	}
	if response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("new WebSocket for fenced session = %v, want HTTP 403", response)
	}

	conn2 := dialTestBridge(t, server, "session-2")
	_ = conn2
	waitForActiveSession(t, bridge, "session-2")
	if _, busy := leases.Current(); !busy {
		t.Fatal("lease was not acquired for a different session")
	}
}

func TestCloseAllWithUnresponsiveClientReleasesLeasePromptly(t *testing.T) {
	bridge, leases, server := startBridgeEnv(t)
	dialTestBridge(t, server, "session-1")
	waitForActiveSession(t, bridge, "session-1")
	// The client never reads, so it cannot complete a graceful WebSocket close
	// handshake. Give the handler time to enter the bridge loop.
	time.Sleep(50 * time.Millisecond)

	waitClosed(t, closeAsync(bridge.CloseAll), "CloseAll with unresponsive client")
	if _, busy := leases.Current(); busy {
		t.Fatal("lease was still held after CloseAll returned")
	}
}

func TestConcurrentCloseAndConnectIsFenced(t *testing.T) {
	bridge, leases, server := startBridgeEnv(t)
	dialTestBridge(t, server, "initial")
	waitForActiveSession(t, bridge, "initial")

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			conn, _, err := dialBridge(ctx, server, "concurrent-"+strconv.Itoa(i))
			if err == nil {
				_ = conn.CloseNow()
			}
		}(i)
	}
	time.Sleep(10 * time.Millisecond)
	waitClosed(t, closeAsync(bridge.CloseAll), "CloseAll during concurrent connects")
	wg.Wait()

	if ids := bridge.ActiveSessionIDs(); len(ids) != 0 {
		t.Fatalf("active sessions after concurrent CloseAll = %v, want none", ids)
	}
	if _, busy := leases.Current(); busy {
		t.Fatal("lease was still held after concurrent CloseAll")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, response, err := dialBridge(ctx, server, "late")
	if err == nil {
		conn.CloseNow()
		t.Fatal("new WebSocket was accepted after concurrent CloseAll")
	}
	if response == nil || response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("late WebSocket response = %v, want HTTP 503", response)
	}
}

func TestCloseAllRejectsLateRegistration(t *testing.T) {
	bridge, _, _ := startBridgeEnv(t)
	waitClosed(t, closeAsync(bridge.CloseAll), "CloseAll")
	if _, err := bridge.register("late", func() {}); !errors.Is(err, errBridgeClosed) {
		t.Fatalf("register after CloseAll error = %v, want errBridgeClosed", err)
	}
}
