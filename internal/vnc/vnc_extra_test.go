package vnc

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/coder/websocket"
)

func TestServeWSRequiresHolderAndSession(t *testing.T) {
	bridge := New("127.0.0.1:0", lease.New(), time.Minute, time.Second)
	t.Cleanup(bridge.CloseAll)

	tests := []struct {
		name      string
		holder    lease.Holder
		sessionID string
	}{
		{name: "missing holder email", holder: lease.Holder{Name: "Test User"}, sessionID: "session-1"},
		{name: "missing session", holder: lease.Holder{Name: "Test User", Email: "user@example.org"}, sessionID: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "/websockify", nil)
			bridge.ServeWS(recorder, request, tc.holder, tc.sessionID)
			if recorder.Code != http.StatusUnauthorized {
				t.Fatalf("ServeWS status = %d, want %d", recorder.Code, http.StatusUnauthorized)
			}
			if _, busy := bridge.leases.Current(); busy {
				t.Fatal("ServeWS acquired a lease for an incomplete holder")
			}
			if ids := bridge.ActiveSessionIDs(); len(ids) != 0 {
				t.Fatalf("active sessions = %v, want none", ids)
			}
		})
	}
}

func TestServeWSRejectsSecondHolder(t *testing.T) {
	bridge, leases, server := startBridgeEnv(t)
	first := dialTestBridge(t, server, "session-1")
	waitForActiveSession(t, bridge, "session-1")
	waitFor(t, 2*time.Second, func() bool {
		_, busy := leases.Current()
		return busy
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	second, response, err := dialBridge(ctx, server, "session-2")
	if err == nil {
		second.CloseNow()
		t.Fatal("second WebSocket was accepted while the lease was held")
	}
	if response == nil || response.StatusCode != http.StatusConflict {
		t.Fatalf("second WebSocket response = %v, want HTTP 409", response)
	}
	waitFor(t, 2*time.Second, func() bool {
		for _, id := range bridge.ActiveSessionIDs() {
			if id == "session-2" {
				return false
			}
		}
		return true
	})
	current, busy := leases.Current()
	if !busy || current.Holder.Email != "user@example.org" {
		t.Fatalf("lease = %+v, %v; want the first holder", current, busy)
	}
	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelWrite()
	if err := first.Write(writeCtx, websocket.MessageBinary, []byte("still-open")); err != nil {
		t.Fatalf("first WebSocket write after rejected second connection: %v", err)
	}
}

func TestServeWSReturnsBadGatewayWhenVNCDown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	leases := lease.New()
	bridge := New(addr, leases, time.Minute, time.Second)
	t.Cleanup(bridge.CloseAll)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bridge.ServeWS(w, r, lease.Holder{Name: "Test User", Email: "user@example.org"}, r.Header.Get("X-Test-Session"))
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, response, err := dialBridge(ctx, server, "session-1")
	if err == nil {
		conn.CloseNow()
		t.Fatal("WebSocket was accepted even though VNC was unavailable")
	}
	if response == nil || response.StatusCode != http.StatusBadGateway {
		t.Fatalf("WebSocket response = %v, want HTTP 502", response)
	}
	waitFor(t, 2*time.Second, func() bool {
		_, busy := leases.Current()
		return !busy && len(bridge.ActiveSessionIDs()) == 0
	})
	if status := bridge.closedStatus("session-1"); status != 0 {
		t.Fatalf("session was fenced after a VNC connection failure: status %d", status)
	}
}

func TestServeWSRejectsCrossOrigin(t *testing.T) {
	bridge, leases, server := startBridgeEnv(t)

	headers := http.Header{}
	headers.Set("X-Test-Session", "session-origin")
	headers.Set("Origin", "http://evil.example")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, response, err := websocket.Dial(ctx, bridgeWebsocketURL(server), &websocket.DialOptions{HTTPHeader: headers})
	if err == nil {
		conn.CloseNow()
		t.Fatal("cross-origin WebSocket was accepted")
	}
	if response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin WebSocket response = %v, want HTTP 403", response)
	}
	waitFor(t, 2*time.Second, func() bool {
		_, busy := leases.Current()
		return !busy && len(bridge.ActiveSessionIDs()) == 0
	})
}

func TestClosedStatusAndFencePruning(t *testing.T) {
	bridge := New("127.0.0.1:0", lease.New(), time.Minute, time.Second)

	bridge.CloseSession("fenced")
	if status := bridge.closedStatus("fenced"); status != http.StatusForbidden {
		t.Fatalf("closedStatus(fenced) = %d, want %d", status, http.StatusForbidden)
	}
	if _, err := bridge.register("fenced", func() {}); !errors.Is(err, errSessionClosed) {
		t.Fatalf("register(fenced) error = %v, want errSessionClosed", err)
	}

	bridge.mu.Lock()
	bridge.closedSessions["fenced"] = time.Now().Add(-time.Second)
	bridge.mu.Unlock()
	if status := bridge.closedStatus("fenced"); status != 0 {
		t.Fatalf("closedStatus(expired fence) = %d, want 0", status)
	}
	bridge.mu.Lock()
	_, stillFenced := bridge.closedSessions["fenced"]
	closed := bridge.closed
	bridge.mu.Unlock()
	if stillFenced {
		t.Fatal("expired session fence was not pruned")
	}
	if closed {
		t.Fatal("bridge is closed before CloseAll")
	}

	bridge.CloseAll()
	if status := bridge.closedStatus("anything"); status != http.StatusServiceUnavailable {
		t.Fatalf("closedStatus after CloseAll = %d, want %d", status, http.StatusServiceUnavailable)
	}
}

func TestCloseSessionEmptyAndAfterCloseAll(t *testing.T) {
	bridge := New("127.0.0.1:0", lease.New(), time.Minute, time.Second)
	bridge.CloseSession("")
	bridge.mu.Lock()
	_, fenced := bridge.closedSessions[""]
	closed := bridge.closed
	bridge.mu.Unlock()
	if fenced || closed {
		t.Fatalf("CloseSession(\"\") fenced=%v closed=%v; want no effect", fenced, closed)
	}

	bridge.CloseAll()
	bridge.CloseSession("later")
	bridge.mu.Lock()
	_, fenced = bridge.closedSessions["later"]
	bridge.mu.Unlock()
	if fenced {
		t.Fatal("CloseSession recorded a fence after CloseAll")
	}
}
