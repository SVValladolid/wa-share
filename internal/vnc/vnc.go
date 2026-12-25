package vnc

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/coder/websocket"
)

type Bridge struct {
	addr        string
	leases      *lease.Manager
	maxDuration time.Duration
	dialTimeout time.Duration

	mu     sync.Mutex
	active map[string]map[*activeConnection]struct{}
}

type activeConnection struct {
	cancel context.CancelFunc
}

func New(addr string, leases *lease.Manager, maxDuration, dialTimeout time.Duration) *Bridge {
	return &Bridge{
		addr:        addr,
		leases:      leases,
		maxDuration: maxDuration,
		dialTimeout: dialTimeout,
		active:      make(map[string]map[*activeConnection]struct{}),
	}
}

// ServeWS bridges a WebSocket to the loopback VNC server.
//
// Callers MUST authenticate and authorize the request before calling this
// method. The HTTP route is wrapped in the server's authorization middleware;
// this check is repeated defensively so an unauthenticated holder never reaches
// the lease or VNC server. The sessionID associates the connection with a
// server-side session so an authorizer revoker can close it.
func (b *Bridge) ServeWS(w http.ResponseWriter, r *http.Request, holder lease.Holder, sessionID string) {
	if holder.Email == "" || sessionID == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	record, ok := b.leases.TryAcquire(holder)
	if !ok {
		http.Error(w, "shared session is already in use", http.StatusConflict)
		return
	}
	defer b.leases.Release(record)

	dialCtx, cancelDial := context.WithTimeout(r.Context(), b.dialTimeout)
	defer cancelDial()
	tcp, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", b.addr)
	if err != nil {
		log.Printf("vnc: connect to %s: %v", b.addr, err)
		http.Error(w, "VNC server unavailable", http.StatusBadGateway)
		return
	}
	defer tcp.Close()

	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		// Accept has already written the HTTP error response.
		log.Printf("vnc: accept websocket: %v", err)
		return
	}
	defer ws.CloseNow()

	// RFB messages frequently exceed the library's 32 KiB default.
	ws.SetReadLimit(-1)

	// Do not derive this context from r.Context(): net/http documents that its
	// request context is not reliable after a connection has been hijacked.
	ctx, cancel := context.WithTimeout(context.Background(), b.maxDuration)
	defer cancel()

	tracked := b.track(sessionID, cancel)
	defer b.untrack(sessionID, tracked)

	conn := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	defer conn.Close()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(tcp, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, tcp)
		done <- struct{}{}
	}()

	select {
	case <-ctx.Done():
	case <-done:
	}
}

func (b *Bridge) track(sessionID string, cancel context.CancelFunc) *activeConnection {
	b.mu.Lock()
	defer b.mu.Unlock()
	connection := &activeConnection{cancel: cancel}
	connections := b.active[sessionID]
	if connections == nil {
		connections = make(map[*activeConnection]struct{})
		b.active[sessionID] = connections
	}
	connections[connection] = struct{}{}
	return connection
}

func (b *Bridge) untrack(sessionID string, connection *activeConnection) {
	b.mu.Lock()
	defer b.mu.Unlock()
	connections := b.active[sessionID]
	delete(connections, connection)
	if len(connections) == 0 {
		delete(b.active, sessionID)
	}
}

// CloseSession cancels every active WebSocket associated with sessionID. The
// bridge handlers close both directions and release their leases on exit.
func (b *Bridge) CloseSession(sessionID string) {
	b.mu.Lock()
	var cancels []context.CancelFunc
	for connection := range b.active[sessionID] {
		cancels = append(cancels, connection.cancel)
	}
	b.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// ActiveSessionIDs returns the session IDs that currently have an active
// WebSocket bridge.
func (b *Bridge) ActiveSessionIDs() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	ids := make([]string, 0, len(b.active))
	for id := range b.active {
		ids = append(ids, id)
	}
	return ids
}

// CloseAll cancels every active WebSocket bridge. It is used during clean
// shutdown.
func (b *Bridge) CloseAll() {
	b.mu.Lock()
	var cancels []context.CancelFunc
	for _, connections := range b.active {
		for connection := range connections {
			cancels = append(cancels, connection.cancel)
		}
	}
	b.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}
