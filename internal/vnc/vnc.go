package vnc

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/coder/websocket"
)

// sessionFenceTTL bounds the late-registration fence for a session whose
// connections were closed. Revalidation is the backstop for sessions older than
// this fence.
const sessionFenceTTL = 5 * time.Minute

var (
	errBridgeClosed  = errors.New("VNC bridge is closed")
	errSessionClosed = errors.New("VNC session is closed")
)

type Bridge struct {
	addr        string
	leases      *lease.Manager
	maxDuration time.Duration
	dialTimeout time.Duration

	// mu serializes registration, removal and snapshots. It is never held
	// while canceling or waiting for handlers, and no lease-manager lock is
	// taken while holding it.
	mu             sync.Mutex
	closed         bool
	closedSessions map[string]time.Time
	handlers       map[string]map[*handler]struct{}
}

type handler struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func New(addr string, leases *lease.Manager, maxDuration, dialTimeout time.Duration) *Bridge {
	return &Bridge{
		addr:           addr,
		leases:         leases,
		maxDuration:    maxDuration,
		dialTimeout:    dialTimeout,
		closedSessions: make(map[string]time.Time),
		handlers:       make(map[string]map[*handler]struct{}),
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

	handlerCtx, cancelHandler := context.WithCancel(context.Background())
	registered, err := b.register(sessionID, cancelHandler)
	if err != nil {
		cancelHandler()
		if errors.Is(err, errBridgeClosed) {
			http.Error(w, "VNC bridge is shutting down", http.StatusServiceUnavailable)
		} else {
			http.Error(w, "forbidden", http.StatusForbidden)
		}
		return
	}

	var (
		record       *lease.Lease
		tcp          net.Conn
		ws           *websocket.Conn
		conn         net.Conn
		bridgeCancel context.CancelFunc
	)
	// Release the lease before signaling done so CloseSession and CloseAll only
	// return after the lease is available again.
	defer func() {
		if ws != nil {
			// CloseNow avoids waiting for a graceful close handshake from an
			// unresponsive client, which would delay lease release. The bridge
			// is already tearing down; a close error is not actionable.
			_ = ws.CloseNow()
		}
		if conn != nil {
			_ = conn.Close()
		}
		if tcp != nil {
			_ = tcp.Close()
		}
		if bridgeCancel != nil {
			bridgeCancel()
		}
		cancelHandler()
		if record != nil {
			b.leases.Release(record)
		}
		b.unregister(sessionID, registered)
		close(registered.done)
	}()

	if status := b.closedStatus(sessionID); status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}

	record, ok := b.leases.TryAcquire(holder)
	if !ok {
		http.Error(w, "shared session is already in use", http.StatusConflict)
		return
	}

	if status := b.closedStatus(sessionID); status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}

	dialCtx, cancelDial := context.WithTimeout(handlerCtx, b.dialTimeout)
	tcp, err = (&net.Dialer{}).DialContext(dialCtx, "tcp", b.addr)
	cancelDial()
	if err != nil {
		if status := b.closedStatus(sessionID); status != 0 {
			http.Error(w, http.StatusText(status), status)
			return
		}
		log.Printf("vnc: connect to %s: %v", b.addr, err)
		http.Error(w, "VNC server unavailable", http.StatusBadGateway)
		return
	}

	if status := b.closedStatus(sessionID); status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}

	ws, err = websocket.Accept(w, r, nil)
	if err != nil {
		// Accept has already written the HTTP error response.
		log.Printf("vnc: accept websocket: %v", err)
		return
	}
	if b.closedStatus(sessionID) != 0 {
		return
	}

	// RFB messages frequently exceed the library's 32 KiB default.
	ws.SetReadLimit(-1)

	// Do not derive this context from r.Context(): net/http documents that its
	// request context is not reliable after a connection has been hijacked.
	// Deriving it from handlerCtx lets CloseSession/CloseAll cancel the bridge.
	ctx, cancel := context.WithTimeout(handlerCtx, b.maxDuration)
	bridgeCancel = cancel
	conn = websocket.NetConn(ctx, ws, websocket.MessageBinary)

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

func (b *Bridge) register(sessionID string, cancel context.CancelFunc) (*handler, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, errBridgeClosed
	}
	now := time.Now()
	b.pruneClosedSessionsLocked(now)
	if _, closed := b.closedSessions[sessionID]; closed {
		return nil, errSessionClosed
	}
	h := &handler{cancel: cancel, done: make(chan struct{})}
	connections := b.handlers[sessionID]
	if connections == nil {
		connections = make(map[*handler]struct{})
		b.handlers[sessionID] = connections
	}
	connections[h] = struct{}{}
	return h, nil
}

func (b *Bridge) unregister(sessionID string, h *handler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	connections := b.handlers[sessionID]
	delete(connections, h)
	if len(connections) == 0 {
		delete(b.handlers, sessionID)
	}
}

// CloseSession fences new registrations for sessionID, cancels every active
// handler and waits for those handlers to release their leases.
func (b *Bridge) CloseSession(sessionID string) {
	if sessionID == "" {
		return
	}
	b.mu.Lock()
	now := time.Now()
	b.pruneClosedSessionsLocked(now)
	if !b.closed {
		b.closedSessions[sessionID] = now.Add(sessionFenceTTL)
	}
	handlers := b.handlersForSessionLocked(sessionID)
	b.mu.Unlock()

	cancelHandlers(handlers)
	waitHandlers(handlers)
}

// ActiveSessionIDs returns the session IDs that currently have a VNC
// WebSocket handler, including connections still between the lease and the
// browser upgrade.
func (b *Bridge) ActiveSessionIDs() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	ids := make([]string, 0, len(b.handlers))
	for id := range b.handlers {
		ids = append(ids, id)
	}
	return ids
}

// CloseAll closes the bridge to new handlers, cancels every active handler and
// waits for them to exit and release their leases. It is used during clean
// shutdown.
func (b *Bridge) CloseAll() {
	b.mu.Lock()
	b.closed = true
	var handlers []*handler
	for _, connections := range b.handlers {
		for h := range connections {
			handlers = append(handlers, h)
		}
	}
	b.mu.Unlock()

	cancelHandlers(handlers)
	waitHandlers(handlers)
}

func (b *Bridge) handlersForSessionLocked(sessionID string) []*handler {
	connections := b.handlers[sessionID]
	handlers := make([]*handler, 0, len(connections))
	for h := range connections {
		handlers = append(handlers, h)
	}
	return handlers
}

func (b *Bridge) pruneClosedSessionsLocked(now time.Time) {
	for id, expires := range b.closedSessions {
		if !now.Before(expires) {
			delete(b.closedSessions, id)
		}
	}
}

func cancelHandlers(handlers []*handler) {
	for _, h := range handlers {
		h.cancel()
	}
}

func waitHandlers(handlers []*handler) {
	for _, h := range handlers {
		<-h.done
	}
}

func (b *Bridge) closedStatus(sessionID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return http.StatusServiceUnavailable
	}
	b.pruneClosedSessionsLocked(time.Now())
	if _, ok := b.closedSessions[sessionID]; ok {
		return http.StatusForbidden
	}
	return 0
}
