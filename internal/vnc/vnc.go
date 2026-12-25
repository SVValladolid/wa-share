package vnc

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/coder/websocket"
)

type Bridge struct {
	addr        string
	leases      *lease.Manager
	maxDuration time.Duration
	dialTimeout time.Duration
}

func New(addr string, leases *lease.Manager, maxDuration, dialTimeout time.Duration) *Bridge {
	return &Bridge{
		addr:        addr,
		leases:      leases,
		maxDuration: maxDuration,
		dialTimeout: dialTimeout,
	}
}

// ServeWS bridges a WebSocket to the loopback VNC server.
//
// Callers MUST authenticate and authorize the request before calling this
// method. The HTTP route is wrapped in the server's authorization middleware;
// this check is repeated defensively so an unauthenticated holder never reaches
// the lease or VNC server.
func (b *Bridge) ServeWS(w http.ResponseWriter, r *http.Request, holder lease.Holder) {
	if holder.Email == "" {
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

	conn := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	defer conn.Close()

	// TODO(extension): keep a handle to this connection so membership
	// revocation can cancel ctx and close the active WebSocket proactively.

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
