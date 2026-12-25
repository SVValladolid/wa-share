package vnc

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

var busy sync.Mutex

func vnc(w http.ResponseWriter, r *http.Request) {
	// check the OIDC session here
	if !busy.TryLock() {
		http.Error(w, "session in use", http.StatusConflict)
		return
	}
	defer busy.Unlock()

	ws, err := websocket.Accept(w, r, nil) // rejects cross-origin by default
	if err != nil {
		return
	}
	defer ws.CloseNow()

	tcp, err := net.Dial("tcp", "127.0.0.1:5900")
	if err != nil {
		return
	}
	defer tcp.Close()

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute) // max lease
	defer cancel()
	conn := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	defer conn.Close()

	done := make(chan struct{}, 2)
	go func() { io.Copy(tcp, conn); done <- struct{}{} }()
	go func() { io.Copy(conn, tcp); done <- struct{}{} }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
