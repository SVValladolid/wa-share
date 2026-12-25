package server

import (
	"html/template"
	"net/http"
	"os"
)

// internal/server/server.go
var downloadsTmpl = template.Must(
	template.ParseFS(web.FS, "templates/downloads.html"))

type Server struct {
	downloads *os.Root // os.OpenRoot(dir): can't escape it (Go 1.24+)
	busy      func() bool
}

func (s *Server) Routes() http.Handler {
	private := http.NewServeMux()
	private.HandleFunc("GET /{$}", s.index) // {$} = exactly "/"
	private.HandleFunc("GET /downloads", s.list)
	private.HandleFunc("GET /downloads/{name}", s.download)
	private.HandleFunc("GET /websockify", vnc)
	private.Handle("GET /static/", http.FileServerFS(web.FS))

	root := http.NewServeMux()
	root.HandleFunc("GET /auth/login", login)
	root.HandleFunc("GET /auth/callback", callback)
	root.Handle("/", requireAuth(private))
	return root
}

func page(w http.ResponseWriter, status int, name string) {
	b, err := web.FS.ReadFile("static/" + name)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(b)
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if s.busy() {
		page(w, http.StatusConflict, "busy.html")
		return
	}
	page(w, http.StatusOK, "index.html")
}
