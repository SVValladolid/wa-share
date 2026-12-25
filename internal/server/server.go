package server

import (
	"bytes"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/SVValladolid/wa-share/internal/auth"
	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/SVValladolid/wa-share/internal/vnc"
	"github.com/SVValladolid/wa-share/web"
)

type Dependencies struct {
	Auth       *auth.Service
	Authorizer auth.Authorizer
	Lease      *lease.Manager
	Bridge     *vnc.Bridge
	Downloads  *os.Root
}

type Server struct {
	auth       *auth.Service
	authorizer auth.Authorizer
	lease      *lease.Manager
	bridge     *vnc.Bridge
	downloads  *os.Root
	novnc      fs.FS
	templates  *template.Template
}

type viewerData struct {
	Busy         bool
	Holder       string
	Mine         bool
	DownloadsURL string
}

type unauthorizedData struct {
	Email string
}

func New(deps Dependencies) (*Server, error) {
	if deps.Auth == nil || deps.Authorizer == nil || deps.Lease == nil || deps.Bridge == nil || deps.Downloads == nil {
		return nil, errors.New("server dependencies are incomplete")
	}

	templates, err := template.ParseFS(web.FS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	novnc, err := fs.Sub(web.FS, "static/novnc")
	if err != nil {
		return nil, err
	}

	return &Server{
		auth:       deps.Auth,
		authorizer: deps.Authorizer,
		lease:      deps.Lease,
		bridge:     deps.Bridge,
		downloads:  deps.Downloads,
		novnc:      novnc,
		templates:  templates,
	}, nil
}

func (s *Server) Routes() http.Handler {
	private := http.NewServeMux()
	private.HandleFunc("GET /{$}", s.index)
	private.HandleFunc("GET /downloads", s.list)
	private.HandleFunc("GET /downloads/{name}", s.download)
	private.HandleFunc("GET /websockify", s.websocket)
	private.HandleFunc("GET /novnc/{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/", http.StatusFound)
	})
	private.Handle("GET /novnc/", noCache(http.StripPrefix("/novnc/", http.FileServerFS(s.novnc))))

	root := http.NewServeMux()
	root.HandleFunc("GET /auth/login", s.login)
	root.HandleFunc("GET /auth/callback", s.callback)
	root.Handle("/", s.requireAuthorized(private))

	return securityHeaders(root)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	s.auth.StartLogin(w, r)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	identity, err := s.auth.FinishLogin(w, r)
	if err != nil {
		log.Printf("auth: login callback failed: %v", err)
		http.Error(w, "login failed", http.StatusForbidden)
		return
	}

	authorized, err := s.authorizer.Authorize(r.Context(), identity)
	if err != nil {
		log.Printf("auth: group authorization failed for %s: %v", identity.Email, err)
		http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
		return
	}
	if !authorized {
		s.render(w, r, http.StatusForbidden, "unauthorized.html", unauthorizedData{Email: identity.Email})
		return
	}

	s.auth.StartSession(w, identity)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) requireAuthorized(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := s.auth.CurrentSession(r)
		if !ok {
			if wantsHTML(r) {
				http.Redirect(w, r, "/auth/login", http.StatusFound)
				return
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		authorized, err := s.authorizer.Authorize(r.Context(), session.Identity)
		if err != nil {
			log.Printf("auth: group authorization failed for %s: %v", session.Identity.Email, err)
			http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
			return
		}
		if !authorized {
			if wantsHTML(r) {
				s.render(w, r, http.StatusForbidden, "unauthorized.html", unauthorizedData{Email: session.Identity.Email})
				return
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), session.Identity)))
	})
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	identity, ok := auth.IdentityFromRequest(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	data := viewerData{DownloadsURL: "/downloads"}
	if current, busy := s.lease.Current(); busy {
		data.Busy = true
		data.Holder = current.Holder.DisplayName()
		data.Mine = current.Holder.Email == identity.Email
	}

	s.render(w, r, http.StatusOK, "viewer.html", data)
}

func (s *Server) websocket(w http.ResponseWriter, r *http.Request) {
	identity, ok := auth.IdentityFromRequest(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.bridge.ServeWS(w, r, lease.Holder{Name: identity.DisplayName(), Email: identity.Email})
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	var body bytes.Buffer
	if err := s.templates.ExecuteTemplate(&body, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}

func wantsHTML(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html")
}

func noCache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}
