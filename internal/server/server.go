package server

import (
	"bytes"
	"context"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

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

	// RecheckInterval controls how often active sessions are revalidated.
	RecheckInterval time.Duration
}

type Server struct {
	auth       *auth.Service
	authorizer auth.Authorizer
	lease      *lease.Manager
	bridge     *vnc.Bridge
	downloads  *os.Root
	novnc      fs.FS
	templates  *template.Template
	recheck    time.Duration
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
	if deps.RecheckInterval <= 0 {
		return nil, errors.New("session recheck interval must be greater than zero")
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
		recheck:    deps.RecheckInterval,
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
		sessionID, session, ok := s.auth.CurrentSessionWithID(r)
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
			s.revokeSession(sessionID, session.Identity, "authorization denied")
			if wantsHTML(r) {
				s.render(w, r, http.StatusForbidden, "unauthorized.html", unauthorizedData{Email: session.Identity.Email})
				return
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		ctx := auth.WithIdentity(r.Context(), session.Identity)
		ctx = auth.WithSessionID(ctx, sessionID)
		next.ServeHTTP(w, r.WithContext(ctx))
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
	sessionID, ok := auth.SessionIDFromRequest(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// A WebSocket is long-lived, so verify membership without using the
	// request cache before upgrading.
	authorized, err := authorizeFresh(r.Context(), s.authorizer, identity)
	if err != nil {
		log.Printf("auth: group authorization failed for %s: %v", identity.Email, err)
		http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
		return
	}
	if !authorized {
		s.revokeSession(sessionID, identity, "authorization denied")
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	s.bridge.ServeWS(w, r, lease.Holder{Name: identity.DisplayName(), Email: identity.Email}, sessionID)
}

// MonitorSessions revalidates active sessions at RecheckInterval until ctx is
// canceled. A denied, expired or unverifiable session is invalidated and its
// active VNC connections are closed.
func (s *Server) MonitorSessions(ctx context.Context) {
	ticker := time.NewTicker(s.recheck)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.revalidateSessions(ctx)
		}
	}
}

// CloseConnections closes every active VNC WebSocket, releasing the leases.
func (s *Server) CloseConnections() {
	s.bridge.CloseAll()
}

func (s *Server) revalidateSessions(ctx context.Context) {
	sessions := s.auth.ListSessions()
	valid := make(map[string]struct{}, len(sessions))
	for _, ref := range sessions {
		authorized, err := authorizeFresh(ctx, s.authorizer, ref.Session.Identity)
		if err != nil {
			log.Printf("auth: session revalidation failed for %s: %v", ref.Session.Identity.Email, err)
			s.revokeSession(ref.ID, ref.Session.Identity, "authorization unavailable")
			continue
		}
		if !authorized {
			s.revokeSession(ref.ID, ref.Session.Identity, "authorization denied")
			continue
		}
		valid[ref.ID] = struct{}{}
	}

	// Close connections whose session is gone. This also catches a WebSocket
	// that passed the middleware just before its session was invalidated but
	// registered after the invalidation had closed existing connections.
	for _, sessionID := range s.bridge.ActiveSessionIDs() {
		session, exists := s.auth.SessionByID(sessionID)
		if !exists {
			s.bridge.CloseSession(sessionID)
			continue
		}
		if _, ok := valid[sessionID]; ok {
			continue
		}
		// The session was created after the snapshot above. Revalidate it
		// before deciding whether its new connection may stay.
		authorized, err := authorizeFresh(ctx, s.authorizer, session.Identity)
		if err != nil {
			log.Printf("auth: session revalidation failed for %s: %v", session.Identity.Email, err)
			s.revokeSession(sessionID, session.Identity, "authorization unavailable")
			continue
		}
		if !authorized {
			s.revokeSession(sessionID, session.Identity, "authorization denied")
			continue
		}
		valid[sessionID] = struct{}{}
	}
}

func (s *Server) revokeSession(sessionID string, identity auth.Identity, reason string) {
	if sessionID == "" {
		return
	}
	s.auth.InvalidateSession(sessionID)
	s.bridge.CloseSession(sessionID)
	log.Printf("auth: invalidated session for %s: %s", identity.Email, reason)
}

func authorizeFresh(ctx context.Context, authorizer auth.Authorizer, identity auth.Identity) (bool, error) {
	if fresh, ok := authorizer.(auth.FreshAuthorizer); ok {
		return fresh.AuthorizeFresh(ctx, identity)
	}
	return authorizer.Authorize(ctx, identity)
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
