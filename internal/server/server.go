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

	"github.com/dustin/go-humanize"

	"github.com/SVValladolid/wa-share/internal/auth"
	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/SVValladolid/wa-share/internal/vnc"
	"github.com/SVValladolid/wa-share/web"
)

type Dependencies struct {
	Auth       *auth.Service
	Authorizer auth.ServerAuthorizer
	Lease      *lease.Manager
	Bridge     *vnc.Bridge
	Downloads  *os.Root

	// RecheckInterval controls how often active sessions are revalidated.
	RecheckInterval time.Duration
}

type Server struct {
	auth       *auth.Service
	authorizer auth.ServerAuthorizer
	lease      *lease.Manager
	bridge     *vnc.Bridge
	downloads  *os.Root
	novnc      fs.FS
	templates  *template.Template
	recheck    time.Duration
	// revalidateTimeout bounds one revalidation cycle.
	revalidateTimeout time.Duration
}

const (
	// authorizationCheckTimeout bounds one request authorization decision,
	// including a cached check that misses and has to call the directory.
	authorizationCheckTimeout = 30 * time.Second
	// maxRevalidationTimeout keeps a slow directory cycle below the configured
	// recheck interval while still allowing several group lookups.
	maxRevalidationTimeout = 30 * time.Second
)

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
	revalidateTimeout := deps.RecheckInterval
	if revalidateTimeout > maxRevalidationTimeout {
		revalidateTimeout = maxRevalidationTimeout
	}

	templates, err := template.New("").Funcs(template.FuncMap{"humanizeBytes": humanize.IBytes}).ParseFS(web.FS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	novnc, err := fs.Sub(web.FS, "static/novnc")
	if err != nil {
		return nil, err
	}

	return &Server{
		auth:              deps.Auth,
		authorizer:        deps.Authorizer,
		lease:             deps.Lease,
		bridge:            deps.Bridge,
		downloads:         deps.Downloads,
		novnc:             novnc,
		templates:         templates,
		recheck:           deps.RecheckInterval,
		revalidateTimeout: revalidateTimeout,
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

	authorized, err := s.authorize(r.Context(), identity)
	if err != nil {
		log.Printf("auth: group authorization failed for %s: %v", identity.Email, err)
		http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
		return
	}
	if !authorized {
		s.render(w, http.StatusForbidden, "unauthorized.html", unauthorizedData{Email: identity.Email})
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

		authorized, err := s.authorize(r.Context(), session.Identity)
		if err != nil {
			log.Printf("auth: group authorization failed for %s: %v", session.Identity.Email, err)
			http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
			return
		}
		if !authorized {
			s.revokeSession(sessionID, session.Identity, "authorization denied")
			if wantsHTML(r) {
				s.render(w, http.StatusForbidden, "unauthorized.html", unauthorizedData{Email: session.Identity.Email})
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

	s.render(w, http.StatusOK, "viewer.html", data)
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
	authorized, err := s.authorizeFresh(r.Context(), identity)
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

// MonitorSessions revalidates sessions with active VNC bridges at
// RecheckInterval until ctx is canceled. Each cycle performs fresh membership
// checks for every active identity and allowed group until a group confirms
// membership. A denied, expired or unverifiable session is invalidated and its
// active VNC connections are closed.
//
// Idle sessions are not checked here; they are checked on their next request,
// which may use the group cache for at most its TTL. The active revocation
// window is therefore up to RecheckInterval plus one cycle bounded by
// min(RecheckInterval, 30s), while an idle session's decision can be up to the
// group cache TTL stale before its next request. A new WebSocket always
// performs a fresh check.
func (s *Server) MonitorSessions(ctx context.Context) {
	ticker := time.NewTicker(s.recheck)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cycleCtx, cancel := context.WithTimeout(ctx, s.revalidateTimeout)
			s.revalidateSessions(cycleCtx)
			cancel()
		}
	}
}

// CloseConnections closes every active VNC WebSocket, releasing the leases.
func (s *Server) CloseConnections() {
	s.bridge.CloseAll()
}

func (s *Server) revalidateSessions(ctx context.Context) {
	sessions := s.auth.ListSessions()
	byID := make(map[string]auth.Session, len(sessions))
	for _, ref := range sessions {
		byID[ref.ID] = ref.Session
	}

	// Only sessions with an active VNC handler need a fresh directory check.
	// Expired or invalidated sessions are already gone from the session store
	// and their bridges are closed instead.
	var refs []auth.SessionRef
	for _, sessionID := range s.bridge.ActiveSessionIDs() {
		if session, ok := byID[sessionID]; ok {
			refs = append(refs, auth.SessionRef{ID: sessionID, Session: session})
			continue
		}
		if _, ok := s.auth.SessionByID(sessionID); ok {
			// The session was created after the snapshot. Its WebSocket just
			// passed a fresh check; leave it for the next cycle.
			continue
		}
		s.bridge.CloseSession(sessionID)
	}
	if len(refs) == 0 {
		return
	}

	if err := ctx.Err(); err != nil {
		for _, ref := range refs {
			s.revokeSession(ref.ID, ref.Session.Identity, "revalidation deadline exceeded")
		}
		return
	}

	identities := make([]auth.Identity, len(refs))
	for i, ref := range refs {
		identities[i] = ref.Session.Identity
	}
	decisions := s.authorizer.AuthorizeFreshBatch(ctx, identities)
	for i, ref := range refs {
		if i >= len(decisions) {
			s.revokeSession(ref.ID, ref.Session.Identity, "authorization unavailable")
			continue
		}
		decision := decisions[i]
		if err := ctx.Err(); err != nil && !decision.Allowed {
			s.revokeSession(ref.ID, ref.Session.Identity, "revalidation deadline exceeded")
			continue
		}
		if decision.Err != nil {
			log.Printf("auth: session revalidation failed for %s: %v", ref.Session.Identity.Email, decision.Err)
			s.revokeSession(ref.ID, ref.Session.Identity, "authorization unavailable")
			continue
		}
		if !decision.Allowed {
			s.revokeSession(ref.ID, ref.Session.Identity, "authorization denied")
		}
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

func (s *Server) authorize(ctx context.Context, identity auth.Identity) (bool, error) {
	checkCtx, cancel := context.WithTimeout(ctx, authorizationCheckTimeout)
	defer cancel()
	return s.authorizer.Authorize(checkCtx, identity)
}

func (s *Server) authorizeFresh(ctx context.Context, identity auth.Identity) (bool, error) {
	checkCtx, cancel := context.WithTimeout(ctx, authorizationCheckTimeout)
	defer cancel()
	return s.authorizer.AuthorizeFresh(checkCtx, identity)
}

func (s *Server) render(w http.ResponseWriter, status int, name string, data any) {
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
