package auth

import (
	"crypto/rand"
	"net/http"
	"strings"
	"sync"
	"time"
)

const sessionCookieName = "wa_share_session"

type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]Session
}

// SessionRef pairs a server-side session with its opaque session ID so
// internal callers can revalidate and invalidate it. The ID must never be
// logged or placed in an application URL.
type SessionRef struct {
	ID      string
	Session Session
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: make(map[string]Session)}
}

func (s *sessionStore) put(id string, session Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for key, value := range s.sessions {
		if !now.Before(value.Expires) {
			delete(s.sessions, key)
		}
	}
	s.sessions[id] = session
}

func (s *sessionStore) get(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[id]
	if !ok {
		return Session{}, false
	}
	if !time.Now().Before(session.Expires) {
		delete(s.sessions, id)
		return Session{}, false
	}
	return session, true
}

func (s *sessionStore) delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
}

func (s *sessionStore) list() []SessionRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	refs := make([]SessionRef, 0, len(s.sessions))
	for id, session := range s.sessions {
		if !now.Before(session.Expires) {
			delete(s.sessions, id)
			continue
		}
		refs = append(refs, SessionRef{ID: id, Session: session})
	}
	return refs
}

// StartSession stores a new server-side session and sets its cookie.
//
// TODO(extension): support revocation, logout, session persistence across
// restarts and a periodic expiry sweep. The in-memory store is intentionally
// only sufficient for the compileable skeleton.
func (s *Service) StartSession(w http.ResponseWriter, identity Identity) {
	sid := rand.Text()
	s.sessions.put(sid, Session{
		Identity: identity,
		Expires:  time.Now().Add(s.cfg.SessionTTL),
	})
	s.setCookie(w, sessionCookieName, sid, int(s.cfg.SessionTTL.Seconds()))
}

func (s *Service) CurrentSession(r *http.Request) (Session, bool) {
	_, session, ok := s.CurrentSessionWithID(r)
	return session, ok
}

// CurrentSessionWithID returns the opaque session ID along with the session.
// The ID is for server-side bookkeeping only.
func (s *Service) CurrentSessionWithID(r *http.Request) (string, Session, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", Session{}, false
	}
	session, ok := s.sessions.get(cookie.Value)
	if !ok {
		return "", Session{}, false
	}
	return cookie.Value, session, true
}

// InvalidateSession removes a server-side session. The browser cookie may
// remain until the next request, which will find no session and fail closed.
func (s *Service) InvalidateSession(id string) {
	if id == "" {
		return
	}
	s.sessions.delete(id)
}

// SessionByID returns an unexpired session by its opaque ID.
func (s *Service) SessionByID(id string) (Session, bool) {
	if id == "" {
		return Session{}, false
	}
	return s.sessions.get(id)
}

// ListSessions returns unexpired sessions and prunes expired entries.
func (s *Service) ListSessions() []SessionRef {
	return s.sessions.list()
}

// TODO(extension): add logout and remove the server-side session before
// clearing the browser cookie.

func (s *Service) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) setOIDCCookies(w http.ResponseWriter, state, nonce, pkce string) {
	s.setCookie(w, oidcStateCookieName, state, 600)
	s.setCookie(w, oidcNonceCookieName, nonce, 600)
	s.setCookie(w, oidcPKCECookieName, pkce, 600)
}

func (s *Service) clearOIDCCookies(w http.ResponseWriter) {
	s.clearCookie(w, oidcStateCookieName)
	s.clearCookie(w, oidcNonceCookieName)
	s.clearCookie(w, oidcPKCECookieName)
}

func cookieValue(r *http.Request, name string) (string, bool) {
	cookie, err := r.Cookie(name)
	if err != nil || cookie.Value == "" {
		return "", false
	}
	return strings.TrimSpace(cookie.Value), true
}
