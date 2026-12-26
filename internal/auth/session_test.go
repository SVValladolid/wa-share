package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newSessionTestService(ttl time.Duration, secure bool) *Service {
	return &Service{
		cfg:      Config{SessionTTL: ttl, SecureCookies: secure},
		sessions: newSessionStore(),
	}
}

func sessionCount(service *Service) int {
	service.sessions.mu.Lock()
	defer service.sessions.mu.Unlock()
	return len(service.sessions.sessions)
}

func sessionCookie(t *testing.T, recorder *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == sessionCookieName {
			return cookie
		}
	}
	t.Fatal("response did not set a session cookie")
	return nil
}

func TestStartSessionStoresSessionAndSetsCookie(t *testing.T) {
	service := newSessionTestService(time.Hour, false)
	identity := Identity{Subject: "subject-1", Email: "person@example.org", Name: "Test User"}
	before := time.Now()
	recorder := httptest.NewRecorder()
	service.StartSession(recorder, identity)

	cookie := sessionCookie(t, recorder)
	if cookie.Value == "" {
		t.Fatal("session cookie value is empty")
	}
	if !cookie.HttpOnly {
		t.Fatal("session cookie is not HttpOnly")
	}
	if cookie.Secure {
		t.Fatal("session cookie is Secure with SecureCookies=false")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie SameSite = %v, want Lax", cookie.SameSite)
	}
	if cookie.Path != "/" {
		t.Fatalf("session cookie Path = %q, want /", cookie.Path)
	}
	if cookie.MaxAge != 3600 {
		t.Fatalf("session cookie MaxAge = %d, want 3600", cookie.MaxAge)
	}

	stored, ok := service.SessionByID(cookie.Value)
	if !ok {
		t.Fatal("SessionByID did not find the session created by StartSession")
	}
	if stored.Identity != identity {
		t.Fatalf("stored identity = %+v, want %+v", stored.Identity, identity)
	}
	if stored.Expires.Before(before.Add(time.Hour)) || stored.Expires.After(time.Now().Add(time.Hour+time.Second)) {
		t.Fatalf("stored expiry = %s, want about one hour from now", stored.Expires)
	}
}

func TestStartSessionSecureCookie(t *testing.T) {
	service := newSessionTestService(time.Hour, true)
	recorder := httptest.NewRecorder()
	service.StartSession(recorder, Identity{Email: "person@example.org"})
	cookie := sessionCookie(t, recorder)
	if !cookie.Secure {
		t.Fatal("session cookie is not Secure with SecureCookies=true")
	}
	if !cookie.HttpOnly {
		t.Fatal("Secure session cookie is not HttpOnly")
	}
}

func TestStartSessionGeneratesDistinctIDs(t *testing.T) {
	service := newSessionTestService(time.Hour, false)
	seen := make(map[string]struct{})
	for i := 0; i < 5; i++ {
		recorder := httptest.NewRecorder()
		service.StartSession(recorder, Identity{Email: "person@example.org"})
		value := sessionCookie(t, recorder).Value
		if _, ok := seen[value]; ok {
			t.Fatalf("StartSession reused a session ID: %q", value)
		}
		seen[value] = struct{}{}
	}
	if sessions := service.ListSessions(); len(sessions) != len(seen) {
		t.Fatalf("ListSessions returned %d sessions, want %d", len(sessions), len(seen))
	}
}

func TestStartSessionPrunesExpiredSessions(t *testing.T) {
	service := newSessionTestService(time.Hour, false)
	service.sessions.put("expired", Session{
		Identity: Identity{Email: "old@example.org"},
		Expires:  time.Now().Add(-time.Minute),
	})
	if sessionCount(service) != 1 {
		t.Fatal("expired session was not inserted for the test")
	}

	service.StartSession(httptest.NewRecorder(), Identity{Email: "person@example.org"})
	if got := sessionCount(service); got != 1 {
		t.Fatalf("session store size after StartSession pruning = %d, want 1", got)
	}
	if _, ok := service.SessionByID("expired"); ok {
		t.Fatal("expired session survived StartSession pruning")
	}
}

func TestCurrentSession(t *testing.T) {
	service := newSessionTestService(time.Hour, false)
	identity := Identity{Subject: "subject-1", Email: "person@example.org"}
	recorder := httptest.NewRecorder()
	service.StartSession(recorder, identity)
	cookie := sessionCookie(t, recorder)

	requestWithCookie := func(cookie *http.Cookie) *http.Request {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		if cookie != nil {
			request.AddCookie(cookie)
		}
		return request
	}

	t.Run("missing cookie", func(t *testing.T) {
		if _, ok := service.CurrentSession(requestWithCookie(nil)); ok {
			t.Fatal("CurrentSession accepted a request without a cookie")
		}
	})
	t.Run("empty cookie value", func(t *testing.T) {
		if _, ok := service.CurrentSession(requestWithCookie(&http.Cookie{Name: sessionCookieName})); ok {
			t.Fatal("CurrentSession accepted an empty session cookie")
		}
	})
	t.Run("unknown session", func(t *testing.T) {
		request := requestWithCookie(&http.Cookie{Name: sessionCookieName, Value: "unknown"})
		if _, ok := service.CurrentSession(request); ok {
			t.Fatal("CurrentSession accepted an unknown session ID")
		}
	})
	t.Run("valid session", func(t *testing.T) {
		session, ok := service.CurrentSession(requestWithCookie(cookie))
		if !ok {
			t.Fatal("CurrentSession rejected a valid session")
		}
		if session.Identity != identity {
			t.Fatalf("CurrentSession identity = %+v, want %+v", session.Identity, identity)
		}
	})
	t.Run("valid session with ID", func(t *testing.T) {
		id, session, ok := service.CurrentSessionWithID(requestWithCookie(cookie))
		if !ok {
			t.Fatal("CurrentSessionWithID rejected a valid session")
		}
		if id != cookie.Value {
			t.Fatalf("CurrentSessionWithID id = %q, want %q", id, cookie.Value)
		}
		if session.Identity != identity {
			t.Fatalf("CurrentSessionWithID identity = %+v, want %+v", session.Identity, identity)
		}
	})
	t.Run("invalid session with ID", func(t *testing.T) {
		id, session, ok := service.CurrentSessionWithID(requestWithCookie(&http.Cookie{Name: sessionCookieName, Value: "missing"}))
		if ok || id != "" || session != (Session{}) {
			t.Fatalf("CurrentSessionWithID = %q, %+v, %v; want empty and false", id, session, ok)
		}
	})
	t.Run("expired session is rejected and removed", func(t *testing.T) {
		service.sessions.put("expired", Session{
			Identity: identity,
			Expires:  time.Now().Add(-time.Second),
		})
		request := requestWithCookie(&http.Cookie{Name: sessionCookieName, Value: "expired"})
		if _, ok := service.CurrentSession(request); ok {
			t.Fatal("CurrentSession accepted an expired session")
		}
		if sessionCount(service) != 1 {
			t.Fatalf("session store size after expired lookup = %d, want the valid session only", sessionCount(service))
		}
	})
}

func TestInvalidateSession(t *testing.T) {
	service := newSessionTestService(time.Hour, false)
	recorder := httptest.NewRecorder()
	service.StartSession(recorder, Identity{Email: "person@example.org"})
	cookie := sessionCookie(t, recorder)

	service.InvalidateSession("")
	if _, ok := service.SessionByID(cookie.Value); !ok {
		t.Fatal("InvalidateSession(\"\") removed a session")
	}

	service.InvalidateSession(cookie.Value)
	if _, ok := service.SessionByID(cookie.Value); ok {
		t.Fatal("SessionByID found a session after InvalidateSession")
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(cookie)
	if _, ok := service.CurrentSession(request); ok {
		t.Fatal("CurrentSession accepted an invalidated session")
	}
	if len(service.ListSessions()) != 0 {
		t.Fatal("ListSessions returned an invalidated session")
	}
}

func TestSessionByID(t *testing.T) {
	service := newSessionTestService(time.Hour, false)
	if _, ok := service.SessionByID(""); ok {
		t.Fatal("SessionByID accepted an empty ID")
	}
	if _, ok := service.SessionByID("missing"); ok {
		t.Fatal("SessionByID accepted an unknown ID")
	}

	service.sessions.put("expired", Session{Expires: time.Now().Add(-time.Second)})
	if _, ok := service.SessionByID("expired"); ok {
		t.Fatal("SessionByID accepted an expired session")
	}
	if got := sessionCount(service); got != 0 {
		t.Fatalf("session store size after expired SessionByID = %d, want 0", got)
	}

	service.sessions.put("valid", Session{
		Identity: Identity{Email: "person@example.org"},
		Expires:  time.Now().Add(time.Hour),
	})
	session, ok := service.SessionByID("valid")
	if !ok || session.Identity.Email != "person@example.org" {
		t.Fatalf("SessionByID(valid) = %+v, %v; want the stored session", session, ok)
	}
}

func TestListSessionsPrunesExpiredEntries(t *testing.T) {
	service := newSessionTestService(time.Hour, false)
	now := time.Now()
	service.sessions.put("valid-a", Session{
		Identity: Identity{Email: "a@example.org"},
		Expires:  now.Add(time.Hour),
	})
	service.sessions.put("valid-b", Session{
		Identity: Identity{Email: "b@example.org"},
		Expires:  now.Add(2 * time.Hour),
	})
	// Insert the expired entry last so the store's own put pruning does not
	// remove it before ListSessions runs; ListSessions must prune it too.
	service.sessions.put("expired", Session{
		Identity: Identity{Email: "old@example.org"},
		Expires:  now.Add(-time.Second),
	})

	refs := service.ListSessions()
	if len(refs) != 2 {
		t.Fatalf("ListSessions returned %d sessions, want 2", len(refs))
	}
	got := make(map[string]SessionRef, len(refs))
	for _, ref := range refs {
		got[ref.ID] = ref
	}
	for id, email := range map[string]string{"valid-a": "a@example.org", "valid-b": "b@example.org"} {
		ref, ok := got[id]
		if !ok {
			t.Fatalf("ListSessions did not include %q", id)
		}
		if ref.Session.Identity.Email != email {
			t.Fatalf("ListSessions %q email = %q, want %q", id, ref.Session.Identity.Email, email)
		}
	}
	if _, ok := got["expired"]; ok {
		t.Fatal("ListSessions included an expired session")
	}
	if count := sessionCount(service); count != 2 {
		t.Fatalf("session store size after ListSessions = %d, want 2 (expired pruned)", count)
	}
}

func TestCookieValue(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		cookieName string
		want       string
		wantOK     bool
	}{
		{name: "missing", header: "", cookieName: "target", wantOK: false},
		{name: "other cookie", header: "other=value", cookieName: "target", wantOK: false},
		{name: "empty value", header: "target=", cookieName: "target", wantOK: false},
		{name: "valid", header: "target=value", cookieName: "target", want: "value", wantOK: true},
		{name: "trimmed", header: "target= value ", cookieName: "target", want: "value", wantOK: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.header != "" {
				request.Header.Set("Cookie", tc.header)
			}
			got, ok := cookieValue(request, tc.cookieName)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("cookieValue = %q, %v; want %q, %v", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}
