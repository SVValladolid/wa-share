package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SVValladolid/wa-share/internal/auth"
)

const (
	fakeIDPClientID = "test-client"
	fakeIDPKeyID    = "test-key"
)

type fakeIDP struct {
	t      *testing.T
	server *httptest.Server
	issuer string
	key    *rsa.PrivateKey
	kid    string

	mu            sync.Mutex
	nonce         string
	challenge     string
	tokenRequests int
}

func newFakeIDP(t *testing.T) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate IDP key: %v", err)
	}
	idp := &fakeIDP{t: t, key: key, kid: fakeIDPKeyID}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", idp.serveDiscovery)
	mux.HandleFunc("/jwks", idp.serveJWKS)
	mux.HandleFunc("/token", idp.serveToken)
	idp.server = httptest.NewServer(mux)
	idp.issuer = idp.server.URL
	t.Cleanup(idp.server.Close)
	return idp
}

func (p *fakeIDP) serveDiscovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                p.issuer,
		"authorization_endpoint":                p.issuer + "/authorize",
		"token_endpoint":                        p.issuer + "/token",
		"jwks_uri":                              p.issuer + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (p *fakeIDP) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	modulus := base64.RawURLEncoding.EncodeToString(p.key.PublicKey.N.Bytes())
	exponent := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.PublicKey.E)).Bytes())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA",
			"kid": p.kid,
			"use": "sig",
			"alg": "RS256",
			"n":   modulus,
			"e":   exponent,
		}},
	})
}

func (p *fakeIDP) serveToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	p.tokenRequests++
	challenge := p.challenge
	nonce := p.nonce
	p.mu.Unlock()

	if challenge != "" {
		digest := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(digest[:]) != challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":             "invalid_grant",
				"error_description": "PKCE verification failed",
			})
			return
		}
	}

	now := time.Now()
	claims := map[string]any{
		"iss":            p.issuer,
		"aud":            fakeIDPClientID,
		"exp":            now.Add(time.Hour).Unix(),
		"iat":            now.Unix(),
		"sub":            "subject-1",
		"email":          testUserEmail,
		"email_verified": true,
		"name":           "Test User",
		"nonce":          nonce,
	}
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": p.kid})
	if err != nil {
		http.Error(w, "encode ID token header", http.StatusInternalServerError)
		return
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		http.Error(w, "encode ID token claims", http.StatusInternalServerError)
		return
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, digest[:])
	if err != nil {
		http.Error(w, "sign ID token", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "test-access-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     signingInput + "." + base64.RawURLEncoding.EncodeToString(signature),
	})
}

func (p *fakeIDP) arm(login serverLogin) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nonce = login.nonce
	p.challenge = login.challenge
}

func (p *fakeIDP) tokenRequestCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokenRequests
}

func newFakeIDPService(t *testing.T, idp *fakeIDP) *auth.Service {
	t.Helper()
	service, err := auth.New(context.Background(), auth.Config{
		Issuer:        idp.issuer,
		ClientID:      fakeIDPClientID,
		ClientSecret:  "test-secret",
		RedirectURL:   "http://localhost/auth/callback",
		Scopes:        []string{"openid", "email", "profile"},
		SessionTTL:    time.Hour,
		SecureCookies: false,
	})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	return service
}

type serverLogin struct {
	cookies   []*http.Cookie
	state     string
	nonce     string
	challenge string
}

func beginServerLogin(t *testing.T, serverURL string) serverLogin {
	t.Helper()
	client := newNoRedirectClient()
	response, err := client.Get(serverURL + "/auth/login")
	if err != nil {
		t.Fatalf("GET /auth/login: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusFound {
		t.Fatalf("GET /auth/login = %d, want 302", response.StatusCode)
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse /auth/login Location: %v", err)
	}
	login := serverLogin{
		cookies:   response.Cookies(),
		state:     location.Query().Get("state"),
		challenge: location.Query().Get("code_challenge"),
	}
	if cookie := findCookie(login.cookies, "wa_share_oidc_nonce"); cookie != nil {
		login.nonce = cookie.Value
	}
	if login.state == "" || login.nonce == "" || login.challenge == "" {
		t.Fatalf("incomplete login: state=%q nonce=%q challenge=%q", login.state, login.nonce, login.challenge)
	}
	return login
}

func callbackWithLogin(t *testing.T, serverURL string, login serverLogin, state string) (*http.Response, string) {
	t.Helper()
	query := url.Values{"state": {state}, "code": {"test-code"}}
	request, err := http.NewRequest(http.MethodGet, serverURL+"/auth/callback?"+query.Encode(), nil)
	if err != nil {
		t.Fatalf("new callback request: %v", err)
	}
	for _, cookie := range login.cookies {
		request.AddCookie(cookie)
	}
	response, err := newNoRedirectClient().Do(request)
	if err != nil {
		t.Fatalf("GET /auth/callback: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read callback body: %v", err)
	}
	return response, string(body)
}

func TestCallbackSuccessCreatesSession(t *testing.T) {
	idp := newFakeIDP(t)
	service := newFakeIDPService(t, idp)
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)
	login := beginServerLogin(t, env.serverURL)
	idp.arm(login)

	response, body := callbackWithLogin(t, env.serverURL, login, login.state)
	if response.StatusCode != http.StatusFound {
		t.Fatalf("callback = %d %q, want 302 to /", response.StatusCode, body)
	}
	if got := response.Header.Get("Location"); got != "/" {
		t.Fatalf("callback Location = %q, want /", got)
	}
	if got := idp.tokenRequestCount(); got != 1 {
		t.Fatalf("token endpoint requests = %d, want 1", got)
	}

	sessionCookie := findCookie(response.Cookies(), "wa_share_session")
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatal("callback did not set a session cookie")
	}
	if !sessionCookie.HttpOnly {
		t.Fatal("session cookie is not HttpOnly")
	}
	if sessionCookie.Secure {
		t.Fatal("session cookie is Secure with SecureCookies=false")
	}
	if sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("session cookie is not SameSite=Lax")
	}
	if sessionCookie.Path != "/" {
		t.Fatal("session cookie Path is not /")
	}
	for _, name := range []string{"wa_share_oidc_state", "wa_share_oidc_nonce", "wa_share_oidc_pkce"} {
		cleared := findCookie(response.Cookies(), name)
		if cleared == nil || cleared.Value != "" {
			t.Fatalf("callback did not clear %s", name)
		}
	}

	wantIdentity := auth.Identity{Subject: "subject-1", Email: testUserEmail, Name: "Test User"}
	sessions := service.ListSessions()
	if len(sessions) != 1 {
		t.Fatalf("sessions after callback = %d, want 1", len(sessions))
	}
	if sessions[0].Session.Identity != wantIdentity {
		t.Fatalf("session identity = %+v, want %+v", sessions[0].Session.Identity, wantIdentity)
	}
	gotIdentity, ok := authorizer.lastCachedIdentity()
	if !ok || gotIdentity != wantIdentity {
		t.Fatalf("authorizer identity = %+v, %v; want %+v", gotIdentity, ok, wantIdentity)
	}

	pageResponse, page := requestWithSession(t, http.MethodGet, env.serverURL+"/", sessionCookie, "text/html")
	if pageResponse.StatusCode != http.StatusOK {
		t.Fatalf("GET / after callback = %d, want 200", pageResponse.StatusCode)
	}
	if !strings.Contains(page, `<iframe src="/novnc/vnc.html"`) {
		t.Fatalf("GET / after callback did not render the viewer:\n%s", page)
	}
}

func TestCallbackDeniedRendersUnauthorizedPage(t *testing.T) {
	idp := newFakeIDP(t)
	service := newFakeIDPService(t, idp)
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(false, nil)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)
	login := beginServerLogin(t, env.serverURL)
	idp.arm(login)

	response, body := callbackWithLogin(t, env.serverURL, login, login.state)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("denied callback = %d, want 403 (body: %s)", response.StatusCode, body)
	}
	if !strings.Contains(body, "Unauthorised") || !strings.Contains(body, testUserEmail) {
		t.Fatalf("denied callback body does not identify the unauthorized user:\n%s", body)
	}
	if got := response.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("unauthorized page Cache-Control = %q, want no-store", got)
	}
	if findCookie(response.Cookies(), "wa_share_session") != nil {
		t.Fatal("denied callback set a session cookie")
	}
	if len(service.ListSessions()) != 0 {
		t.Fatalf("sessions after denied callback = %d, want 0", len(service.ListSessions()))
	}
}

func TestCallbackAuthorizationErrorFailsClosed(t *testing.T) {
	idp := newFakeIDP(t)
	service := newFakeIDPService(t, idp)
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(false, errors.New("directory unavailable"))
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)
	login := beginServerLogin(t, env.serverURL)
	idp.arm(login)

	response, body := callbackWithLogin(t, env.serverURL, login, login.state)
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("error callback = %d, want 503 (body: %s)", response.StatusCode, body)
	}
	if !strings.Contains(body, "authorization unavailable") {
		t.Fatalf("error callback body = %q, want authorization unavailable", body)
	}
	if findCookie(response.Cookies(), "wa_share_session") != nil {
		t.Fatal("failed authorization set a session cookie")
	}
	if len(service.ListSessions()) != 0 {
		t.Fatalf("sessions after authorization error = %d, want 0", len(service.ListSessions()))
	}
}
