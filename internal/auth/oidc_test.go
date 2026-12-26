package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const testOIDCClientID = "test-client"

const testOIDCKeyID = "test-key"

type fakeOIDCProvider struct {
	t      *testing.T
	server *httptest.Server
	issuer string
	key    *rsa.PrivateKey
	kid    string

	mu            sync.Mutex
	nonce         string
	challenge     string
	claims        map[string]any
	signKey       *rsa.PrivateKey
	omitIDToken   bool
	tokenError    bool
	tokenRequests int
	codeVerifier  string
}

func newFakeOIDCProvider(t *testing.T) *fakeOIDCProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	provider := &fakeOIDCProvider{
		t:      t,
		key:    key,
		kid:    testOIDCKeyID,
		claims: make(map[string]any),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", provider.serveDiscovery)
	mux.HandleFunc("/jwks", provider.serveJWKS)
	mux.HandleFunc("/token", provider.serveToken)
	provider.server = httptest.NewServer(mux)
	provider.issuer = provider.server.URL
	t.Cleanup(provider.server.Close)
	return provider
}

func (p *fakeOIDCProvider) serveDiscovery(w http.ResponseWriter, _ *http.Request) {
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

func (p *fakeOIDCProvider) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	pub := p.key.PublicKey
	p.mu.Unlock()
	modulus := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	exponent := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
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

func (p *fakeOIDCProvider) serveToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	p.mu.Lock()
	p.tokenRequests++
	p.codeVerifier = r.Form.Get("code_verifier")
	tokenError := p.tokenError
	omitIDToken := p.omitIDToken
	challenge := p.challenge
	nonce := p.nonce
	signKey := p.signKey
	if signKey == nil {
		signKey = p.key
	}
	claims := make(map[string]any, len(p.claims))
	for key, value := range p.claims {
		claims[key] = value
	}
	p.mu.Unlock()

	if tokenError {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_grant",
			"error_description": "test token endpoint failure",
		})
		return
	}

	if challenge != "" {
		verifier := r.Form.Get("code_verifier")
		digest := sha256.Sum256([]byte(verifier))
		if verifier == "" || base64.RawURLEncoding.EncodeToString(digest[:]) != challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":             "invalid_grant",
				"error_description": "PKCE verification failed",
			})
			return
		}
	}

	response := map[string]any{
		"access_token": "test-access-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
	}
	if !omitIDToken {
		idToken, err := p.signIDToken(signKey, claims, nonce)
		if err != nil {
			http.Error(w, "sign ID token", http.StatusInternalServerError)
			return
		}
		response["id_token"] = idToken
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func (p *fakeOIDCProvider) signIDToken(key *rsa.PrivateKey, overrides map[string]any, nonce string) (string, error) {
	now := time.Now()
	claims := map[string]any{
		"iss":            p.issuer,
		"aud":            testOIDCClientID,
		"exp":            now.Add(time.Hour).Unix(),
		"iat":            now.Unix(),
		"sub":            "subject-1",
		"email":          "person@example.org",
		"email_verified": true,
		"name":           "Test User",
		"nonce":          nonce,
	}
	for name, value := range overrides {
		claims[name] = value
	}

	header, err := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": p.kid,
	})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (p *fakeOIDCProvider) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nonce = ""
	p.challenge = ""
	p.claims = make(map[string]any)
	p.signKey = nil
	p.omitIDToken = false
	p.tokenError = false
	p.tokenRequests = 0
	p.codeVerifier = ""
}

func (p *fakeOIDCProvider) arm(attempt loginAttempt) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nonce = attempt.nonce
	p.challenge = attempt.challenge
}

func (p *fakeOIDCProvider) setClaims(claims map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.claims = claims
}

func (p *fakeOIDCProvider) setSigningKey(key *rsa.PrivateKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signKey = key
}

func (p *fakeOIDCProvider) setOmitIDToken(omit bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.omitIDToken = omit
}

func (p *fakeOIDCProvider) setTokenError(fail bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokenError = fail
}

func (p *fakeOIDCProvider) tokenState() (requests int, verifier string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokenRequests, p.codeVerifier
}

func baseOIDCConfig(issuer string) Config {
	return Config{
		Issuer:       issuer,
		ClientID:     testOIDCClientID,
		ClientSecret: "test-secret",
		RedirectURL:  "http://localhost/auth/callback",
		Scopes:       []string{"openid", "email", "profile"},
		SessionTTL:   time.Hour,
	}
}

func newFakeOIDCService(t *testing.T, provider *fakeOIDCProvider, adjust ...func(*Config)) *Service {
	t.Helper()
	cfg := baseOIDCConfig(provider.issuer)
	for _, change := range adjust {
		change(&cfg)
	}
	service, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	return service
}

type loginAttempt struct {
	state     string
	nonce     string
	pkce      string
	challenge string
	query     url.Values
	cookies   []*http.Cookie
	location  *url.URL
}

func beginLogin(t *testing.T, service *Service) loginAttempt {
	t.Helper()
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	service.StartLogin(recorder, request)
	response := recorder.Result()
	if response.StatusCode != http.StatusFound {
		t.Fatalf("StartLogin status = %d, want %d", response.StatusCode, http.StatusFound)
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse StartLogin Location: %v", err)
	}
	attempt := loginAttempt{
		query:    location.Query(),
		cookies:  response.Cookies(),
		location: location,
	}
	for _, cookie := range attempt.cookies {
		switch cookie.Name {
		case oidcStateCookieName:
			if cookie.Value != attempt.query.Get("state") {
				t.Fatalf("state cookie = %q, query state = %q; want equal", cookie.Value, attempt.query.Get("state"))
			}
		case oidcNonceCookieName:
			attempt.nonce = cookie.Value
		case oidcPKCECookieName:
			attempt.pkce = cookie.Value
		}
	}
	attempt.state = attempt.query.Get("state")
	attempt.challenge = attempt.query.Get("code_challenge")
	if attempt.state == "" || attempt.nonce == "" || attempt.pkce == "" || attempt.challenge == "" {
		t.Fatalf("incomplete login attempt: state=%q nonce=%q pkce=%q challenge=%q",
			attempt.state, attempt.nonce, attempt.pkce, attempt.challenge)
	}
	return attempt
}

func loginCallbackRequest(t *testing.T, attempt loginAttempt, mutate func(url.Values), omitCookie string) *http.Request {
	t.Helper()
	query := url.Values{
		"state": {attempt.state},
		"code":  {"test-code"},
	}
	if mutate != nil {
		mutate(query)
	}
	request := httptest.NewRequest(http.MethodGet, "/auth/callback?"+query.Encode(), nil)
	for _, cookie := range attempt.cookies {
		if cookie.Name == omitCookie {
			continue
		}
		request.AddCookie(cookie)
	}
	return request
}

func finishCallback(service *Service, request *http.Request) (Identity, *httptest.ResponseRecorder, error) {
	recorder := httptest.NewRecorder()
	identity, err := service.FinishLogin(recorder, request)
	return identity, recorder, err
}

func cookieByName(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func assertOIDCCookiesCleared(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	cookies := recorder.Result().Cookies()
	for _, name := range []string{oidcStateCookieName, oidcNonceCookieName, oidcPKCECookieName} {
		cookie := cookieByName(cookies, name)
		if cookie == nil {
			t.Fatalf("FinishLogin did not clear %s", name)
		}
		if cookie.MaxAge != -1 {
			t.Fatalf("cleared %s MaxAge = %d, want -1", name, cookie.MaxAge)
		}
	}
}

func TestNewValidatesConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		adjust func(*Config)
		want   string
	}{
		{name: "blank issuer", adjust: func(cfg *Config) { cfg.Issuer = "  " }, want: "oidc issuer is required"},
		{name: "blank client ID", adjust: func(cfg *Config) { cfg.ClientID = " " }, want: "oidc client ID is required"},
		{name: "blank client secret", adjust: func(cfg *Config) { cfg.ClientSecret = "" }, want: "oidc client secret is required"},
		{name: "blank redirect URL", adjust: func(cfg *Config) { cfg.RedirectURL = "" }, want: "oidc redirect URL is required"},
		{name: "zero session TTL", adjust: func(cfg *Config) { cfg.SessionTTL = 0 }, want: "session TTL must be greater than zero"},
		{name: "negative session TTL", adjust: func(cfg *Config) { cfg.SessionTTL = -time.Second }, want: "session TTL must be greater than zero"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseOIDCConfig("https://issuer.example.invalid")
			tc.adjust(&cfg)
			service, err := New(context.Background(), cfg)
			if service != nil || err == nil {
				t.Fatalf("New = %v, %v; want nil service and error", service, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestNewFailsWhenDiscoveryFails(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(server.Close)

	cfg := baseOIDCConfig(server.URL)
	service, err := New(context.Background(), cfg)
	if service != nil || err == nil {
		t.Fatalf("New = %v, %v; want nil service and discovery error", service, err)
	}
	if !strings.Contains(err.Error(), "discover OIDC provider") {
		t.Fatalf("New error = %q, want discovery failure", err)
	}
}

func TestNewDiscoversProviderAndPrependsOpenIDScope(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	scopes := []string{"email", "profile"}
	cfg := baseOIDCConfig(provider.issuer)
	cfg.Scopes = scopes

	service, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	wantScopes := []string{"openid", "email", "profile"}
	if len(service.oauth.Scopes) != len(wantScopes) {
		t.Fatalf("scopes = %v, want %v", service.oauth.Scopes, wantScopes)
	}
	for i, want := range wantScopes {
		if service.oauth.Scopes[i] != want {
			t.Fatalf("scopes = %v, want %v", service.oauth.Scopes, wantScopes)
		}
	}
	if len(scopes) != 2 || scopes[0] != "email" {
		t.Fatalf("caller scopes were mutated: %v", scopes)
	}
	if service.oauth.Endpoint.AuthURL != provider.issuer+"/authorize" {
		t.Fatalf("auth endpoint = %q, want %q", service.oauth.Endpoint.AuthURL, provider.issuer+"/authorize")
	}
	if service.oauth.Endpoint.TokenURL != provider.issuer+"/token" {
		t.Fatalf("token endpoint = %q, want %q", service.oauth.Endpoint.TokenURL, provider.issuer+"/token")
	}
	if service.oauth.ClientID != testOIDCClientID || service.oauth.ClientSecret != "test-secret" {
		t.Fatalf("client credentials = %q/%q, want test credentials", service.oauth.ClientID, service.oauth.ClientSecret)
	}
	if service.oauth.RedirectURL != "http://localhost/auth/callback" {
		t.Fatalf("redirect URL = %q", service.oauth.RedirectURL)
	}
	if service.sessions == nil {
		t.Fatal("auth.New did not initialize the session store")
	}

	cfg.Scopes = []string{"openid", "email"}
	service, err = New(context.Background(), cfg)
	if err != nil {
		t.Fatalf("auth.New with openid: %v", err)
	}
	if len(service.oauth.Scopes) != 2 || service.oauth.Scopes[0] != "openid" {
		t.Fatalf("scopes with openid = %v, want [openid email]", service.oauth.Scopes)
	}
}

func TestStartLoginRedirectsWithPKCEAndStateCookies(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	service := newFakeOIDCService(t, provider)
	attempt := beginLogin(t, service)

	if attempt.location.Scheme != "http" || attempt.location.Host != strings.TrimPrefix(provider.issuer, "http://") {
		t.Fatalf("authorization URL = %q, want the fake provider", attempt.location)
	}
	if attempt.location.Path != "/authorize" {
		t.Fatalf("authorization path = %q, want /authorize", attempt.location.Path)
	}
	query := attempt.query
	checks := map[string]string{
		"response_type":         "code",
		"client_id":             testOIDCClientID,
		"redirect_uri":          "http://localhost/auth/callback",
		"code_challenge_method": "S256",
		"state":                 attempt.state,
		"code_challenge":        attempt.challenge,
	}
	for name, want := range checks {
		if got := query.Get(name); got != want {
			t.Fatalf("authorization query %s = %q, want %q", name, got, want)
		}
	}
	if query.Get("nonce") == "" || query.Get("nonce") != attempt.nonce {
		t.Fatalf("authorization nonce = %q, want cookie nonce %q", query.Get("nonce"), attempt.nonce)
	}
	if _, ok := query["hd"]; ok {
		t.Fatalf("authorization query unexpectedly set hd: %v", query["hd"])
	}
	for _, scope := range []string{"openid", "email", "profile"} {
		if !strings.Contains(query.Get("scope"), scope) {
			t.Fatalf("authorization scope = %q, want it to contain %q", query.Get("scope"), scope)
		}
	}

	digest := sha256.Sum256([]byte(attempt.pkce))
	if got := base64.RawURLEncoding.EncodeToString(digest[:]); got != attempt.challenge {
		t.Fatalf("PKCE challenge = %q, want S256 of the PKCE cookie", got)
	}
	if len(attempt.cookies) != 3 {
		t.Fatalf("OIDC cookies = %d, want 3", len(attempt.cookies))
	}
	for _, name := range []string{oidcStateCookieName, oidcNonceCookieName, oidcPKCECookieName} {
		cookie := cookieByName(attempt.cookies, name)
		if cookie == nil {
			t.Fatalf("StartLogin did not set %s", name)
		}
		if cookie.HttpOnly != true {
			t.Fatalf("%s is not HttpOnly", name)
		}
		if cookie.Secure {
			t.Fatalf("%s is Secure with SecureCookies=false", name)
		}
		if cookie.SameSite != http.SameSiteLaxMode {
			t.Fatalf("%s SameSite = %v, want Lax", name, cookie.SameSite)
		}
		if cookie.Path != "/" {
			t.Fatalf("%s Path = %q, want /", name, cookie.Path)
		}
		if cookie.MaxAge != 600 {
			t.Fatalf("%s MaxAge = %d, want 600", name, cookie.MaxAge)
		}
		if cookie.Value == "" {
			t.Fatalf("%s has an empty value", name)
		}
	}
	if cookieByName(attempt.cookies, sessionCookieName) != nil {
		t.Fatal("StartLogin set a session cookie")
	}

	second := beginLogin(t, service)
	if second.state == attempt.state || second.nonce == attempt.nonce || second.pkce == attempt.pkce {
		t.Fatalf("StartLogin reused OIDC values: %+v then %+v", attempt, second)
	}
}

func TestStartLoginHostedDomain(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	service := newFakeOIDCService(t, provider, func(cfg *Config) {
		cfg.HostedDomain = "example.org"
	})
	attempt := beginLogin(t, service)
	if got := attempt.query.Get("hd"); got != "example.org" {
		t.Fatalf("authorization hd = %q, want example.org", got)
	}
}

func TestStartLoginSecureCookies(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	service := newFakeOIDCService(t, provider, func(cfg *Config) {
		cfg.SecureCookies = true
	})
	attempt := beginLogin(t, service)
	for _, cookie := range attempt.cookies {
		if !cookie.Secure {
			t.Fatalf("%s is not Secure with SecureCookies=true", cookie.Name)
		}
	}
}

func TestFinishLoginSuccess(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	service := newFakeOIDCService(t, provider)
	attempt := beginLogin(t, service)
	provider.arm(attempt)

	identity, recorder, err := finishCallback(service, loginCallbackRequest(t, attempt, nil, ""))
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	want := Identity{Subject: "subject-1", Email: "person@example.org", Name: "Test User"}
	if identity != want {
		t.Fatalf("identity = %+v, want %+v", identity, want)
	}
	requests, verifier := provider.tokenState()
	if requests != 1 {
		t.Fatalf("token endpoint requests = %d, want 1", requests)
	}
	if verifier != attempt.pkce {
		t.Fatalf("token endpoint code_verifier = %q, want PKCE cookie %q", verifier, attempt.pkce)
	}

	cookies := recorder.Result().Cookies()
	for _, name := range []string{oidcStateCookieName, oidcNonceCookieName, oidcPKCECookieName} {
		cookie := cookieByName(cookies, name)
		if cookie == nil {
			t.Fatalf("FinishLogin did not clear %s", name)
		}
		if cookie.Value != "" {
			t.Fatalf("cleared %s has value %q", name, cookie.Value)
		}
		if !cookie.HttpOnly {
			t.Fatalf("cleared %s is not HttpOnly", name)
		}
		if cookie.Secure {
			t.Fatalf("cleared %s is Secure with SecureCookies=false", name)
		}
	}
}

func TestFinishLoginHostedDomainAndNameFallback(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	service := newFakeOIDCService(t, provider, func(cfg *Config) {
		cfg.HostedDomain = "example.org"
	})
	attempt := beginLogin(t, service)
	provider.arm(attempt)
	provider.setClaims(map[string]any{
		"hd":   "EXAMPLE.ORG",
		"name": "   ",
	})

	identity, _, err := finishCallback(service, loginCallbackRequest(t, attempt, nil, ""))
	if err != nil {
		t.Fatalf("FinishLogin with matching hosted domain: %v", err)
	}
	if identity.Name != "person@example.org" {
		t.Fatalf("identity name = %q, want the email fallback", identity.Name)
	}
}

func TestFinishLoginFailures(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	invalidKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate invalid signing key: %v", err)
	}

	tests := []struct {
		name           string
		hostedDomain   string
		omitCookie     string
		mutateQuery    func(url.Values)
		claims         map[string]any
		invalidSig     bool
		omitIDToken    bool
		tokenError     bool
		noCookies      bool
		wantErrContain string
	}{
		{name: "missing state cookie", omitCookie: oidcStateCookieName, wantErrContain: "missing OIDC state cookie"},
		{name: "missing nonce cookie", omitCookie: oidcNonceCookieName, wantErrContain: "missing OIDC nonce cookie"},
		{name: "missing PKCE cookie", omitCookie: oidcPKCECookieName, wantErrContain: "missing OIDC PKCE cookie"},
		{name: "no cookies", noCookies: true, wantErrContain: "missing OIDC state cookie"},
		{
			name: "provider error",
			mutateQuery: func(query url.Values) {
				query.Set("error", "access_denied")
			},
			wantErrContain: "OIDC provider returned",
		},
		{
			name: "state mismatch",
			mutateQuery: func(query url.Values) {
				query.Set("state", "other-state")
			},
			wantErrContain: "OIDC state mismatch",
		},
		{
			name: "missing code",
			mutateQuery: func(query url.Values) {
				query.Del("code")
			},
			wantErrContain: "no authorization code",
		},
		{name: "token endpoint failure", tokenError: true, wantErrContain: "exchange OIDC authorization code"},
		{name: "missing ID token", omitIDToken: true, wantErrContain: "token response has no ID token"},
		{name: "invalid signature", invalidSig: true, wantErrContain: "verify OIDC ID token"},
		{
			name:           "expired ID token",
			claims:         map[string]any{"exp": time.Now().Add(-time.Hour).Unix()},
			wantErrContain: "verify OIDC ID token",
		},
		{
			name:           "wrong audience",
			claims:         map[string]any{"aud": "another-client"},
			wantErrContain: "verify OIDC ID token",
		},
		{
			name:           "wrong issuer",
			claims:         map[string]any{"iss": "https://issuer.example.invalid"},
			wantErrContain: "verify OIDC ID token",
		},
		{
			name:           "nonce mismatch",
			claims:         map[string]any{"nonce": "wrong-nonce"},
			wantErrContain: "OIDC nonce mismatch",
		},
		{
			name:           "missing subject",
			claims:         map[string]any{"sub": ""},
			wantErrContain: "OIDC ID token has no subject",
		},
		{
			name:           "missing email",
			claims:         map[string]any{"email": ""},
			wantErrContain: "no verified email address",
		},
		{
			name:           "unverified email",
			claims:         map[string]any{"email_verified": false},
			wantErrContain: "no verified email address",
		},
		{
			name:           "malformed email_verified claim",
			claims:         map[string]any{"email_verified": "not-a-bool"},
			wantErrContain: "decode OIDC claims",
		},
		{
			name:           "hosted domain mismatch",
			hostedDomain:   "example.org",
			claims:         map[string]any{"hd": "other.example"},
			wantErrContain: "outside the configured hosted domain",
		},
		{
			name:           "hosted domain absent",
			hostedDomain:   "example.org",
			claims:         map[string]any{"hd": ""},
			wantErrContain: "outside the configured hosted domain",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			provider.reset()
			service := newFakeOIDCService(t, provider, func(cfg *Config) {
				cfg.HostedDomain = tc.hostedDomain
			})
			attempt := beginLogin(t, service)
			provider.arm(attempt)
			if tc.claims != nil {
				provider.setClaims(tc.claims)
			}
			if tc.invalidSig {
				provider.setSigningKey(invalidKey)
			}
			if tc.omitIDToken {
				provider.setOmitIDToken(true)
			}
			if tc.tokenError {
				provider.setTokenError(true)
			}

			var request *http.Request
			if tc.noCookies {
				request = httptest.NewRequest(http.MethodGet, "/auth/callback?state="+url.QueryEscape(attempt.state)+"&code=test-code", nil)
			} else {
				request = loginCallbackRequest(t, attempt, tc.mutateQuery, tc.omitCookie)
			}
			identity, recorder, err := finishCallback(service, request)
			if err == nil {
				t.Fatal("FinishLogin returned nil error")
			}
			if !strings.Contains(err.Error(), tc.wantErrContain) {
				t.Fatalf("FinishLogin error = %q, want it to contain %q", err, tc.wantErrContain)
			}
			if identity != (Identity{}) {
				t.Fatalf("FinishLogin returned identity %+v on error", identity)
			}
			assertOIDCCookiesCleared(t, recorder)
		})
	}
}

func TestFinishLoginClearCookieAttributes(t *testing.T) {
	provider := newFakeOIDCProvider(t)
	service := newFakeOIDCService(t, provider, func(cfg *Config) {
		cfg.SecureCookies = true
	})
	attempt := beginLogin(t, service)
	provider.arm(attempt)

	_, recorder, err := finishCallback(service, loginCallbackRequest(t, attempt, nil, ""))
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	cookies := recorder.Result().Cookies()
	for _, name := range []string{oidcStateCookieName, oidcNonceCookieName, oidcPKCECookieName} {
		cookie := cookieByName(cookies, name)
		if cookie == nil {
			t.Fatalf("FinishLogin did not clear %s", name)
		}
		if !cookie.Secure {
			t.Fatalf("cleared %s is not Secure with SecureCookies=true", name)
		}
		if !cookie.HttpOnly {
			t.Fatalf("cleared %s is not HttpOnly", name)
		}
		if cookie.SameSite != http.SameSiteLaxMode {
			t.Fatalf("cleared %s SameSite = %v, want Lax", name, cookie.SameSite)
		}
	}
}
