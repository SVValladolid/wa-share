package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	oidcStateCookieName = "wa_share_oidc_state"
	oidcNonceCookieName = "wa_share_oidc_nonce"
	oidcPKCECookieName  = "wa_share_oidc_pkce"
)

type Config struct {
	Issuer        string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	Scopes        []string
	HostedDomain  string
	SecureCookies bool
	SessionTTL    time.Duration
}

type Service struct {
	cfg      Config
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	sessions *sessionStore
}

func New(ctx context.Context, cfg Config) (*Service, error) {
	if strings.TrimSpace(cfg.Issuer) == "" {
		return nil, errors.New("oidc issuer is required")
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errors.New("oidc client ID is required")
	}
	if strings.TrimSpace(cfg.ClientSecret) == "" {
		return nil, errors.New("oidc client secret is required")
	}
	if strings.TrimSpace(cfg.RedirectURL) == "" {
		return nil, errors.New("oidc redirect URL is required")
	}
	if cfg.SessionTTL <= 0 {
		return nil, errors.New("session TTL must be greater than zero")
	}

	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discover OIDC provider: %w", err)
	}

	scopes := append([]string(nil), cfg.Scopes...)
	hasOpenID := false
	for _, scope := range scopes {
		if scope == "openid" {
			hasOpenID = true
			break
		}
	}
	if !hasOpenID {
		scopes = append([]string{"openid"}, scopes...)
	}

	return &Service{
		cfg: cfg,
		oauth: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     provider.Endpoint(),
			Scopes:       scopes,
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		sessions: newSessionStore(),
	}, nil
}

func (s *Service) StartLogin(w http.ResponseWriter, r *http.Request) {
	state := rand.Text()
	nonce := rand.Text()
	pkce := oauth2.GenerateVerifier()

	s.setOIDCCookies(w, state, nonce, pkce)

	opts := []oauth2.AuthCodeOption{
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(pkce),
	}
	if s.cfg.HostedDomain != "" {
		opts = append(opts, oauth2.SetAuthURLParam("hd", s.cfg.HostedDomain))
	}

	http.Redirect(w, r, s.oauth.AuthCodeURL(state, opts...), http.StatusFound)
}

// FinishLogin validates the OIDC callback and returns the authenticated
// identity. It does not authorize the identity for the shared session and does
// not create a session; the caller must do both.
func (s *Service) FinishLogin(w http.ResponseWriter, r *http.Request) (Identity, error) {
	defer s.clearOIDCCookies(w)

	state, ok := cookieValue(r, oidcStateCookieName)
	if !ok {
		return Identity{}, errors.New("missing OIDC state cookie")
	}
	nonce, ok := cookieValue(r, oidcNonceCookieName)
	if !ok {
		return Identity{}, errors.New("missing OIDC nonce cookie")
	}
	pkce, ok := cookieValue(r, oidcPKCECookieName)
	if !ok {
		return Identity{}, errors.New("missing OIDC PKCE cookie")
	}

	if r.FormValue("error") != "" {
		return Identity{}, fmt.Errorf("OIDC provider returned %q", r.FormValue("error"))
	}
	if subtle.ConstantTimeCompare([]byte(state), []byte(r.FormValue("state"))) != 1 {
		return Identity{}, errors.New("OIDC state mismatch")
	}

	code := r.FormValue("code")
	if code == "" {
		return Identity{}, errors.New("OIDC callback has no authorization code")
	}

	token, err := s.oauth.Exchange(r.Context(), code, oauth2.VerifierOption(pkce))
	if err != nil {
		return Identity{}, fmt.Errorf("exchange OIDC authorization code: %w", err)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return Identity{}, errors.New("OIDC token response has no ID token")
	}
	idToken, err := s.verifier.Verify(r.Context(), rawIDToken)
	if err != nil {
		return Identity{}, fmt.Errorf("verify OIDC ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(nonce), []byte(idToken.Nonce)) != 1 {
		return Identity{}, errors.New("OIDC nonce mismatch")
	}

	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
		HostedDomain  string `json:"hd"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("decode OIDC claims: %w", err)
	}
	if idToken.Subject == "" {
		return Identity{}, errors.New("OIDC ID token has no subject")
	}
	if claims.Email == "" || !claims.EmailVerified {
		return Identity{}, errors.New("OIDC identity has no verified email address")
	}
	if s.cfg.HostedDomain != "" && !strings.EqualFold(claims.HostedDomain, s.cfg.HostedDomain) {
		return Identity{}, errors.New("OIDC identity is outside the configured hosted domain")
	}

	name := strings.TrimSpace(claims.Name)
	if name == "" {
		name = claims.Email
	}

	return Identity{
		Subject: idToken.Subject,
		Email:   claims.Email,
		Name:    name,
	}, nil
}
