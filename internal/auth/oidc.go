package auth

import (
	"context"
	"crypto/rand"
	"net/http"
	"os"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

type Session struct {
	Email   string
	Expires time.Time
}

var (
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	sessions sync.Map // session ID -> Session
	domain   = "example.org"
)

func setup(ctx context.Context) error {
	p, err := oidc.NewProvider(ctx, "https://accounts.google.com")
	if err != nil {
		return err
	}
	id := os.Getenv("OIDC_CLIENT_ID")
	oauth = &oauth2.Config{
		ClientID:     id,
		ClientSecret: os.Getenv("OIDC_CLIENT_SECRET"),
		RedirectURL:  "http://localhost:6080/auth/callback",
		Endpoint:     p.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, "email"},
	}
	verifier = p.Verifier(&oidc.Config{ClientID: id})
	return nil
}

func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/",
		MaxAge: maxAge, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode})
}

// Detect: no valid session cookie means not authenticated
func requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil {
			if v, ok := sessions.Load(c.Value); ok &&
				time.Now().Before(v.(Session).Expires) {
				next.ServeHTTP(w, r)
				return
			}
		}
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/auth/login", http.StatusFound)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}

// Redirect to Google
func login(w http.ResponseWriter, r *http.Request) {
	state, nonce, pkce := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	setCookie(w, "state", state, 300)
	setCookie(w, "nonce", nonce, 300)
	setCookie(w, "pkce", pkce, 300)
	http.Redirect(w, r, oauth.AuthCodeURL(state, oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(pkce),
		oauth2.SetAuthURLParam("hd", domain)), http.StatusFound)
}

// Handle the callback
func callback(w http.ResponseWriter, r *http.Request) {
	fail := func() { http.Error(w, "login failed", http.StatusForbidden) }

	state, e1 := r.Cookie("state")
	nonce, e2 := r.Cookie("nonce")
	pkce, e3 := r.Cookie("pkce")
	if e1 != nil || e2 != nil || e3 != nil || r.FormValue("state") != state.Value {
		fail()
		return
	}
	tok, err := oauth.Exchange(r.Context(), r.FormValue("code"),
		oauth2.VerifierOption(pkce.Value))
	if err != nil {
		fail()
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := verifier.Verify(r.Context(), raw) // signature, issuer, audience, expiry
	if err != nil || idt.Nonce != nonce.Value {
		fail()
		return
	}
	var c struct {
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
		HD       string `json:"hd"`
	}
	if idt.Claims(&c) != nil || !c.Verified || c.HD != domain {
		fail()
		return
	}
	sid := rand.Text()
	sessions.Store(sid, Session{c.Email, time.Now().Add(8 * time.Hour)})
	setCookie(w, "session", sid, 8*3600)
	http.Redirect(w, r, "/", http.StatusFound)
}
