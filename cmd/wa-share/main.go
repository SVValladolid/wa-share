package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SVValladolid/wa-share/internal/auth"
	"github.com/SVValladolid/wa-share/internal/config"
	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/SVValladolid/wa-share/internal/server"
	"github.com/SVValladolid/wa-share/internal/vnc"
)

// notConfiguredAuthorizer keeps the skeleton fail-closed. Replace it with the
// Google Workspace group authorizer described in docs/oidc.md.
//
// TODO(extension): implement direct Google Admin SDK membership checks,
// nested groups, caching, and active-session revalidation.
type notConfiguredAuthorizer struct{}

func (notConfiguredAuthorizer) Authorize(context.Context, auth.Identity) (bool, error) {
	return false, errors.New("group authorization is not configured")
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("configuration: %v", err)
	}

	downloads, err := os.OpenRoot(cfg.DownloadsDir)
	if err != nil {
		log.Fatalf("open downloads directory %q: %v", cfg.DownloadsDir, err)
	}
	defer downloads.Close()

	discoveryCtx, cancelDiscovery := context.WithTimeout(context.Background(), 15*time.Second)
	authService, err := auth.New(discoveryCtx, auth.Config{
		Issuer:        cfg.OIDC.Issuer,
		ClientID:      cfg.OIDC.ClientID,
		ClientSecret:  cfg.OIDC.ClientSecret,
		RedirectURL:   cfg.OIDC.RedirectURL,
		Scopes:        cfg.OIDC.Scopes,
		HostedDomain:  cfg.OIDC.HostedDomain,
		SecureCookies: cfg.SecureCookies,
		SessionTTL:    cfg.SessionTTL,
	})
	cancelDiscovery()
	if err != nil {
		log.Fatalf("configure OIDC: %v", err)
	}

	leases := lease.New()
	bridge := vnc.New(cfg.VNCAddr, leases, cfg.VNCMaxDuration, cfg.VNCConnectTimeout)

	// TODO(extension): replace with the implemented group authorizer. Until
	// then, every authenticated request fails closed with 503.
	authorizer := auth.Authorizer(notConfiguredAuthorizer{})
	log.Print("WARNING: group authorization is not implemented; protected requests will fail closed")

	app, err := server.New(server.Dependencies{
		Auth:       authService,
		Authorizer: authorizer,
		Lease:      leases,
		Bridge:     bridge,
		Downloads:  downloads,
	})
	if err != nil {
		log.Fatalf("construct HTTP server: %v", err)
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           app.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	shutdownSignal, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-shutdownSignal.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()

	log.Printf("listening on %s; public URL %s", cfg.ListenAddr, cfg.PublicURL)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
}
