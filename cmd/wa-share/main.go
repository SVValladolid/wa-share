package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SVValladolid/wa-share/internal/auth"
	"github.com/SVValladolid/wa-share/internal/config"
	"github.com/SVValladolid/wa-share/internal/googleadmin"
	"github.com/SVValladolid/wa-share/internal/lease"
	"github.com/SVValladolid/wa-share/internal/server"
	"github.com/SVValladolid/wa-share/internal/vnc"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (err error) {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}

	downloads, err := os.OpenRoot(cfg.DownloadsDir)
	if err != nil {
		return fmt.Errorf("open downloads directory %q: %w", cfg.DownloadsDir, err)
	}
	defer func() {
		if closeErr := downloads.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close downloads directory %q: %w", cfg.DownloadsDir, closeErr)
		}
	}()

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
		return fmt.Errorf("configure OIDC: %w", err)
	}

	leases := lease.New()
	bridge := vnc.New(cfg.VNCAddr, leases, cfg.VNCMaxDuration, cfg.VNCConnectTimeout)

	directory, err := googleadmin.NewDirectory(context.Background(), cfg.Google.CredentialsFile, cfg.Google.AdminSubject)
	if err != nil {
		return fmt.Errorf("configure Google group directory: %w", err)
	}
	groupAuthorizer, err := auth.NewGroupAuthorizer(directory, auth.GroupAuthorizerConfig{
		Groups:   cfg.Google.Groups,
		CacheTTL: cfg.Google.GroupCacheTTL,
	})
	if err != nil {
		return fmt.Errorf("configure group authorization: %w", err)
	}
	log.Printf("group authorization enabled for %d Google Workspace group(s); cache TTL %s; recheck interval %s",
		len(cfg.Google.Groups), cfg.Google.GroupCacheTTL, cfg.Google.RecheckInterval)

	app, err := server.New(server.Dependencies{
		Auth:            authService,
		Authorizer:      groupAuthorizer,
		Lease:           leases,
		Bridge:          bridge,
		Downloads:       downloads,
		RecheckInterval: cfg.Google.RecheckInterval,
	})
	if err != nil {
		return fmt.Errorf("construct HTTP server: %w", err)
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           app.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	shutdownSignal, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	monitorCtx, stopMonitor := context.WithCancel(context.Background())
	defer stopMonitor()
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		app.MonitorSessions(monitorCtx)
	}()

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- httpServer.ListenAndServe()
	}()

	log.Printf("listening on %s; public URL %s", cfg.ListenAddr, cfg.PublicURL)
	var serveErr error
	select {
	case serveErr = <-serveDone:
	case <-shutdownSignal.Done():
		stopMonitor()
		app.CloseConnections()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown: %v", err)
		}
		serveErr = <-serveDone
	}

	stopMonitor()
	app.CloseConnections()
	<-monitorDone
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", serveErr)
	}
	return nil
}
