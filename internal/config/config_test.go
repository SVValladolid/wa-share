package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func setValidConfigEnv(t *testing.T) {
	t.Helper()
	t.Setenv("WA_SHARE_PUBLIC_URL", "https://wa-share.example.org")
	t.Setenv("WA_SHARE_OIDC_CLIENT_ID", "client-id")
	t.Setenv("WA_SHARE_OIDC_CLIENT_SECRET", "client-secret")
	t.Setenv("WA_SHARE_GOOGLE_GROUPS", "Team@Example.org, other@example.org, team@example.org")
	t.Setenv("WA_SHARE_GOOGLE_ADMIN_SUBJECT", "Admin@Example.org")
	t.Setenv("WA_SHARE_GOOGLE_CREDENTIALS_FILE", "/run/secrets/google-service-account.json")
	// Clear optional settings so tests do not depend on the ambient environment.
	for _, name := range []string{
		"WA_SHARE_DEV_INSECURE_HTTP",
		"WA_SHARE_LISTEN_ADDR",
		"WA_SHARE_DOWNLOADS_DIR",
		"WA_SHARE_VNC_ADDR",
		"WA_SHARE_VNC_CONNECT_TIMEOUT",
		"WA_SHARE_VNC_MAX_DURATION",
		"WA_SHARE_SESSION_TTL",
		"WA_SHARE_OIDC_ISSUER",
		"WA_SHARE_OIDC_SCOPES",
		"WA_SHARE_OIDC_HOSTED_DOMAIN",
		"WA_SHARE_GOOGLE_GROUP_CACHE_TTL",
		"WA_SHARE_GOOGLE_RECHECK_INTERVAL",
	} {
		t.Setenv(name, "")
	}
}

func TestLoadGoogleAuthorizationConfig(t *testing.T) {
	setValidConfigEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	wantGroups := []string{"team@example.org", "other@example.org"}
	if !slices.Equal(cfg.Google.Groups, wantGroups) {
		t.Fatalf("Google.Groups = %v, want %v", cfg.Google.Groups, wantGroups)
	}
	if cfg.Google.AdminSubject != "admin@example.org" {
		t.Fatalf("Google.AdminSubject = %q, want admin@example.org", cfg.Google.AdminSubject)
	}
	if cfg.Google.CredentialsFile != "/run/secrets/google-service-account.json" {
		t.Fatalf("Google.CredentialsFile = %q", cfg.Google.CredentialsFile)
	}
	if cfg.Google.GroupCacheTTL != time.Minute {
		t.Fatalf("Google.GroupCacheTTL = %s, want 1m", cfg.Google.GroupCacheTTL)
	}
	if cfg.Google.RecheckInterval != time.Minute {
		t.Fatalf("Google.RecheckInterval = %s, want 1m", cfg.Google.RecheckInterval)
	}
}

func TestLoadValidatesGoogleAuthorizationConfig(t *testing.T) {
	tests := []struct {
		name     string
		variable string
		value    string
		want     string
	}{
		{
			name:     "missing groups",
			variable: "WA_SHARE_GOOGLE_GROUPS",
			value:    "",
			want:     "WA_SHARE_GOOGLE_GROUPS is required",
		},
		{
			name:     "empty group entry",
			variable: "WA_SHARE_GOOGLE_GROUPS",
			value:    "team@example.org,,other@example.org",
			want:     "WA_SHARE_GOOGLE_GROUPS contains an empty group address",
		},
		{
			name:     "invalid group address",
			variable: "WA_SHARE_GOOGLE_GROUPS",
			value:    "not-an-address",
			want:     "WA_SHARE_GOOGLE_GROUPS contains an invalid group address",
		},
		{
			name:     "missing admin subject",
			variable: "WA_SHARE_GOOGLE_ADMIN_SUBJECT",
			value:    "",
			want:     "WA_SHARE_GOOGLE_ADMIN_SUBJECT is required",
		},
		{
			name:     "invalid admin subject",
			variable: "WA_SHARE_GOOGLE_ADMIN_SUBJECT",
			value:    "not-an-address",
			want:     "WA_SHARE_GOOGLE_ADMIN_SUBJECT is not a valid email address",
		},
		{
			name:     "missing credentials file",
			variable: "WA_SHARE_GOOGLE_CREDENTIALS_FILE",
			value:    "",
			want:     "WA_SHARE_GOOGLE_CREDENTIALS_FILE is required",
		},
		{
			name:     "invalid cache TTL",
			variable: "WA_SHARE_GOOGLE_GROUP_CACHE_TTL",
			value:    "soon",
			want:     "WA_SHARE_GOOGLE_GROUP_CACHE_TTL must be a duration",
		},
		{
			name:     "zero cache TTL",
			variable: "WA_SHARE_GOOGLE_GROUP_CACHE_TTL",
			value:    "0s",
			want:     "WA_SHARE_GOOGLE_GROUP_CACHE_TTL must be greater than zero",
		},
		{
			name:     "cache TTL below minimum",
			variable: "WA_SHARE_GOOGLE_GROUP_CACHE_TTL",
			value:    "4s",
			want:     "WA_SHARE_GOOGLE_GROUP_CACHE_TTL must be between 5s and 5m",
		},
		{
			name:     "cache TTL above maximum",
			variable: "WA_SHARE_GOOGLE_GROUP_CACHE_TTL",
			value:    "6m",
			want:     "WA_SHARE_GOOGLE_GROUP_CACHE_TTL must be between 5s and 5m",
		},
		{
			name:     "invalid recheck interval",
			variable: "WA_SHARE_GOOGLE_RECHECK_INTERVAL",
			value:    "later",
			want:     "WA_SHARE_GOOGLE_RECHECK_INTERVAL must be a duration",
		},
		{
			name:     "zero recheck interval",
			variable: "WA_SHARE_GOOGLE_RECHECK_INTERVAL",
			value:    "0s",
			want:     "WA_SHARE_GOOGLE_RECHECK_INTERVAL must be greater than zero",
		},
		{
			name:     "recheck interval below minimum",
			variable: "WA_SHARE_GOOGLE_RECHECK_INTERVAL",
			value:    "4s",
			want:     "WA_SHARE_GOOGLE_RECHECK_INTERVAL must be between 5s and 5m",
		},
		{
			name:     "recheck interval above maximum",
			variable: "WA_SHARE_GOOGLE_RECHECK_INTERVAL",
			value:    "6m",
			want:     "WA_SHARE_GOOGLE_RECHECK_INTERVAL must be between 5s and 5m",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setValidConfigEnv(t)
			t.Setenv(tc.variable, tc.value)
			_, err := Load()
			if err == nil {
				t.Fatal("Load returned nil error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}
