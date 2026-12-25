package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	setValidConfigEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ListenAddr != ":8080" {
		t.Fatalf("ListenAddr = %q, want :8080", cfg.ListenAddr)
	}
	if cfg.DownloadsDir != "/data/downloads" {
		t.Fatalf("DownloadsDir = %q, want /data/downloads", cfg.DownloadsDir)
	}
	if cfg.VNCAddr != "127.0.0.1:5900" {
		t.Fatalf("VNCAddr = %q, want 127.0.0.1:5900", cfg.VNCAddr)
	}
	if cfg.VNCConnectTimeout != 5*time.Second {
		t.Fatalf("VNCConnectTimeout = %s, want 5s", cfg.VNCConnectTimeout)
	}
	if cfg.VNCMaxDuration != 30*time.Minute {
		t.Fatalf("VNCMaxDuration = %s, want 30m", cfg.VNCMaxDuration)
	}
	if cfg.SessionTTL != 8*time.Hour {
		t.Fatalf("SessionTTL = %s, want 8h", cfg.SessionTTL)
	}
	if !cfg.SecureCookies {
		t.Fatal("SecureCookies = false for an https public URL")
	}
	if cfg.PublicURL.String() != "https://wa-share.example.org" {
		t.Fatalf("PublicURL = %q", cfg.PublicURL)
	}
	if cfg.OIDC.Issuer != "https://accounts.google.com" {
		t.Fatalf("OIDC.Issuer = %q, want Google issuer", cfg.OIDC.Issuer)
	}
	if !slices.Equal(cfg.OIDC.Scopes, []string{"openid", "email", "profile"}) {
		t.Fatalf("OIDC.Scopes = %v, want default scopes", cfg.OIDC.Scopes)
	}
	if cfg.OIDC.HostedDomain != "" {
		t.Fatalf("OIDC.HostedDomain = %q, want empty", cfg.OIDC.HostedDomain)
	}
	if cfg.OIDC.RedirectURL != "https://wa-share.example.org/auth/callback" {
		t.Fatalf("OIDC.RedirectURL = %q", cfg.OIDC.RedirectURL)
	}
}

func TestLoadCustomConfiguration(t *testing.T) {
	setValidConfigEnv(t)
	t.Setenv("WA_SHARE_LISTEN_ADDR", "127.0.0.1:9090")
	t.Setenv("WA_SHARE_DOWNLOADS_DIR", "/srv/downloads")
	t.Setenv("WA_SHARE_VNC_ADDR", "127.0.0.1:5901")
	t.Setenv("WA_SHARE_VNC_CONNECT_TIMEOUT", "2s")
	t.Setenv("WA_SHARE_VNC_MAX_DURATION", "10m")
	t.Setenv("WA_SHARE_SESSION_TTL", "90m")
	t.Setenv("WA_SHARE_OIDC_ISSUER", "https://issuer.example.org")
	t.Setenv("WA_SHARE_OIDC_SCOPES", "email, profile")
	t.Setenv("WA_SHARE_OIDC_HOSTED_DOMAIN", "Example.ORG")
	t.Setenv("WA_SHARE_GOOGLE_GROUP_CACHE_TTL", "5s")
	t.Setenv("WA_SHARE_GOOGLE_RECHECK_INTERVAL", "5m")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9090" {
		t.Fatalf("ListenAddr = %q", cfg.ListenAddr)
	}
	if cfg.DownloadsDir != "/srv/downloads" {
		t.Fatalf("DownloadsDir = %q", cfg.DownloadsDir)
	}
	if cfg.VNCAddr != "127.0.0.1:5901" {
		t.Fatalf("VNCAddr = %q", cfg.VNCAddr)
	}
	if cfg.VNCConnectTimeout != 2*time.Second {
		t.Fatalf("VNCConnectTimeout = %s, want 2s", cfg.VNCConnectTimeout)
	}
	if cfg.VNCMaxDuration != 10*time.Minute {
		t.Fatalf("VNCMaxDuration = %s, want 10m", cfg.VNCMaxDuration)
	}
	if cfg.SessionTTL != 90*time.Minute {
		t.Fatalf("SessionTTL = %s, want 90m", cfg.SessionTTL)
	}
	if cfg.OIDC.Issuer != "https://issuer.example.org" {
		t.Fatalf("OIDC.Issuer = %q", cfg.OIDC.Issuer)
	}
	if !slices.Equal(cfg.OIDC.Scopes, []string{"openid", "email", "profile"}) {
		t.Fatalf("OIDC.Scopes = %v, want openid prepended", cfg.OIDC.Scopes)
	}
	if cfg.OIDC.HostedDomain != "example.org" {
		t.Fatalf("OIDC.HostedDomain = %q, want lowercased", cfg.OIDC.HostedDomain)
	}
	if cfg.Google.GroupCacheTTL != 5*time.Second {
		t.Fatalf("GroupCacheTTL = %s, want 5s", cfg.Google.GroupCacheTTL)
	}
	if cfg.Google.RecheckInterval != 5*time.Minute {
		t.Fatalf("RecheckInterval = %s, want 5m", cfg.Google.RecheckInterval)
	}
}

func TestLoadPublicURLValidation(t *testing.T) {
	tests := []struct {
		name         string
		publicURL    string
		devHTTP      string
		wantErr      string
		wantPublic   string
		wantRedirect string
		wantSecure   bool
	}{
		{
			name:      "missing public URL",
			publicURL: "",
			wantErr:   "WA_SHARE_PUBLIC_URL is required",
		},
		{
			name:      "invalid URL",
			publicURL: "://missing-scheme",
			wantErr:   "WA_SHARE_PUBLIC_URL is not a valid URL",
		},
		{
			name:      "user info",
			publicURL: "https://user:pass@example.org",
			wantErr:   "must not contain user info, a query or a fragment",
		},
		{
			name:      "query",
			publicURL: "https://example.org/?x=1",
			wantErr:   "must not contain user info, a query or a fragment",
		},
		{
			name:      "fragment",
			publicURL: "https://example.org/#fragment",
			wantErr:   "must not contain user info, a query or a fragment",
		},
		{
			name:      "path",
			publicURL: "https://example.org/some/path",
			wantErr:   "must not contain a path",
		},
		{
			name:      "missing host",
			publicURL: "https://",
			wantErr:   "missing a host",
		},
		{
			name:      "unsupported scheme",
			publicURL: "ftp://example.org",
			wantErr:   "must use http or https",
		},
		{
			name:      "invalid development flag",
			publicURL: "https://example.org",
			devHTTP:   "maybe",
			wantErr:   "WA_SHARE_DEV_INSECURE_HTTP must be a boolean",
		},
		{
			name:      "development flag with https",
			publicURL: "https://example.org",
			devHTTP:   "true",
			wantErr:   "WA_SHARE_DEV_INSECURE_HTTP requires an http:// loopback WA_SHARE_PUBLIC_URL",
		},
		{
			name:      "plain http without development flag",
			publicURL: "http://localhost:8080",
			wantErr:   "WA_SHARE_PUBLIC_URL must use https",
		},
		{
			name:      "plain http non-loopback",
			publicURL: "http://wa-share.example.org",
			devHTTP:   "true",
			wantErr:   "WA_SHARE_DEV_INSECURE_HTTP is only allowed with a loopback host",
		},
		{
			name:         "https with trailing slash",
			publicURL:    "https://example.org/",
			wantPublic:   "https://example.org",
			wantRedirect: "https://example.org/auth/callback",
			wantSecure:   true,
		},
		{
			name:         "uppercase scheme",
			publicURL:    "HTTPS://example.org",
			wantPublic:   "https://example.org",
			wantRedirect: "https://example.org/auth/callback",
			wantSecure:   true,
		},
		{
			name:         "loopback localhost development",
			publicURL:    "http://localhost:8080",
			devHTTP:      "true",
			wantPublic:   "http://localhost:8080",
			wantRedirect: "http://localhost:8080/auth/callback",
			wantSecure:   false,
		},
		{
			name:         "loopback IPv4 development",
			publicURL:    "http://127.0.0.1:8080",
			devHTTP:      "true",
			wantPublic:   "http://127.0.0.1:8080",
			wantRedirect: "http://127.0.0.1:8080/auth/callback",
			wantSecure:   false,
		},
		{
			name:         "loopback IPv6 development",
			publicURL:    "http://[::1]:8080",
			devHTTP:      "true",
			wantPublic:   "http://[::1]:8080",
			wantRedirect: "http://[::1]:8080/auth/callback",
			wantSecure:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setValidConfigEnv(t)
			t.Setenv("WA_SHARE_PUBLIC_URL", tc.publicURL)
			t.Setenv("WA_SHARE_DEV_INSECURE_HTTP", tc.devHTTP)
			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("Load returned nil error")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Load error = %q, want it to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.PublicURL.String() != tc.wantPublic {
				t.Fatalf("PublicURL = %q, want %q", cfg.PublicURL, tc.wantPublic)
			}
			if cfg.OIDC.RedirectURL != tc.wantRedirect {
				t.Fatalf("OIDC.RedirectURL = %q, want %q", cfg.OIDC.RedirectURL, tc.wantRedirect)
			}
			if cfg.SecureCookies != tc.wantSecure {
				t.Fatalf("SecureCookies = %v, want %v", cfg.SecureCookies, tc.wantSecure)
			}
		})
	}
}

func TestLoadRequiredEnvironment(t *testing.T) {
	tests := []struct {
		variable string
		want     string
	}{
		{variable: "WA_SHARE_PUBLIC_URL", want: "WA_SHARE_PUBLIC_URL is required"},
		{variable: "WA_SHARE_OIDC_CLIENT_ID", want: "WA_SHARE_OIDC_CLIENT_ID is required"},
		{variable: "WA_SHARE_OIDC_CLIENT_SECRET", want: "WA_SHARE_OIDC_CLIENT_SECRET is required"},
		{variable: "WA_SHARE_GOOGLE_GROUPS", want: "WA_SHARE_GOOGLE_GROUPS is required"},
		{variable: "WA_SHARE_GOOGLE_ADMIN_SUBJECT", want: "WA_SHARE_GOOGLE_ADMIN_SUBJECT is required"},
		{variable: "WA_SHARE_GOOGLE_CREDENTIALS_FILE", want: "WA_SHARE_GOOGLE_CREDENTIALS_FILE is required"},
	}
	for _, tc := range tests {
		t.Run(tc.variable, func(t *testing.T) {
			setValidConfigEnv(t)
			t.Setenv(tc.variable, "   ")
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

func TestLoadDurationValidation(t *testing.T) {
	for _, variable := range []string{
		"WA_SHARE_VNC_CONNECT_TIMEOUT",
		"WA_SHARE_VNC_MAX_DURATION",
		"WA_SHARE_SESSION_TTL",
	} {
		for _, tc := range []struct {
			value string
			want  string
		}{
			{value: "not-a-duration", want: "must be a duration"},
			{value: "0s", want: "must be greater than zero"},
			{value: "-5s", want: "must be greater than zero"},
		} {
			t.Run(variable+"/"+tc.value, func(t *testing.T) {
				setValidConfigEnv(t)
				t.Setenv(variable, tc.value)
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
}

func TestLoadGoogleIntervalBoundsAreInclusive(t *testing.T) {
	tests := []struct {
		name        string
		cacheTTL    string
		recheck     string
		wantCache   time.Duration
		wantRecheck time.Duration
	}{
		{name: "minimums", cacheTTL: "5s", recheck: "5s", wantCache: 5 * time.Second, wantRecheck: 5 * time.Second},
		{name: "maximums", cacheTTL: "5m", recheck: "5m", wantCache: 5 * time.Minute, wantRecheck: 5 * time.Minute},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setValidConfigEnv(t)
			t.Setenv("WA_SHARE_GOOGLE_GROUP_CACHE_TTL", tc.cacheTTL)
			t.Setenv("WA_SHARE_GOOGLE_RECHECK_INTERVAL", tc.recheck)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Google.GroupCacheTTL != tc.wantCache {
				t.Fatalf("GroupCacheTTL = %s, want %s", cfg.Google.GroupCacheTTL, tc.wantCache)
			}
			if cfg.Google.RecheckInterval != tc.wantRecheck {
				t.Fatalf("RecheckInterval = %s, want %s", cfg.Google.RecheckInterval, tc.wantRecheck)
			}
		})
	}
}

func TestScopesEnv(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []string
	}{
		{name: "default", raw: "", want: []string{"openid", "email", "profile"}},
		{name: "no openid", raw: "email, profile", want: []string{"openid", "email", "profile"}},
		{name: "already openid", raw: "openid, email", want: []string{"openid", "email"}},
		{name: "whitespace and empties", raw: " openid , email ,, ", want: []string{"openid", "email"}},
		{name: "blank", raw: "   ", want: []string{"openid", "email", "profile"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("WA_SHARE_OIDC_SCOPES", tc.raw)
			if got := scopesEnv(); !slices.Equal(got, tc.want) {
				t.Fatalf("scopesEnv() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEnvHelpers(t *testing.T) {
	t.Run("env", func(t *testing.T) {
		t.Setenv("WA_SHARE_TEST_ENV", "")
		if got := env("WA_SHARE_TEST_ENV", "fallback"); got != "fallback" {
			t.Fatalf("env(empty) = %q, want fallback", got)
		}
		t.Setenv("WA_SHARE_TEST_ENV", "  value  ")
		if got := env("WA_SHARE_TEST_ENV", "fallback"); got != "value" {
			t.Fatalf("env(value) = %q, want trimmed value", got)
		}
	})
	t.Run("requiredEnv", func(t *testing.T) {
		t.Setenv("WA_SHARE_TEST_REQUIRED", "  ")
		if _, err := requiredEnv("WA_SHARE_TEST_REQUIRED"); err == nil {
			t.Fatal("requiredEnv accepted a blank value")
		}
		t.Setenv("WA_SHARE_TEST_REQUIRED", "  value  ")
		got, err := requiredEnv("WA_SHARE_TEST_REQUIRED")
		if err != nil || got != "value" {
			t.Fatalf("requiredEnv = %q, %v; want trimmed value", got, err)
		}
	})
	t.Run("requiredEmailEnv", func(t *testing.T) {
		t.Setenv("WA_SHARE_TEST_EMAIL", "")
		if _, err := requiredEmailEnv("WA_SHARE_TEST_EMAIL"); err == nil {
			t.Fatal("requiredEmailEnv accepted an empty value")
		}
		t.Setenv("WA_SHARE_TEST_EMAIL", "not-an-email")
		if _, err := requiredEmailEnv("WA_SHARE_TEST_EMAIL"); err == nil {
			t.Fatal("requiredEmailEnv accepted an invalid email")
		}
		t.Setenv("WA_SHARE_TEST_EMAIL", " User@Example.org ")
		got, err := requiredEmailEnv("WA_SHARE_TEST_EMAIL")
		if err != nil || got != "user@example.org" {
			t.Fatalf("requiredEmailEnv = %q, %v; want normalized email", got, err)
		}
	})
	t.Run("boolEnv", func(t *testing.T) {
		for _, tc := range []struct {
			value string
			want  bool
		}{
			{value: "", want: false},
			{value: "true", want: true},
			{value: "1", want: true},
			{value: "false", want: false},
			{value: "0", want: false},
		} {
			t.Setenv("WA_SHARE_TEST_BOOL", tc.value)
			got, err := boolEnv("WA_SHARE_TEST_BOOL")
			if err != nil || got != tc.want {
				t.Fatalf("boolEnv(%q) = %v, %v; want %v", tc.value, got, err, tc.want)
			}
		}
		t.Setenv("WA_SHARE_TEST_BOOL", "maybe")
		if _, err := boolEnv("WA_SHARE_TEST_BOOL"); err == nil {
			t.Fatal("boolEnv accepted an invalid boolean")
		}
	})
	t.Run("isLoopbackHost", func(t *testing.T) {
		for _, tc := range []struct {
			host string
			want bool
		}{
			{host: "localhost", want: true},
			{host: "LOCALHOST", want: true},
			{host: "127.0.0.1", want: true},
			{host: "127.5.6.7", want: true},
			{host: "::1", want: true},
			{host: "10.0.0.1", want: false},
			{host: "example.org", want: false},
			{host: "localhost.example.org", want: false},
			{host: "", want: false},
		} {
			if got := isLoopbackHost(tc.host); got != tc.want {
				t.Fatalf("isLoopbackHost(%q) = %v, want %v", tc.host, got, tc.want)
			}
		}
	})
	t.Run("normalizeEmail", func(t *testing.T) {
		tests := []struct {
			value   string
			want    string
			wantErr string
		}{
			{value: " Team@Example.org ", want: "team@example.org"},
			{value: "", wantErr: "empty email address"},
			{value: "Name <team@example.org>", wantErr: "must not contain a display name"},
			{value: "not-an-email", wantErr: "invalid email address"},
			{value: "a@example.org, b@example.org", wantErr: "invalid email address"},
		}
		for _, tc := range tests {
			got, err := normalizeEmail(tc.value)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("normalizeEmail(%q) error = %v, want %q", tc.value, err, tc.wantErr)
				}
				continue
			}
			if err != nil || got != tc.want {
				t.Fatalf("normalizeEmail(%q) = %q, %v; want %q", tc.value, got, err, tc.want)
			}
		}
	})
	t.Run("durationEnv", func(t *testing.T) {
		t.Setenv("WA_SHARE_TEST_DURATION", "")
		if got, err := durationEnv("WA_SHARE_TEST_DURATION", 2*time.Second); err != nil || got != 2*time.Second {
			t.Fatalf("durationEnv(empty) = %s, %v; want fallback", got, err)
		}
		t.Setenv("WA_SHARE_TEST_DURATION", "3s")
		if got, err := durationEnv("WA_SHARE_TEST_DURATION", 2*time.Second); err != nil || got != 3*time.Second {
			t.Fatalf("durationEnv(value) = %s, %v; want 3s", got, err)
		}
		for _, value := range []string{"nope", "0s", "-1s"} {
			t.Setenv("WA_SHARE_TEST_DURATION", value)
			if _, err := durationEnv("WA_SHARE_TEST_DURATION", time.Second); err == nil {
				t.Fatalf("durationEnv(%q) returned nil error", value)
			}
		}
	})
	t.Run("boundedDurationEnv", func(t *testing.T) {
		t.Setenv("WA_SHARE_TEST_BOUNDED", "5s")
		if got, err := boundedDurationEnv("WA_SHARE_TEST_BOUNDED", time.Minute, 5*time.Second, 5*time.Minute); err != nil || got != 5*time.Second {
			t.Fatalf("boundedDurationEnv(lower bound) = %s, %v; want 5s", got, err)
		}
		t.Setenv("WA_SHARE_TEST_BOUNDED", "5m")
		if got, err := boundedDurationEnv("WA_SHARE_TEST_BOUNDED", time.Minute, 5*time.Second, 5*time.Minute); err != nil || got != 5*time.Minute {
			t.Fatalf("boundedDurationEnv(upper bound) = %s, %v; want 5m", got, err)
		}
		t.Setenv("WA_SHARE_TEST_BOUNDED", "4s")
		if _, err := boundedDurationEnv("WA_SHARE_TEST_BOUNDED", time.Minute, 5*time.Second, 5*time.Minute); err == nil {
			t.Fatal("boundedDurationEnv accepted a value below the minimum")
		}
	})
}
