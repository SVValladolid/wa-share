package config

import (
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListenAddr        = ":8080"
	defaultDownloadsDir      = "/data/downloads"
	defaultVNCAddr           = "127.0.0.1:5900"
	defaultVNCConnectTimeout = 5 * time.Second
	defaultVNCMaxDuration    = 30 * time.Minute
	defaultSessionTTL        = 8 * time.Hour
	defaultOIDCIssuer        = "https://accounts.google.com"
	defaultOIDCScopes        = "openid,email,profile"
	defaultGroupCacheTTL     = time.Minute
	defaultRecheckInterval   = time.Minute
	minGoogleGroupInterval   = 5 * time.Second
	maxGoogleGroupInterval   = 5 * time.Minute
)

type Config struct {
	ListenAddr        string
	PublicURL         *url.URL
	SecureCookies     bool
	DownloadsDir      string
	VNCAddr           string
	VNCConnectTimeout time.Duration
	VNCMaxDuration    time.Duration
	SessionTTL        time.Duration
	OIDC              OIDCConfig
	Google            GoogleConfig
}

type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	HostedDomain string
}

type GoogleConfig struct {
	Groups          []string
	AdminSubject    string
	CredentialsFile string
	GroupCacheTTL   time.Duration
	RecheckInterval time.Duration
}

func Load() (Config, error) {
	publicURL, secureCookies, err := loadPublicURL()
	if err != nil {
		return Config{}, err
	}

	clientID, err := requiredEnv("WA_SHARE_OIDC_CLIENT_ID")
	if err != nil {
		return Config{}, err
	}
	clientSecret, err := requiredEnv("WA_SHARE_OIDC_CLIENT_SECRET")
	if err != nil {
		return Config{}, err
	}

	vncConnectTimeout, err := durationEnv("WA_SHARE_VNC_CONNECT_TIMEOUT", defaultVNCConnectTimeout)
	if err != nil {
		return Config{}, err
	}
	vncMaxDuration, err := durationEnv("WA_SHARE_VNC_MAX_DURATION", defaultVNCMaxDuration)
	if err != nil {
		return Config{}, err
	}
	sessionTTL, err := durationEnv("WA_SHARE_SESSION_TTL", defaultSessionTTL)
	if err != nil {
		return Config{}, err
	}

	groups, err := groupListEnv("WA_SHARE_GOOGLE_GROUPS")
	if err != nil {
		return Config{}, err
	}
	adminSubject, err := requiredEmailEnv("WA_SHARE_GOOGLE_ADMIN_SUBJECT")
	if err != nil {
		return Config{}, err
	}
	credentialsFile, err := requiredEnv("WA_SHARE_GOOGLE_CREDENTIALS_FILE")
	if err != nil {
		return Config{}, err
	}
	groupCacheTTL, err := boundedDurationEnv(
		"WA_SHARE_GOOGLE_GROUP_CACHE_TTL",
		defaultGroupCacheTTL,
		minGoogleGroupInterval,
		maxGoogleGroupInterval,
	)
	if err != nil {
		return Config{}, err
	}
	recheckInterval, err := boundedDurationEnv(
		"WA_SHARE_GOOGLE_RECHECK_INTERVAL",
		defaultRecheckInterval,
		minGoogleGroupInterval,
		maxGoogleGroupInterval,
	)
	if err != nil {
		return Config{}, err
	}

	redirectURL := strings.TrimSuffix(publicURL.String(), "/") + "/auth/callback"

	return Config{
		ListenAddr:        env("WA_SHARE_LISTEN_ADDR", defaultListenAddr),
		PublicURL:         publicURL,
		SecureCookies:     secureCookies,
		DownloadsDir:      env("WA_SHARE_DOWNLOADS_DIR", defaultDownloadsDir),
		VNCAddr:           env("WA_SHARE_VNC_ADDR", defaultVNCAddr),
		VNCConnectTimeout: vncConnectTimeout,
		VNCMaxDuration:    vncMaxDuration,
		SessionTTL:        sessionTTL,
		OIDC: OIDCConfig{
			Issuer:       env("WA_SHARE_OIDC_ISSUER", defaultOIDCIssuer),
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Scopes:       scopesEnv(),
			HostedDomain: strings.ToLower(env("WA_SHARE_OIDC_HOSTED_DOMAIN", "")),
		},
		Google: GoogleConfig{
			Groups:          groups,
			AdminSubject:    adminSubject,
			CredentialsFile: credentialsFile,
			GroupCacheTTL:   groupCacheTTL,
			RecheckInterval: recheckInterval,
		},
	}, nil
}

func loadPublicURL() (*url.URL, bool, error) {
	raw, err := requiredEnv("WA_SHARE_PUBLIC_URL")
	if err != nil {
		return nil, false, err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false, fmt.Errorf("WA_SHARE_PUBLIC_URL is not a valid URL: %w", err)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, false, fmt.Errorf("WA_SHARE_PUBLIC_URL must not contain user info, a query or a fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, false, fmt.Errorf("WA_SHARE_PUBLIC_URL must not contain a path")
	}
	u.Path = ""
	u.RawPath = ""
	if u.Hostname() == "" {
		return nil, false, fmt.Errorf("WA_SHARE_PUBLIC_URL is missing a host")
	}

	u.Scheme = strings.ToLower(u.Scheme)
	devHTTP, err := boolEnv("WA_SHARE_DEV_INSECURE_HTTP")
	if err != nil {
		return nil, false, err
	}

	switch u.Scheme {
	case "https":
		if devHTTP {
			return nil, false, fmt.Errorf("WA_SHARE_DEV_INSECURE_HTTP requires an http:// loopback WA_SHARE_PUBLIC_URL")
		}
		return u, true, nil
	case "http":
		if !devHTTP {
			return nil, false, fmt.Errorf("WA_SHARE_PUBLIC_URL must use https; set WA_SHARE_DEV_INSECURE_HTTP=true only for loopback HTTP development")
		}
		if !isLoopbackHost(u.Hostname()) {
			return nil, false, fmt.Errorf("WA_SHARE_DEV_INSECURE_HTTP is only allowed with a loopback host")
		}
		return u, false, nil
	default:
		return nil, false, fmt.Errorf("WA_SHARE_PUBLIC_URL must use http or https")
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func scopesEnv() []string {
	raw := env("WA_SHARE_OIDC_SCOPES", defaultOIDCScopes)
	var scopes []string
	hasOpenID := false
	for _, scope := range strings.Split(raw, ",") {
		scope = strings.TrimSpace(scope)
		if scope == "" {
			continue
		}
		if scope == "openid" {
			hasOpenID = true
		}
		scopes = append(scopes, scope)
	}
	if !hasOpenID {
		scopes = append([]string{"openid"}, scopes...)
	}
	return scopes
}

func env(name, fallback string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	return value
}

func requiredEnv(name string) (string, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	return value, nil
}

func requiredEmailEnv(name string) (string, error) {
	value, err := requiredEnv(name)
	if err != nil {
		return "", err
	}
	normalized, err := normalizeEmail(value)
	if err != nil {
		return "", fmt.Errorf("%s is not a valid email address: %w", name, err)
	}
	return normalized, nil
}

func groupListEnv(name string) ([]string, error) {
	raw, err := requiredEnv(name)
	if err != nil {
		return nil, err
	}
	var groups []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("%s contains an empty group address", name)
		}
		group, err := normalizeEmail(part)
		if err != nil {
			return nil, fmt.Errorf("%s contains an invalid group address %q: %w", name, part, err)
		}
		if _, ok := seen[group]; ok {
			continue
		}
		seen[group] = struct{}{}
		groups = append(groups, group)
	}
	if len(groups) == 0 {
		return nil, fmt.Errorf("%s is required", name)
	}
	return groups, nil
}

func normalizeEmail(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "", fmt.Errorf("empty email address")
	}
	address, err := mail.ParseAddress(value)
	if err != nil {
		return "", fmt.Errorf("invalid email address")
	}
	if address.Address != value {
		return "", fmt.Errorf("email address must not contain a display name")
	}
	if !strings.Contains(value, "@") {
		return "", fmt.Errorf("invalid email address")
	}
	return value, nil
}

func durationEnv(name string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration: %w", name, err)
	}
	if value <= 0 {
		return 0, fmt.Errorf("%s must be greater than zero", name)
	}
	return value, nil
}

func boundedDurationEnv(name string, fallback, minimum, maximum time.Duration) (time.Duration, error) {
	value, err := durationEnv(name, fallback)
	if err != nil {
		return 0, err
	}
	if value < minimum || value > maximum {
		return 0, fmt.Errorf("%s must be between %s and %s", name, minimum, maximum)
	}
	return value, nil
}

func boolEnv(name string) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return false, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean: %w", name, err)
	}
	return value, nil
}
