package googleadmin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	admin "google.golang.org/api/admin/directory/v1"
)

func serviceAccountCredentials(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate service account key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal service account key: %v", err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	credentials, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "test-project",
		"private_key_id": "test-key-id",
		"private_key":    string(pemKey),
		"client_email":   "service@test-project.iam.gserviceaccount.com",
		"client_id":      "1234567890",
		"token_uri":      "https://oauth2.googleapis.com/token",
	})
	if err != nil {
		t.Fatalf("marshal service account credentials: %v", err)
	}
	return credentials
}

func writeCredentialsFile(t *testing.T, contents []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "google-service-account.json")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatalf("write credentials file: %v", err)
	}
	return path
}

func TestNewDirectoryValidatesInputs(t *testing.T) {
	invalidJSON := writeCredentialsFile(t, []byte("not-json"))

	tests := []struct {
		name    string
		file    string
		subject string
		wantErr string
	}{
		{
			name:    "blank credentials file",
			file:    "  ",
			subject: "admin@example.org",
			wantErr: "google service account credentials file is required",
		},
		{
			name:    "blank admin subject",
			file:    "/does/not/exist.json",
			subject: "   ",
			wantErr: "google admin subject is required",
		},
		{
			name:    "missing credentials file",
			file:    filepath.Join(t.TempDir(), "missing.json"),
			subject: "admin@example.org",
			wantErr: "read Google service account credentials file",
		},
		{
			name:    "credentials path is a directory",
			file:    t.TempDir(),
			subject: "admin@example.org",
			wantErr: "read Google service account credentials file",
		},
		{
			name:    "invalid JSON",
			file:    invalidJSON,
			subject: "admin@example.org",
			wantErr: "parse Google service account credentials file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			directory, err := NewDirectory(context.Background(), tc.file, tc.subject)
			if directory != nil || err == nil {
				t.Fatalf("NewDirectory = %v, %v; want nil directory and error", directory, err)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("NewDirectory error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestNewDirectoryAcceptsServiceAccountCredentials(t *testing.T) {
	credentials := writeCredentialsFile(t, serviceAccountCredentials(t))
	directory, err := NewDirectory(context.Background(), credentials, " admin@example.org ")
	if err != nil {
		t.Fatalf("NewDirectory: %v", err)
	}
	if directory == nil || directory.service == nil {
		t.Fatal("NewDirectory returned a directory without an Admin SDK client")
	}
	if directory.maxPages != maxMemberPages {
		t.Fatalf("maxPages = %d, want %d", directory.maxPages, maxMemberPages)
	}
}

func TestListGroupMemberEmailsRejectsUnconfiguredDirectory(t *testing.T) {
	var nilDirectory *Directory
	if _, err := nilDirectory.ListGroupMemberEmails(context.Background(), "team@example.org"); err == nil {
		t.Fatal("nil Directory returned nil error")
	}
	empty := &Directory{}
	if _, err := empty.ListGroupMemberEmails(context.Background(), "team@example.org"); err == nil {
		t.Fatal("Directory without a service returned nil error")
	}
}

func TestListGroupMemberEmailsValidatesGroup(t *testing.T) {
	var requests atomic.Int32
	directory := newTestDirectory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		t.Errorf("unexpected request for invalid group: %s", r.URL.Path)
		http.NotFound(w, r)
	}))

	for _, group := range []string{"", "   "} {
		emails, err := directory.ListGroupMemberEmails(context.Background(), group)
		if err == nil || emails != nil {
			t.Fatalf("ListGroupMemberEmails(%q) = %v, %v; want nil and error", group, emails, err)
		}
		if !strings.Contains(err.Error(), "group address is required") {
			t.Fatalf("ListGroupMemberEmails(%q) error = %q, want required-group error", group, err)
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("HTTP requests for invalid groups = %d, want 0", got)
	}
}

func TestListGroupMemberEmailsTrimsGroupAndMemberEmails(t *testing.T) {
	var requestedPath string
	directory := newTestDirectory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath = r.URL.Path
		response := admin.Members{Members: []*admin.Member{
			{Email: "  spaced@example.org  ", Type: "USER"},
			{Email: "   ", Type: "USER"},
			{Email: "nested@example.org", Type: "GROUP"},
			nil,
		}}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))

	emails, err := directory.ListGroupMemberEmails(context.Background(), "  team@example.org  ")
	if err != nil {
		t.Fatalf("ListGroupMemberEmails: %v", err)
	}
	if !slices.Equal(emails, []string{"spaced@example.org"}) {
		t.Fatalf("members = %v, want the trimmed USER email", emails)
	}
	wantPath := "/admin/directory/v1/groups/team@example.org/members"
	if requestedPath != wantPath {
		t.Fatalf("request path = %q, want %q", requestedPath, wantPath)
	}
}

func TestListGroupMemberEmailsHonorsCanceledContext(t *testing.T) {
	directory := newTestDirectory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request for a canceled context: %s", r.URL.Path)
		http.Error(w, "canceled", http.StatusBadRequest)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	emails, err := directory.ListGroupMemberEmails(ctx, "team@example.org")
	if err == nil {
		t.Fatal("ListGroupMemberEmails returned nil error for a canceled context")
	}
	if emails != nil {
		t.Fatalf("ListGroupMemberEmails returned %v on error", emails)
	}
}

func TestGroupReadOnlyScope(t *testing.T) {
	if GroupReadOnlyScope != admin.AdminDirectoryGroupReadonlyScope {
		t.Fatalf("GroupReadOnlyScope = %q, want %q", GroupReadOnlyScope, admin.AdminDirectoryGroupReadonlyScope)
	}
}
