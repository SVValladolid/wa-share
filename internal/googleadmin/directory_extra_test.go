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
	if directory == nil || directory.service == nil || directory.service.Members == nil {
		t.Fatal("NewDirectory returned a directory without an Admin SDK members client")
	}
}

func TestIsGroupMemberRejectsUnconfiguredDirectory(t *testing.T) {
	tests := []struct {
		name      string
		directory *Directory
	}{
		{name: "nil directory", directory: nil},
		{name: "directory without a service", directory: &Directory{}},
		{name: "directory without a members client", directory: &Directory{service: &admin.Service{}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			member, err := tc.directory.IsGroupMember(context.Background(), "team@example.org", "person@example.org")
			if err == nil || member {
				t.Fatalf("IsGroupMember = %v, %v; want false and error", member, err)
			}
		})
	}
}

func TestIsGroupMemberValidatesInputs(t *testing.T) {
	var requests atomic.Int32
	directory := newTestDirectory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		t.Errorf("unexpected request for invalid input: %s", r.URL.Path)
		http.NotFound(w, r)
	}))

	tests := []struct {
		name    string
		group   string
		email   string
		wantErr string
	}{
		{name: "empty group", group: "", email: "person@example.org", wantErr: "group address is required"},
		{name: "blank group", group: "   ", email: "person@example.org", wantErr: "group address is required"},
		{name: "empty email", group: "team@example.org", email: "", wantErr: "member email is required"},
		{name: "blank email", group: "team@example.org", email: "   ", wantErr: "member email is required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			member, err := directory.IsGroupMember(context.Background(), tc.group, tc.email)
			if err == nil || member {
				t.Fatalf("IsGroupMember(%q, %q) = %v, %v; want false and error", tc.group, tc.email, member, err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("IsGroupMember(%q, %q) error = %q, want it to contain %q", tc.group, tc.email, err, tc.wantErr)
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("HTTP requests for invalid inputs = %d, want 0", got)
	}
}

func TestIsGroupMemberTrimsGroupAndEmail(t *testing.T) {
	paths := make(chan string, 1)
	directory := newTestDirectory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(admin.MembersHasMember{IsMember: true}); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))

	member, err := directory.IsGroupMember(context.Background(), "  team@example.org  ", "  person@example.org  ")
	if err != nil {
		t.Fatalf("IsGroupMember: %v", err)
	}
	if !member {
		t.Fatal("IsGroupMember = false, want true")
	}
	wantPath := "/admin/directory/v1/groups/team@example.org/hasMember/person@example.org"
	if got := <-paths; got != wantPath {
		t.Fatalf("request path = %q, want %q", got, wantPath)
	}
}

func TestIsGroupMemberHonorsCanceledContext(t *testing.T) {
	var requests atomic.Int32
	directory := newTestDirectory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		t.Errorf("unexpected request for a canceled context: %s", r.URL.Path)
		http.Error(w, "canceled", http.StatusBadRequest)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	member, err := directory.IsGroupMember(ctx, "team@example.org", "person@example.org")
	if err == nil {
		t.Fatal("IsGroupMember returned nil error for a canceled context")
	}
	if member {
		t.Fatal("IsGroupMember returned true for a canceled context")
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("HTTP requests with a canceled context = %d, want 0", got)
	}
}

func TestGroupReadOnlyScope(t *testing.T) {
	if GroupReadOnlyScope != admin.AdminDirectoryGroupReadonlyScope {
		t.Fatalf("GroupReadOnlyScope = %q, want %q", GroupReadOnlyScope, admin.AdminDirectoryGroupReadonlyScope)
	}
}
