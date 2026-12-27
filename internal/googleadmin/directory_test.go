package googleadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	admin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/option"
)

func TestIsGroupMemberUsesHasMemberEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name     string
		isMember bool
	}{
		{name: "member", isMember: true},
		{name: "non-member", isMember: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet {
					t.Errorf("method = %q, want GET", r.Method)
				}
				if want := "/admin/directory/v1/groups/wa-share-users@example.org/hasMember/person@example.org"; r.URL.Path != want {
					t.Errorf("request path = %q, want %q", r.URL.Path, want)
				}
				if r.URL.Query().Has("includeDerivedMembership") {
					t.Errorf("includeDerivedMembership query must not be sent")
				}
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(admin.MembersHasMember{IsMember: tc.isMember}); err != nil {
					t.Errorf("encode response: %v", err)
				}
			}))
			defer server.Close()

			service, err := admin.NewService(context.Background(), option.WithHTTPClient(server.Client()))
			if err != nil {
				t.Fatalf("admin.NewService: %v", err)
			}
			service.BasePath = server.URL + "/"
			directory := &Directory{service: service}

			member, err := directory.IsGroupMember(context.Background(), "wa-share-users@example.org", "person@example.org")
			if err != nil {
				t.Fatalf("IsGroupMember: %v", err)
			}
			if member != tc.isMember {
				t.Fatalf("IsGroupMember = %v, want %v", member, tc.isMember)
			}
			if got := requests.Load(); got != 1 {
				t.Fatalf("requests = %d, want 1", got)
			}
		})
	}
}

func TestIsGroupMemberReturnsDirectoryErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied", http.StatusForbidden)
	}))
	defer server.Close()

	service, err := admin.NewService(context.Background(), option.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("admin.NewService: %v", err)
	}
	service.BasePath = server.URL + "/"
	directory := &Directory{service: service}

	member, err := directory.IsGroupMember(context.Background(), "wa-share-users@example.org", "person@example.org")
	if err == nil {
		t.Fatal("IsGroupMember returned nil error for a 403 response")
	}
	if member {
		t.Fatal("IsGroupMember returned true on an error")
	}
}

func TestIsGroupMemberReturnsCrossDomainNestedErrors(t *testing.T) {
	directory := newTestDirectory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		if err := json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{
				"code":    http.StatusBadRequest,
				"message": "Invalid input",
			},
		}); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))

	// members.hasMember rejects nested membership that crosses domains. The
	// lookup must fail closed rather than falling back to another API.
	member, err := directory.IsGroupMember(context.Background(), "team@example.org", "person@other.example")
	if err == nil {
		t.Fatal("IsGroupMember returned nil error for a cross-domain nested lookup")
	}
	if member {
		t.Fatal("IsGroupMember returned true for a cross-domain nested lookup error")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "invalid input") {
		t.Fatalf("error = %q, want the Admin API Invalid input error", err)
	}
}

func TestIsGroupMemberRejectsNilResponse(t *testing.T) {
	directory := newTestDirectory(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write([]byte("null")); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))

	member, err := directory.IsGroupMember(context.Background(), "team@example.org", "person@example.org")
	if err == nil {
		t.Fatal("IsGroupMember returned nil error for a nil Admin SDK response")
	}
	if member {
		t.Fatal("IsGroupMember returned true for a nil Admin SDK response")
	}
	if !strings.Contains(err.Error(), "empty Admin SDK response") {
		t.Fatalf("error = %q, want an empty-response error", err)
	}
}

func newTestDirectory(t *testing.T, handler http.Handler) *Directory {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	service, err := admin.NewService(context.Background(), option.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatalf("admin.NewService: %v", err)
	}
	service.BasePath = server.URL + "/"
	return &Directory{service: service}
}
