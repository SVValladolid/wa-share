package googleadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	admin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/option"
)

func TestListGroupMemberEmailsUsesDerivedMembershipAndPagination(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/directory/v1/groups/wa-share-users@example.org/members" {
			t.Errorf("unexpected request path %q", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if got := r.URL.Query().Get("includeDerivedMembership"); got != "true" {
			t.Errorf("includeDerivedMembership = %q, want true", got)
		}
		pageToken := r.URL.Query().Get("pageToken")
		mu.Lock()
		requests = append(requests, pageToken)
		mu.Unlock()

		response := admin.Members{}
		switch pageToken {
		case "":
			response.Members = []*admin.Member{
				{Email: "direct@example.org", Type: "USER"},
				{Email: "nested-group@example.org", Type: "GROUP"},
			}
			response.NextPageToken = "next-page"
		case "next-page":
			response.Members = []*admin.Member{
				{Email: "nested@example.org", Type: "USER"},
			}
		default:
			t.Errorf("unexpected page token %q", pageToken)
			http.Error(w, "unexpected page", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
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

	emails, err := directory.ListGroupMemberEmails(context.Background(), "wa-share-users@example.org")
	if err != nil {
		t.Fatalf("ListGroupMemberEmails: %v", err)
	}
	want := []string{"direct@example.org", "nested@example.org"}
	if !slices.Equal(emails, want) {
		t.Fatalf("members = %v, want %v", emails, want)
	}
	mu.Lock()
	gotRequests := append([]string(nil), requests...)
	mu.Unlock()
	if !slices.Equal(gotRequests, []string{"", "next-page"}) {
		t.Fatalf("page tokens = %v, want empty then next-page", requests)
	}
}

func TestListGroupMemberEmailsReturnsDirectoryErrors(t *testing.T) {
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

	emails, err := directory.ListGroupMemberEmails(context.Background(), "wa-share-users@example.org")
	if err == nil {
		t.Fatal("ListGroupMemberEmails returned nil error for a 403 response")
	}
	if emails != nil {
		t.Fatalf("ListGroupMemberEmails returned members %v on error", emails)
	}
}
