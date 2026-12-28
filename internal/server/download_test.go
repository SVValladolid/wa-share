package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SVValladolid/wa-share/internal/auth"
)

func TestIsDownloadableName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{name: "report.txt", want: true},
		{name: "with space.txt", want: true},
		{name: "archive.tar.gz", want: true},
		{name: "report", want: true},
		{name: "x.crdownload.txt", want: true},
		{name: "", want: false},
		{name: ".", want: false},
		{name: "..", want: false},
		{name: ".hidden", want: false},
		{name: "partial.crdownload", want: false},
		{name: "a/b", want: false},
		{name: "a\\b", want: false},
		{name: "nested/file", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isDownloadableName(tc.name); got != tc.want {
				t.Fatalf("isDownloadableName(%q) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func newDownloadTestEnv(t *testing.T) *testEnv {
	t.Helper()
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)
	return env
}

func TestDownloadsRemainAvailableWhileVNCIsBusy(t *testing.T) {
	authorizer := &fakeAuthorizer{}
	authorizer.setCached(true, nil)
	authorizer.setFresh(true, nil)
	authorizer.setBatch(auth.FreshDecision{Allowed: true})
	service := newTestAuthService(t, time.Hour)
	env := newTestEnvWithDependencies(t, service, authorizer, time.Minute)

	cookie, _ := connectTestWebSocket(t, env, auth.Identity{Subject: "subject-1", Email: testUserEmail})
	assertLeaseHeld(t, env, testUserEmail)

	if err := os.WriteFile(filepath.Join(env.downloadsDir, "report.txt"), []byte("report-data"), 0o600); err != nil {
		t.Fatalf("write report.txt: %v", err)
	}

	response, _ := requestWithSession(t, http.MethodGet, env.serverURL+"/downloads", cookie, "text/html")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET /downloads while VNC busy = %d, want 200", response.StatusCode)
	}
	response, body := requestWithSession(t, http.MethodGet, env.serverURL+"/downloads/report.txt", cookie, "")
	if response.StatusCode != http.StatusOK || body != "report-data" {
		t.Fatalf("GET report.txt while VNC busy = %d %q, want 200 report-data", response.StatusCode, body)
	}
	assertLeaseHeld(t, env, testUserEmail)
}

func TestListDownloads(t *testing.T) {
	env := newDownloadTestEnv(t)
	cookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-1", Email: testUserEmail})

	response, body := requestWithSession(t, http.MethodGet, env.serverURL+"/downloads", cookie, "text/html")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("empty GET /downloads = %d, want 200", response.StatusCode)
	}
	if !strings.Contains(body, "Aún no hay descargas.") {
		t.Fatalf("empty downloads page missing empty state:\n%s", body)
	}

	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	files := []struct {
		name    string
		content string
		mtime   time.Time
	}{
		{name: "older.txt", content: "older", mtime: base},
		{name: "newer.txt", content: "newer", mtime: base.Add(2 * time.Hour)},
		{name: "with space.txt", content: "space", mtime: base.Add(3 * time.Hour)},
		{name: ".hidden", content: "hidden", mtime: base.Add(4 * time.Hour)},
		{name: "partial.crdownload", content: "partial", mtime: base.Add(5 * time.Hour)},
	}
	for _, file := range files {
		path := filepath.Join(env.downloadsDir, file.name)
		if err := os.WriteFile(path, []byte(file.content), 0o600); err != nil {
			t.Fatalf("write %s: %v", file.name, err)
		}
		if err := os.Chtimes(path, file.mtime, file.mtime); err != nil {
			t.Fatalf("set mtime for %s: %v", file.name, err)
		}
	}
	if err := os.Mkdir(filepath.Join(env.downloadsDir, "folder"), 0o700); err != nil {
		t.Fatalf("create directory: %v", err)
	}

	response, body = requestWithSession(t, http.MethodGet, env.serverURL+"/downloads", cookie, "text/html")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("GET /downloads = %d, want 200", response.StatusCode)
	}
	for _, want := range []string{"older.txt", "newer.txt", "with space.txt", `/downloads/with%20space.txt`} {
		if !strings.Contains(body, want) {
			t.Fatalf("downloads page does not contain %q:\n%s", want, body)
		}
	}
	for _, absent := range []string{".hidden", "partial.crdownload", "folder"} {
		if strings.Contains(body, absent) {
			t.Fatalf("downloads page unexpectedly contains %q:\n%s", absent, body)
		}
	}
	newerIndex := strings.Index(body, "newer.txt")
	olderIndex := strings.Index(body, "older.txt")
	spaceIndex := strings.Index(body, "with space.txt")
	if spaceIndex < 0 || newerIndex < 0 || olderIndex < 0 {
		t.Fatal("downloads page is missing expected files")
	}
	if spaceIndex >= newerIndex || newerIndex >= olderIndex {
		t.Fatalf("downloads are not newest-first: space=%d newer=%d older=%d", spaceIndex, newerIndex, olderIndex)
	}
}

func TestListDownloadsReadError(t *testing.T) {
	env := newDownloadTestEnv(t)
	cookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-1", Email: testUserEmail})

	if err := env.app.downloads.Close(); err != nil {
		t.Fatalf("close downloads root: %v", err)
	}
	response, body := requestWithSession(t, http.MethodGet, env.serverURL+"/downloads", cookie, "text/html")
	if response.StatusCode != http.StatusInternalServerError {
		t.Fatalf("GET /downloads with closed root = %d, want 500", response.StatusCode)
	}
	if !strings.Contains(body, "cannot read downloads") {
		t.Fatalf("downloads read error body = %q, want cannot read downloads", body)
	}
}

func TestDownloadServesFileAndRejectsUnsafeNames(t *testing.T) {
	env := newDownloadTestEnv(t)
	cookie := startTestSession(t, env.auth, auth.Identity{Subject: "subject-1", Email: testUserEmail})

	if err := os.WriteFile(filepath.Join(env.downloadsDir, "report.txt"), []byte("report-data"), 0o600); err != nil {
		t.Fatalf("write report.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(env.downloadsDir, "with space.txt"), []byte("space-data"), 0o600); err != nil {
		t.Fatalf("write with space.txt: %v", err)
	}
	if err := os.Mkdir(filepath.Join(env.downloadsDir, "folder"), 0o700); err != nil {
		t.Fatalf("create folder: %v", err)
	}
	for _, name := range []string{".hidden", "partial.crdownload"} {
		if err := os.WriteFile(filepath.Join(env.downloadsDir, name), []byte("hidden"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	response, body := requestWithSession(t, http.MethodGet, env.serverURL+"/downloads/report.txt", cookie, "")
	if response.StatusCode != http.StatusOK || body != "report-data" {
		t.Fatalf("GET report.txt = %d %q, want 200 report-data", response.StatusCode, body)
	}
	if got := response.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("download X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := response.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("download Cache-Control = %q, want no-store", got)
	}
	disposition := response.Header.Get("Content-Disposition")
	if !strings.HasPrefix(disposition, "attachment") || !strings.Contains(disposition, "report.txt") {
		t.Fatalf("download Content-Disposition = %q, want attachment for report.txt", disposition)
	}

	response, body = requestWithSession(t, http.MethodGet, env.serverURL+"/downloads/with%20space.txt", cookie, "")
	if response.StatusCode != http.StatusOK || body != "space-data" {
		t.Fatalf("GET with space.txt = %d %q, want 200 space-data", response.StatusCode, body)
	}

	for _, path := range []string{
		"/downloads/missing.txt",
		"/downloads/folder",
		"/downloads/.hidden",
		"/downloads/partial.crdownload",
		"/downloads/nested%2Ffile",
	} {
		response, _ := requestWithSession(t, http.MethodGet, env.serverURL+path, cookie, "")
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, response.StatusCode)
		}
	}
}
