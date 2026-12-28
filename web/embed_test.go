package web

import (
	"bytes"
	"encoding/json"
	"html/template"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dustin/go-humanize"
)

func TestEmbeddedTemplatesParseAndRender(t *testing.T) {
	templates, err := fs.Glob(FS, "templates/*.html")
	if err != nil {
		t.Fatalf("glob templates: %v", err)
	}
	wantFiles := []string{
		"templates/downloads.html",
		"templates/unauthorized.html",
		"templates/viewer.html",
	}
	if !slices.Equal(templates, wantFiles) {
		t.Fatalf("embedded templates = %v, want %v", templates, wantFiles)
	}

	parsed, err := template.New("").Funcs(template.FuncMap{"humanizeBytes": humanize.IBytes}).ParseFS(FS, "templates/*.html")
	if err != nil {
		t.Fatalf("parse embedded templates: %v", err)
	}

	type viewerData struct {
		Busy         bool
		Holder       string
		Mine         bool
		DownloadsURL string
	}
	type unauthorizedData struct {
		Email string
	}
	type fileData struct {
		Name, Href string
		Size       uint64
		Modified   time.Time
	}
	type downloadsData struct {
		Files []fileData
	}

	viewerTests := []struct {
		name     string
		data     viewerData
		contains []string
		absent   []string
	}{
		{
			name:     "available session embeds noVNC",
			data:     viewerData{DownloadsURL: "/downloads"},
			contains: []string{`<iframe src="/novnc/vnc.html"`, `href="/downloads"`},
			absent:   []string{"tiene la sesión abierta actualmente", "Ya tienes una sesión abierta actualmente"},
		},
		{
			name:     "busy session names the holder",
			data:     viewerData{Busy: true, Holder: "Otra Persona", DownloadsURL: "/downloads"},
			contains: []string{"Otra Persona tiene la sesión abierta actualmente", `href="/downloads"`},
			absent:   []string{`<iframe src="/novnc/vnc.html"`},
		},
		{
			name:     "own session explains exclusivity",
			data:     viewerData{Busy: true, Mine: true, Holder: "Test User", DownloadsURL: "/downloads"},
			contains: []string{"Ya tienes una sesión abierta actualmente."},
			absent:   []string{`<iframe src="/novnc/vnc.html"`},
		},
		{
			name:     "holder name is escaped",
			data:     viewerData{Busy: true, Holder: `<script>alert(1)</script>`, DownloadsURL: "/downloads"},
			contains: []string{`&lt;script&gt;alert(1)&lt;/script&gt; tiene la sesión abierta actualmente.`},
			absent:   []string{`<script>alert(1)</script>`},
		},
	}
	for _, tc := range viewerTests {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			if err := parsed.ExecuteTemplate(&body, "viewer.html", tc.data); err != nil {
				t.Fatalf("execute viewer.html: %v", err)
			}
			rendered := body.String()
			for _, want := range tc.contains {
				if !strings.Contains(rendered, want) {
					t.Fatalf("viewer.html does not contain %q:\n%s", want, rendered)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(rendered, absent) {
					t.Fatalf("viewer.html unexpectedly contains %q:\n%s", absent, rendered)
				}
			}
		})
	}

	var unauthorized bytes.Buffer
	if err := parsed.ExecuteTemplate(&unauthorized, "unauthorized.html", unauthorizedData{Email: "person@example.org"}); err != nil {
		t.Fatalf("execute unauthorized.html: %v", err)
	}
	if !strings.Contains(unauthorized.String(), "Has iniciado sesión como <strong>person@example.org</strong>") {
		t.Fatalf("unauthorized.html does not include the signed-in email:\n%s", unauthorized.String())
	}
	if !strings.Contains(unauthorized.String(), "esta cuenta no tiene autorizado el acceso al WhatsApp compartido") {
		t.Fatalf("unauthorized.html does not explain the denial:\n%s", unauthorized.String())
	}

	modified := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var downloads bytes.Buffer
	if err := parsed.ExecuteTemplate(&downloads, "downloads.html", downloadsData{
		Files: []fileData{{Name: "report.txt", Href: "/downloads/report.txt", Size: 313542, Modified: modified}},
	}); err != nil {
		t.Fatalf("execute downloads.html: %v", err)
	}
	if !strings.Contains(downloads.String(), `<a href="/downloads/report.txt">report.txt</a>`) {
		t.Fatalf("downloads.html does not link the file:\n%s", downloads.String())
	}
	if !strings.Contains(downloads.String(), "(306 KiB, 02/01 03:04)") {
		t.Fatalf("downloads.html does not show size and modification time:\n%s", downloads.String())
	}

	var emptyDownloads bytes.Buffer
	if err := parsed.ExecuteTemplate(&emptyDownloads, "downloads.html", downloadsData{}); err != nil {
		t.Fatalf("execute empty downloads.html: %v", err)
	}
	if !strings.Contains(emptyDownloads.String(), "Aún no hay descargas.") {
		t.Fatalf("downloads.html empty state missing:\n%s", emptyDownloads.String())
	}
}

func TestEmbeddedNoVNCConfigAndAssets(t *testing.T) {
	required := []string{
		"static/novnc/vnc.html",
		"static/novnc/LICENSE.txt",
		"static/novnc/defaults.json",
		"static/novnc/mandatory.json",
		"static/novnc/app/ui.js",
		"static/novnc/core/rfb.js",
		"static/novnc/core/websock.js",
	}
	for _, name := range required {
		info, err := fs.Stat(FS, name)
		if err != nil {
			t.Fatalf("embedded asset %s: %v", name, err)
		}
		if info.Size() == 0 {
			t.Fatalf("embedded asset %s is empty", name)
		}
	}

	mandatoryBytes, err := fs.ReadFile(FS, "static/novnc/mandatory.json")
	if err != nil {
		t.Fatalf("read mandatory.json: %v", err)
	}
	var mandatory struct {
		Autoconnect bool   `json:"autoconnect"`
		Reconnect   bool   `json:"reconnect"`
		Path        string `json:"path"`
		Resize      string `json:"resize"`
	}
	if err := json.Unmarshal(mandatoryBytes, &mandatory); err != nil {
		t.Fatalf("parse mandatory.json: %v", err)
	}
	if !mandatory.Autoconnect {
		t.Fatal("mandatory.json must enable autoconnect")
	}
	if mandatory.Reconnect {
		t.Fatal("mandatory.json must disable automatic reconnect")
	}
	if mandatory.Path != "/websockify" {
		t.Fatalf("mandatory.json path = %q, want /websockify", mandatory.Path)
	}
	if mandatory.Resize != "scale" {
		t.Fatalf("mandatory.json resize = %q, want scale", mandatory.Resize)
	}

	defaultsBytes, err := fs.ReadFile(FS, "static/novnc/defaults.json")
	if err != nil {
		t.Fatalf("read defaults.json: %v", err)
	}
	var defaults map[string]any
	if err := json.Unmarshal(defaultsBytes, &defaults); err != nil {
		t.Fatalf("parse defaults.json: %v", err)
	}

	license, err := fs.ReadFile(FS, "static/novnc/LICENSE.txt")
	if err != nil {
		t.Fatalf("read LICENSE.txt: %v", err)
	}
	if !strings.Contains(string(license), "noVNC") || !strings.Contains(string(license), "MPL 2.0") {
		t.Fatal("noVNC LICENSE.txt does not identify noVNC and the MPL 2.0 license")
	}

	vncHTML, err := fs.ReadFile(FS, "static/novnc/vnc.html")
	if err != nil {
		t.Fatalf("read vnc.html: %v", err)
	}
	if !strings.Contains(string(vncHTML), "<title>noVNC</title>") {
		t.Fatal("embedded vnc.html does not look like the noVNC application")
	}
}
