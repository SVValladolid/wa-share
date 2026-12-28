package server

import (
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type File struct {
	Name, Href string
	Size       uint64
	Modified   time.Time
}

type downloadsData struct {
	Files []File
}

func isDownloadableName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".crdownload") {
		return false
	}
	return true
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	entries, err := fs.ReadDir(s.downloads.FS(), ".")
	if err != nil {
		http.Error(w, "cannot read downloads", http.StatusInternalServerError)
		return
	}
	var files []File
	for _, e := range entries {
		info, err := e.Info()
		n := e.Name()
		if err != nil || !info.Mode().IsRegular() || !isDownloadableName(n) {
			continue
		}

		var size uint64 = 0
		if info.Size() > 0 {
			size = uint64(info.Size())
		}
		files = append(files, File{n, "/downloads/" + url.PathEscape(n), size, info.ModTime()})
	}
	slices.SortFunc(files, func(a, b File) int {
		return b.Modified.Compare(a.Modified) // newest first
	})
	s.render(w, http.StatusOK, "downloads.html", downloadsData{Files: files})
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !isDownloadableName(name) {
		http.NotFound(w, r)
		return
	}
	f, err := s.downloads.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() {
		if err := f.Close(); err != nil {
			log.Printf("download: close %q: %v", name, err)
		}
	}()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Disposition",
		mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, name, info.ModTime(), f)
}
