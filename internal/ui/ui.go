package ui

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed assets
var embeddedAssets embed.FS

type localeEntry struct {
	Code string `json:"code"`
	Name string `json:"name"`
	Dir  string `json:"dir"`
	File string `json:"file"`
}

// Handler serves the embedded web application. The version is stamped
// into index.html so the frontend can detect a stale cached UI.
func Handler(version string) http.Handler {
	assets, err := fs.Sub(embeddedAssets, "assets")
	if err != nil {
		panic(err)
	}
	localeIndex, err := buildLocaleIndex(assets)
	if err != nil {
		panic(err)
	}
	files := http.FileServer(http.FS(assets))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			content, err := fs.ReadFile(assets, "index.html")
			if err != nil {
				http.Error(w, "UI could not be loaded", http.StatusInternalServerError)
				return
			}
			content = []byte(strings.ReplaceAll(string(content), "__QUIETGATEWAY_VERSION__", version))
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(content)
			return
		}
		if r.URL.Path == "/locales/index.json" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(localeIndex)
			return
		}
		// Embedded assets are tiny and versioned with the binary: without a
		// cache directive, browsers heuristically cache app.js/styles.css and
		// keep running stale UI code after an upgrade. Always revalidate.
		w.Header().Set("Cache-Control", "no-store")
		files.ServeHTTP(w, r)
	})
}

func buildLocaleIndex(assets fs.FS) ([]byte, error) {
	entries, err := fs.ReadDir(assets, "locales")
	if err != nil {
		return nil, err
	}
	locales := make([]localeEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".json") || entry.Name() == "index.json" {
			continue
		}
		content, err := fs.ReadFile(assets, "locales/"+entry.Name())
		if err != nil {
			continue
		}
		var document struct {
			Meta struct {
				Name string `json:"name"`
				Dir  string `json:"dir"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(content, &document); err != nil {
			// Ignore malformed third-party locale files instead of taking down
			// the embedded UI index.
			continue
		}
		code := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		name := strings.TrimSpace(document.Meta.Name)
		if name == "" {
			name = code
		}
		dir := strings.TrimSpace(document.Meta.Dir)
		if dir == "" {
			dir = "ltr"
		}
		locales = append(locales, localeEntry{
			Code: code,
			Name: name,
			Dir:  dir,
			File: "/locales/" + entry.Name(),
		})
	}
	sort.Slice(locales, func(i, j int) bool {
		if locales[i].Code == locales[j].Code {
			return false
		}
		if locales[i].Code == "tr" {
			return true
		}
		if locales[j].Code == "tr" {
			return false
		}
		return locales[i].Name < locales[j].Name
	})
	return json.Marshal(map[string]any{"locales": locales})
}
