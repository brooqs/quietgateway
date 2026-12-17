package ui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestLocaleIndexAndFilesAreServedFromEmbeddedAssets(t *testing.T) {
	server := httptest.NewServer(Handler("test"))
	defer server.Close()

	response, err := http.Get(server.URL + "/locales/index.json")
	if err != nil {
		t.Fatalf("get locale index: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("expected locale index 200, got %d", response.StatusCode)
	}
	var payload struct {
		Locales []localeEntry `json:"locales"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatalf("decode locale index: %v", err)
	}
	codes := make(map[string]bool)
	for _, locale := range payload.Locales {
		codes[locale.Code] = true
		if locale.Name == "" || locale.File == "" {
			t.Fatalf("incomplete locale entry: %+v", locale)
		}
		fileResponse, err := http.Get(server.URL + locale.File)
		if err != nil {
			t.Fatalf("get locale %s: %v", locale.Code, err)
		}
		var document struct {
			Messages map[string]string `json:"messages"`
		}
		decodeErr := json.NewDecoder(fileResponse.Body).Decode(&document)
		fileResponse.Body.Close()
		if fileResponse.StatusCode != http.StatusOK || decodeErr != nil || len(document.Messages) == 0 {
			t.Fatalf("locale %s could not be loaded: status=%d err=%v", locale.Code, fileResponse.StatusCode, decodeErr)
		}
	}
	if !codes["tr"] || !codes["en"] {
		t.Fatalf("expected Turkish and English locales, got %+v", codes)
	}
}

func TestBundledLocalesAndHTMLKeysStaySynchronized(t *testing.T) {
	server := httptest.NewServer(Handler("test"))
	defer server.Close()

	loadMessages := func(file string) map[string]string {
		response, err := http.Get(server.URL + file)
		if err != nil {
			t.Fatalf("get %s: %v", file, err)
		}
		defer response.Body.Close()
		var document struct {
			Messages map[string]string `json:"messages"`
		}
		if err := json.NewDecoder(response.Body).Decode(&document); err != nil {
			t.Fatalf("decode %s: %v", file, err)
		}
		return document.Messages
	}
	turkish := loadMessages("/locales/tr.json")
	english := loadMessages("/locales/en.json")
	for key := range turkish {
		if _, exists := english[key]; !exists {
			t.Fatalf("English locale is missing key %q", key)
		}
	}
	for key := range english {
		if _, exists := turkish[key]; !exists {
			t.Fatalf("Turkish locale is missing key %q", key)
		}
	}

	response, err := http.Get(server.URL + "/")
	if err != nil {
		t.Fatalf("get UI: %v", err)
	}
	defer response.Body.Close()
	content, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read UI: %v", err)
	}
	keyPattern := regexp.MustCompile(`data-i18n(?:-html|-placeholder|-title|-aria-label)?="([^"]+)"`)
	for _, match := range keyPattern.FindAllStringSubmatch(string(content), -1) {
		if _, exists := turkish[match[1]]; !exists {
			t.Fatalf("index uses missing locale key %q", match[1])
		}
	}
}

func TestElementsObjectCoversEveryUsageAndID(t *testing.T) {
	appJS, err := embeddedAssets.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	indexHTML, err := embeddedAssets.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	app := string(appJS)
	html := string(indexHTML)

	// Every elements.<key> usage must be defined in the elements object and
	// every queried ID must exist in index.html. A missing definition makes
	// the whole IIFE throw at load time (regression: navFirewall and
	// userVersion were used before being defined, breaking the panel).
	definedBlock := regexp.MustCompile(`(?s)const elements = \{(.*?)\n  \};`).FindStringSubmatch(app)
	if definedBlock == nil {
		t.Fatal("elements object not found in app.js")
	}
	defined := map[string]bool{}
	for _, match := range regexp.MustCompile(`(\w+): document\.querySelector\("#([A-Za-z0-9_-]+)"\)`).FindAllStringSubmatch(definedBlock[1], -1) {
		defined[match[1]] = true
		if !regexp.MustCompile(`id="` + regexp.QuoteMeta(match[2]) + `"`).MatchString(html) {
			t.Errorf("elements.%s queries #%s which is missing from index.html", match[1], match[2])
		}
	}
	for _, match := range regexp.MustCompile(`elements\.(\w+)`).FindAllStringSubmatch(app, -1) {
		if !defined[match[1]] {
			t.Errorf("elements.%s is used in app.js but not defined in the elements object", match[1])
		}
	}
}

func TestIndexContainsI18nHooks(t *testing.T) {
	server := httptest.NewServer(Handler("test"))
	defer server.Close()
	response, err := http.Get(server.URL + "/")
	if err != nil {
		t.Fatalf("get UI: %v", err)
	}
	defer response.Body.Close()
	content, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read UI: %v", err)
	}
	body := string(content)
	for _, expected := range []string{`data-i18n="login.title"`, `id="languageSelect"`, `id="loginLanguageSelect"`} {
		if !strings.Contains(body, expected) {
			t.Fatalf("index is missing %q", expected)
		}
	}
}
