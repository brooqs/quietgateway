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
