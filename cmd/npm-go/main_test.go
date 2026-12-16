package main

import (
	"errors"
	"flag"
	"testing"
)

func TestResetPasswordHelpIgnoresUnrelatedServerConfiguration(t *testing.T) {
	t.Setenv("NPM_GO_SESSION_TTL", "not-a-duration")
	t.Setenv("NPM_GO_MANAGE_NGINX", "not-a-boolean")
	if err := runResetPassword([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag help, got %v", err)
	}
}

func TestImportNPMRequiresSourceDatabase(t *testing.T) {
	t.Setenv("NPM_GO_DATA_DIR", t.TempDir())
	if err := runImportNPM(nil); err == nil {
		t.Fatal("expected missing --source error")
	}
}
