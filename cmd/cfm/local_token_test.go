package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/hostsecrets"
)

// The CLI presents the local admin token once the daemon has created it, and
// AUTH_TOKEN only before that (a daemon from before LOCAL_TOKEN: the first
// start of an upgrade), so a node outside the fleet needs no AUTH_TOKEN.
func TestAPIAuthTokenPrefersTheLocalToken(t *testing.T) {
	dir := t.TempDir()
	defer hostsecrets.SetDirForTest(filepath.Join(dir, "secrets"))()
	conf := filepath.Join(dir, "etc")
	if err := os.MkdirAll(conf, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CFM_CONFIG_DIR", conf)
	if err := os.WriteFile(filepath.Join(conf, "cfm.conf"), []byte("AUTH_TOKEN = \"fleet-token-123\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := apiAuthToken(); got != "fleet-token-123" {
		t.Fatalf("no local token yet: got %q, want AUTH_TOKEN", got)
	}

	local := strings.Repeat("c3", 24)
	if err := os.MkdirAll(hostsecrets.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostsecrets.Path(hostsecrets.LocalToken), []byte(local+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := apiAuthToken(); got != local {
		t.Fatalf("local token stored: got %q, want it", got)
	}

	// Outside the fleet: no AUTH_TOKEN at all, the local token alone.
	if err := os.WriteFile(filepath.Join(conf, "cfm.conf"), []byte("AUTH_TOKEN = \"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := apiAuthToken(); got != local {
		t.Fatalf("no AUTH_TOKEN: got %q, want the local token", got)
	}

	// An unusable local token file is skipped, never sent.
	if err := os.WriteFile(hostsecrets.Path(hostsecrets.LocalToken), []byte("weak\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := apiAuthToken(); got != "" {
		t.Fatalf("weak local token, no AUTH_TOKEN: got %q, want empty", got)
	}
}
