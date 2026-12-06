package apiserver

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cfgpkg "cfm/internal/config"
)

func TestResolveMFAEncryptionKey_UsesConfiguredKey(t *testing.T) {
	cfg := &cfgpkg.Config{}
	cfg.Debug.AuthMFAEncryptionKey = "my-explicit-key"
	cfg.API.AuthToken = "admin-token"

	if got := resolveMFAEncryptionKey(cfg); got != "my-explicit-key" {
		t.Fatalf("expected explicit key, got %q", got)
	}
}

func TestResolveMFAEncryptionKey_DerivesFromAuthToken(t *testing.T) {
	cfg := &cfgpkg.Config{}
	cfg.API.AuthToken = "admin-token"

	k1 := resolveMFAEncryptionKey(cfg)
	if strings.TrimSpace(k1) == "" {
		t.Fatal("expected derived key")
	}

	cfg2 := &cfgpkg.Config{}
	cfg2.API.AuthToken = "admin-token"
	k2 := resolveMFAEncryptionKey(cfg2)
	if k1 != k2 {
		t.Fatalf("expected stable derived key, got %q != %q", k1, k2)
	}
}

func TestResolveMFAEncryptionKey_EmptyWhenNoInputs(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "auth-mfa.key")
	prev := mfaKeyStatePath
	mfaKeyStatePath = tmp
	t.Cleanup(func() { mfaKeyStatePath = prev })

	got := resolveMFAEncryptionKey(&cfgpkg.Config{})
	if strings.TrimSpace(got) == "" {
		t.Fatal("expected generated fallback key")
	}
	decoded, err := base64.RawStdEncoding.DecodeString(got)
	if err != nil {
		t.Fatalf("expected base64 key, got err=%v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(decoded))
	}
	raw, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatalf("expected key file to be written: %v", err)
	}
	if strings.TrimSpace(string(raw)) != got {
		t.Fatalf("expected persisted key %q, got %q", got, strings.TrimSpace(string(raw)))
	}
}

func TestResolveMFAEncryptionKey_UsesPersistedFallbackKey(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "auth-mfa.key")
	if err := os.WriteFile(tmp, []byte("persisted-key\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	prev := mfaKeyStatePath
	mfaKeyStatePath = tmp
	t.Cleanup(func() { mfaKeyStatePath = prev })

	if got := resolveMFAEncryptionKey(&cfgpkg.Config{}); got != "persisted-key" {
		t.Fatalf("expected persisted key, got %q", got)
	}
}

// A node that ran on the placeholder AUTH_TOKEN derived its MFA key from it.
// Now that the placeholder reads as unset, the same key is kept (persisted
// once), or every enrolled MFA secret would stop decrypting.
func TestResolveMFAEncryptionKey_KeepsThePlaceholderDerivedKey(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "auth-mfa.key")
	prev := mfaKeyStatePath
	mfaKeyStatePath = tmp
	t.Cleanup(func() { mfaKeyStatePath = prev })

	before := resolveMFAEncryptionKey(&cfgpkg.Config{API: cfgpkg.APIConfig{AuthToken: cfgpkg.PlaceholderAuthToken}})
	cfg, err := cfgpkg.ParseCFMConf(strings.NewReader("AUTH_TOKEN = \"" + cfgpkg.PlaceholderAuthToken + "\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.API.AuthToken != "" || !cfg.API.AuthTokenPlaceholder {
		t.Fatalf("placeholder parse: token=%q placeholder=%v", cfg.API.AuthToken, cfg.API.AuthTokenPlaceholder)
	}
	if got := resolveMFAEncryptionKey(cfg); got != before {
		t.Fatalf("MFA key changed on the upgrade: %q, want the placeholder-derived %q", got, before)
	}
	if got := resolveMFAEncryptionKey(cfg); got != before {
		t.Fatalf("second start: %q, want %q", got, before)
	}
	if raw, _ := os.ReadFile(tmp); strings.TrimSpace(string(raw)) != before {
		t.Fatalf("persisted %q, want %q", raw, before)
	}

	// A key file this placeholder node never read is stale: it is moved
	// aside, never deleted, and the placeholder-derived key takes its place.
	other := filepath.Join(t.TempDir(), "auth-mfa.key")
	if err := os.WriteFile(other, []byte("persisted-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mfaKeyStatePath = other
	if got := resolveMFAEncryptionKey(cfg); got != before {
		t.Fatalf("stale key file: got %q, want the placeholder-derived %q", got, before)
	}
	if raw, _ := os.ReadFile(other + ".pre-placeholder"); strings.TrimSpace(string(raw)) != "persisted-key" {
		t.Fatalf("stale key not kept aside: %q", raw)
	}

	// A real AUTH_TOKEN (no placeholder) derives from it, as before.
	real := &cfgpkg.Config{API: cfgpkg.APIConfig{AuthToken: "real-token-0123456789abcdef"}}
	if got := resolveMFAEncryptionKey(real); got != deriveMFAKey("real-token-0123456789abcdef") {
		t.Fatalf("real token: got %q", got)
	}
}
