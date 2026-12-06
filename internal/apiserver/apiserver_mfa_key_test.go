package apiserver

import (
	"database/sql"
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

// mfaTestDB writes a goauth-like users table at a temp path, with one stored
// TOTP secret when withSecret.
func mfaTestDB(t *testing.T, withSecret bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, totp_secret_enc TEXT, totp_pending_secret_enc TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users (username) VALUES ('admin')`); err != nil {
		t.Fatal(err)
	}
	if withSecret {
		if _, err := db.Exec(`UPDATE users SET totp_secret_enc = 'enc' WHERE username = 'admin'`); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func placeholderCfg(t *testing.T, dbPath string) *cfgpkg.Config {
	t.Helper()
	cfg, err := cfgpkg.ParseCFMConf(strings.NewReader("AUTH_TOKEN = \"" + cfgpkg.PlaceholderAuthToken + "\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.API.AuthToken != "" || !cfg.API.AuthTokenPlaceholder {
		t.Fatalf("placeholder parse: token=%q placeholder=%v", cfg.API.AuthToken, cfg.API.AuthTokenPlaceholder)
	}
	cfg.Debug.AuthDBPath = dbPath
	return cfg
}

func useMFAKeyPath(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth-mfa.key")
	prev := mfaKeyStatePath
	mfaKeyStatePath = path
	t.Cleanup(func() { mfaKeyStatePath = prev })
	return path
}

// A node that ran on the placeholder AUTH_TOKEN, with MFA enrolled, keeps the
// key derived from it (persisted), or every enrolled secret would stop
// decrypting; a stale key file it never read is moved aside, never deleted.
func TestResolveMFAEncryptionKey_KeepsThePlaceholderKeyWhenMFAIsEnrolled(t *testing.T) {
	path := useMFAKeyPath(t)
	if err := os.WriteFile(path, []byte("stale-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := deriveMFAKey(cfgpkg.PlaceholderAuthToken)
	cfg := placeholderCfg(t, mfaTestDB(t, true))
	for start := 1; start <= 2; start++ {
		if got := resolveMFAEncryptionKey(cfg); got != want {
			t.Fatalf("start %d: %q, want the placeholder-derived key", start, got)
		}
	}
	if raw, _ := os.ReadFile(path); strings.TrimSpace(string(raw)) != want {
		t.Fatalf("persisted %q", raw)
	}
	if raw, _ := os.ReadFile(path + ".pre-placeholder"); strings.TrimSpace(string(raw)) != "stale-key" {
		t.Fatalf("stale key not kept aside: %q", raw)
	}
}

// With no MFA secret stored (a new node on the reference config), the node
// gets a random key, and keeps it once MFA is enrolled later.
func TestResolveMFAEncryptionKey_NewPlaceholderNodeGetsItsOwnKey(t *testing.T) {
	path := useMFAKeyPath(t)
	db := mfaTestDB(t, false)
	cfg := placeholderCfg(t, db)
	first := resolveMFAEncryptionKey(cfg)
	if first == "" || first == deriveMFAKey(cfgpkg.PlaceholderAuthToken) {
		t.Fatalf("new node got %q, want a random key", first)
	}
	// An admin enrols MFA, encrypted with that key; the next start must not
	// go back to the placeholder-derived key.
	enrolled := mfaTestDB(t, true)
	cfg.Debug.AuthDBPath = enrolled
	if got := resolveMFAEncryptionKey(cfg); got != first {
		t.Fatalf("after enrolment: %q, want the node's own %q", got, first)
	}
	if raw, _ := os.ReadFile(path); strings.TrimSpace(string(raw)) != first {
		t.Fatalf("key file %q", raw)
	}
	// No auth DB at all counts as no MFA secret.
	useMFAKeyPath(t)
	cfg.Debug.AuthDBPath = filepath.Join(t.TempDir(), "absent.db")
	if got := resolveMFAEncryptionKey(cfg); got == deriveMFAKey(cfgpkg.PlaceholderAuthToken) {
		t.Fatalf("no auth DB: got the placeholder-derived key")
	}
}

// A real AUTH_TOKEN (no placeholder) derives the key from it, as before.
func TestResolveMFAEncryptionKey_RealTokenDerives(t *testing.T) {
	useMFAKeyPath(t)
	real := &cfgpkg.Config{API: cfgpkg.APIConfig{AuthToken: "real-token-0123456789abcdef"}}
	if got := resolveMFAEncryptionKey(real); got != deriveMFAKey("real-token-0123456789abcdef") {
		t.Fatalf("real token: got %q", got)
	}
}
