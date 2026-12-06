package apiserver

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"

	cfgpkg "cfm/internal/config"
)

// mfaSecretsStored reports whether the goauth DB at dbPath holds any TOTP
// secret, enrolled or pending (both are encrypted with the MFA key). A missing
// DB, users table or MFA column means none was ever stored. Any other error is
// returned: the caller must then assume secrets may exist, never orphan them.
func mfaSecretsStored(dbPath string) (bool, error) {
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return false, errors.New("AUTH_DB_PATH is empty")
	}
	if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return false, err
	}
	defer db.Close()
	_, _ = db.Exec(`PRAGMA busy_timeout = 3000`)
	var n int
	err = db.QueryRow(`SELECT COUNT(*) FROM users WHERE COALESCE(totp_secret_enc, '') <> '' OR COALESCE(totp_pending_secret_enc, '') <> ''`).Scan(&n)
	if err != nil {
		if msg := err.Error(); strings.Contains(msg, "no such table") || strings.Contains(msg, "no such column") {
			return false, nil // a schema from before MFA: nothing was ever encrypted
		}
		return false, fmt.Errorf("read %s: %w", dbPath, err)
	}
	return n > 0, nil
}

// dropPlaceholderMFAKey moves a placeholder-derived key out of path (to
// path.placeholder, never deleted) when no MFA secret depends on it, so the
// node gets a key nobody can derive from the public placeholder. It reports
// whether it moved one.
func dropPlaceholderMFAKey(path string) (bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if strings.TrimSpace(string(raw)) != deriveMFAKey(cfgpkg.PlaceholderAuthToken) {
		return false, nil
	}
	if err := os.Rename(path, path+".placeholder"); err != nil {
		return false, err
	}
	return true, nil
}
