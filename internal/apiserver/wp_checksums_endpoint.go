package apiserver

// wp_checksums_endpoint.go — GET /api/v1/system/wp-checksums: WordPress core
// and wordpress.org plugin files of one cPanel account against the
// checksums wordpress.org publishes. Backs the MCP `wp_checksums` tool;
// docs/account-forensics.md.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"cfm/internal/acctforensics"
	webdet "cfm/internal/webdetector"
)

// wpChecksumsCacheDir keeps the fetched checksum sets (a release's never
// change). A var so tests never reach the live path.
var wpChecksumsCacheDir = "/var/lib/cfm/wp-checksums"

// wpChecksumsScanner is a var so tests can point it at a fixture home and a
// fake source.
var wpChecksumsScanner = &acctforensics.Scanner{
	ChecksumSource: &acctforensics.WPOrgSource{CacheDir: wpChecksumsCacheDir},
}

func handleSystemWPChecksums(w http.ResponseWriter, r *http.Request) {
	if !webdet.RequireAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	// The same two slots as account_forensics: both walk a home as root.
	select {
	case accountForensicsSlots <- struct{}{}:
		defer func() { <-accountForensicsSlots }()
	default:
		w.Header().Set("Retry-After", "15")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "wp checksums: scans already running on this node, retry shortly"})
		return
	}
	q := r.URL.Query()
	opt := acctforensics.ChecksumOptions{
		User:    strings.TrimSpace(q.Get("user")),
		Install: strings.TrimSpace(q.Get("install")),
	}
	switch strings.ToLower(strings.TrimSpace(q.Get("plugins"))) {
	case "", "1", "true", "yes":
	case "0", "false", "no":
		opt.NoPlugins = true
	default:
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "plugins must be true or false"})
		return
	}
	rep, err := wpChecksumsScanner.Checksums(r.Context(), opt)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, acctforensics.ErrInvalidUser), errors.Is(err, acctforensics.ErrNotAccount):
			status = http.StatusBadRequest
		case errors.Is(err, acctforensics.ErrUnknownUser), errors.Is(err, acctforensics.ErrNoInstall):
			status = http.StatusNotFound
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(rep)
}
