package apiserver

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	cfgpkg "cfm/internal/config"
	"cfm/internal/hostsecrets"
)

func localTokenHandler(adminTok, localTok, adminIPMode string) http.Handler {
	reached := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return TokenMiddleware(adminTok, NewTokenStore(),
		WithAdminTokenIPBinding(adminIPMode, "", ""),
		WithLocalToken(localTok))(reached)
}

func localTokenRequest(tok, remoteAddr string, hdr map[string]string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/system/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.RemoteAddr = remoteAddr
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return req
}

// The local token is the host's own key: accepted from loopback, refused from
// any other source and through the edge (a forwarded foreign client), even
// with ADMIN_TOKEN_IP_BINDING off. AUTH_TOKEN is untouched by it.
func TestLocalToken_BoundToThisHost(t *testing.T) {
	const admin, local = "admin-secret-0123456789abcdef", "local-secret-0123456789abcdef"
	for _, tc := range []struct {
		name, adminTok, tok, remote string
		hdr                         map[string]string
		want                        int
	}{
		{"local token from loopback", admin, local, "127.0.0.1:4000", nil, http.StatusOK},
		{"local token from ::1", admin, local, "[::1]:4000", nil, http.StatusOK},
		{"local token from a foreign IP", admin, local, "203.0.113.9:4000", nil, http.StatusForbidden},
		{"local token through the edge from a foreign client", admin, local, "127.0.0.1:4000",
			map[string]string{"X-Real-IP": "203.0.113.9"}, http.StatusForbidden},
		{"local token through the edge, ambiguous client", admin, local, "127.0.0.1:4000",
			map[string]string{"X-Forwarded-For": "203.0.113.9, 198.51.100.1"}, http.StatusForbidden},
		{"AUTH_TOKEN from a foreign IP, binding off: unchanged", admin, admin, "203.0.113.9:4000", nil, http.StatusOK},
		{"local token, no AUTH_TOKEN configured", "", local, "127.0.0.1:4000", nil, http.StatusOK},
		{"a wrong token", admin, "nope-0123456789abcdef0123", "127.0.0.1:4000", nil, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			localTokenHandler(tc.adminTok, local, "off").ServeHTTP(rr, localTokenRequest(tc.tok, tc.remote, tc.hdr))
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %q)", rr.Code, tc.want, rr.Body.String())
			}
		})
	}
}

// Without the local token option, an empty AUTH_TOKEN still means 503, as
// before; with neither token there is no admin key at all.
func TestLocalToken_NoAdminTokenIsMisconfigured(t *testing.T) {
	rr := httptest.NewRecorder()
	localTokenHandler("", "", "off").ServeHTTP(rr, localTokenRequest("x-0123456789abcdef01234567", "127.0.0.1:1", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rr.Code)
	}
	// An empty AUTH_TOKEN must never match an empty presented token.
	rr = httptest.NewRecorder()
	localTokenHandler("", "local-secret-0123456789abcdef", "off").ServeHTTP(rr, localTokenRequest("", "127.0.0.1:1", nil))
	if rr.Code == http.StatusOK {
		t.Fatalf("an empty bearer authenticated")
	}
}

// The API server starts with no AUTH_TOKEN once the local token exists, and
// ensureLocalToken creates it once, 0600, then keeps it.
func TestEnsureLocalToken_CreatesOnceAndKeeps(t *testing.T) {
	restore := hostsecrets.SetDirForTest(t.TempDir())
	t.Cleanup(restore)

	cfg := &cfgpkg.Config{}
	cfg.Debug.Port = 6060
	ensureLocalToken(cfg)
	first := cfg.API.LocalToken
	if !hostsecrets.IsStrongToken(first) {
		t.Fatalf("generated local token %q is not strong", first)
	}
	if err := validateStartupConfig(cfg); err != nil {
		t.Fatalf("validateStartupConfig with only LOCAL_TOKEN: %v", err)
	}
	fi, err := os.Stat(hostsecrets.Path(hostsecrets.LocalToken))
	if err != nil {
		t.Fatalf("local token not stored: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("local token mode = %v, want 0600", fi.Mode().Perm())
	}
	again := &cfgpkg.Config{}
	ensureLocalToken(again)
	if again.API.LocalToken != first {
		t.Errorf("second start got a different local token")
	}
	if got := hostsecrets.Effective(hostsecrets.LocalToken, ""); got != first {
		t.Errorf("Effective (the CLI's read) = %q, want the stored token", got)
	}
	if err := validateStartupConfig(&cfgpkg.Config{API: cfgpkg.APIConfig{}, Debug: cfg.Debug}); err == nil ||
		!strings.Contains(err.Error(), "AUTH_TOKEN") {
		t.Errorf("no token at all must still fail validation, got %v", err)
	}
}
