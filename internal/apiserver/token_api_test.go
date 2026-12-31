package apiserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func assertIdentityNoCacheHeaders(t *testing.T, h http.Header) {
	t.Helper()
	if got := h.Get("Cache-Control"); got != "no-store, no-cache, must-revalidate, private" {
		t.Fatalf("unexpected Cache-Control header: %q", got)
	}
	if got := h.Get("Pragma"); got != "no-cache" {
		t.Fatalf("unexpected Pragma header: %q", got)
	}
	if got := h.Get("Expires"); got != "0" {
		t.Fatalf("unexpected Expires header: %q", got)
	}
	if got := h.Get("Vary"); got != "Authorization, Cookie" {
		t.Fatalf("unexpected Vary header: %q", got)
	}
}

func TestTokensMe_AdminIdentityIsUncached(t *testing.T) {
	withSessionAllowedStub(t, true)
	_, h := newScopeTestServer(t)

	rr := doAuthReq(h, http.MethodGet, "/api/v1/tokens/me", "", nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	assertIdentityNoCacheHeaders(t, rr.Header())
}

func TestTokensMe_ScopedIdentityIsUncached(t *testing.T) {
	store, h := newScopeTestServer(t)
	scoped := store.Issue([]string{"mysite.com"}, nil, nil, "viewer", "scoped", time.Hour)

	rr := doAuthReq(h, http.MethodGet, "/api/v1/tokens/me", scoped.Token, nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	assertIdentityNoCacheHeaders(t, rr.Header())
}

func TestTokensMe_CookieOnlyAuthReturnsScopedIdentity(t *testing.T) {
	useTestEmbedCookieSigningKey(t)
	store := NewTokenStore()
	mux := http.NewServeMux()
	RegisterTokenManagementEndpoints(mux, store)
	// Mirror the prefix rewriter used by apiserver.go so that cookie-scoped
	// calls to /cfm-admin/api/v1/... dispatch to the underlying /api/v1/...
	// handler while preserving context.
	mux.HandleFunc("/cfm-admin/", func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.URL.Path = r.URL.Path[len("/cfm-admin"):]
		if r2.URL.Path == "" || r2.URL.Path[0] != '/' {
			r2.URL.Path = "/" + r2.URL.Path
		}
		mux.ServeHTTP(w, r2)
	})
	h := TokenMiddleware("admin-secret", store)(mux)

	st := store.issue([]string{"mysite.com", "other.com", "third.com"}, nil, nil, "viewer", "cookie-auth", time.Hour, 3)

	req := httptest.NewRequest(http.MethodGet, "https://host/cfm-admin/api/v1/tokens/me", nil)
	cookieValue, err := encodeEmbedCookie(req, st.ID, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatalf("encode cookie: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: embedBootstrapCookieName, Value: cookieValue})

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 from cookie-auth tokens/me, got %d body=%s", rr.Code, rr.Body.String())
	}
	assertIdentityNoCacheHeaders(t, rr.Header())

	var body map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v body=%s", err, rr.Body.String())
	}
	if body["scoped"] != true {
		t.Fatalf("expected scoped=true, body=%s", rr.Body.String())
	}
	if body["id"] != st.ID {
		t.Fatalf("expected id=%q, got %v", st.ID, body["id"])
	}
	// A panel's page (NGM) always comes with the cookie, never a bearer.
	if body["accounts"] != 3.0 {
		t.Errorf("accounts over the cookie: %v, want 3", body["accounts"])
	}
	vhosts, _ := body["vhosts"].([]interface{})
	if len(vhosts) != 3 || vhosts[0] != "mysite.com" {
		t.Fatalf("expected the three vhosts, got %v", body["vhosts"])
	}
}

func TestTokensMe_MethodNotAllowedStillSendsUncachedHeaders(t *testing.T) {
	withSessionAllowedStub(t, true)
	_, h := newScopeTestServer(t)

	rr := doAuthReq(h, http.MethodPost, "/api/v1/tokens/me", "", nil, false)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d body=%s", rr.Code, rr.Body.String())
	}
	assertIdentityNoCacheHeaders(t, rr.Header())
}

// TestAdminAuthCheck_AdminAllowed / _ScopedForbidden cover the audit-F01 gate:
// /api/v1/admin/authcheck is the admin-only auth probe the edge proxy's
// auth_request delegates the lua-stats gate to. An admin passes (200); a scoped
// cPanel viewer token is refused (403) — the whole point being that pointing
// auth_request here (instead of the scoped-OR-admin /tokens/me) stops a scoped
// tenant from reaching the fleet-wide lua-stats blob.
func TestAdminAuthCheck_AdminAllowed(t *testing.T) {
	withSessionAllowedStub(t, true)
	_, h := newScopeTestServer(t)

	rr := doAuthReq(h, http.MethodGet, "/api/v1/admin/authcheck", "", nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected admin 200, got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestAdminAuthCheck_ScopedForbidden(t *testing.T) {
	store, h := newScopeTestServer(t)
	scoped := store.Issue([]string{"mysite.com"}, nil, nil, "viewer", "scoped", time.Hour)

	rr := doAuthReq(h, http.MethodGet, "/api/v1/admin/authcheck", scoped.Token, nil, false)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected scoped 403, got %d body=%s", rr.Code, rr.Body.String())
	}
}
