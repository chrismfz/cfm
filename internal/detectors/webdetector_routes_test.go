package detectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	webdet "cfm/internal/webdetector"
)

func withRole(r *http.Request, role string) *http.Request {
	ctx := context.WithValue(r.Context(), webdet.CtxAuthnKey{}, true)
	return r.WithContext(context.WithValue(ctx, webdet.CtxRoleKey{}, role))
}

// A node whose web detector never started (a mail-only node) answers the
// engine's prefixes with a JSON 503, never the dashboard HTML behind the
// catch-all, and only to an authenticated caller. The prefixes are mounted
// at package init, before any engine runs.
func TestWebdetRoutes_NotRunningIsJSON(t *testing.T) {
	if !webdetRoutesMounted {
		t.Fatal("init did not mount the web detector's prefixes")
	}
	webdetRoutesMu.RLock()
	prev := webdetRoutesH
	webdetRoutesMu.RUnlock()
	setWebdetRoutesHandler(nil)
	t.Cleanup(func() { setWebdetRoutesHandler(prev) })

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { // the dashboard catch-all
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html>"))
	})
	mountWebdetRoutes(mux)

	for _, role := range []string{webdet.CtxRoleAdmin, webdet.CtxRoleScoped} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, withRole(httptest.NewRequest(http.MethodGet, "/api/v1/challenge/groups", nil), role))
		if rec.Code != http.StatusServiceUnavailable || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") ||
			!strings.Contains(rec.Body.String(), `"available":false`) {
			t.Fatalf("%s, engine not running: %d %q %s", role, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/challenge/groups", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("anonymous, engine not running: %d %s", rec.Code, rec.Body.String())
	}
}

// A stopped engine hands its routes back to webdetNotRunning, unless a newer
// engine has already swapped in its own.
func TestWebdetRoutes_StopClearsOnlyItsOwn(t *testing.T) {
	webdetRoutesMu.RLock()
	prev := webdetRoutesH
	webdetRoutesMu.RUnlock()
	t.Cleanup(func() { setWebdetRoutesHandler(prev) })

	old, cur := http.NewServeMux(), http.NewServeMux()
	setWebdetRoutesHandler(old)
	setWebdetRoutesHandler(cur) // a reload's new engine
	clearWebdetRoutesHandler(old)
	webdetRoutesMu.RLock()
	got := webdetRoutesH
	webdetRoutesMu.RUnlock()
	if got != http.Handler(cur) {
		t.Fatal("a stopped engine cleared the newer engine's routes")
	}
	clearWebdetRoutesHandler(cur)
	rec := httptest.NewRecorder()
	webdetRoutesProxy(rec, withRole(httptest.NewRequest(http.MethodGet, "/api/v1/challenge/groups", nil), webdet.CtxRoleAdmin))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("after the live engine stopped: %d", rec.Code)
	}
}
