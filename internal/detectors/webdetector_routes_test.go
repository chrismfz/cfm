package detectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	webdet "cfm/internal/webdetector"
)

// A node whose web detector never started (a mail-only node) answers the
// engine's prefixes with a JSON 503, never the dashboard HTML, and only to
// an authenticated caller.
func TestWebdetRoutes_NotRunningIsJSON(t *testing.T) {
	webdetRoutesMu.RLock()
	prev := webdetRoutesH
	webdetRoutesMu.RUnlock()
	setWebdetRoutesHandler(nil)
	t.Cleanup(func() { setWebdetRoutesHandler(prev) })

	admin := httptest.NewRequest(http.MethodGet, "/api/v1/challenge/groups", nil)
	ctx := context.WithValue(admin.Context(), webdet.CtxAuthnKey{}, true)
	admin = admin.WithContext(context.WithValue(ctx, webdet.CtxRoleKey{}, webdet.CtxRoleAdmin))
	rec := httptest.NewRecorder()
	webdetRoutesProxy(rec, admin)
	if rec.Code != http.StatusServiceUnavailable || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") ||
		!strings.Contains(rec.Body.String(), `"available":false`) {
		t.Fatalf("admin, engine not running: %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	rec = httptest.NewRecorder()
	webdetRoutesProxy(rec, httptest.NewRequest(http.MethodGet, "/api/v1/challenge/groups", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("anonymous, engine not running: %d %s", rec.Code, rec.Body.String())
	}
}
