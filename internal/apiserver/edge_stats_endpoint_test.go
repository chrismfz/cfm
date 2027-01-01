package apiserver

import (
	"net/http"
	"net/http/httptest"
	"testing"

	webdet "cfm/internal/webdetector"
)

func TestEdgeStatsEndpoint(t *testing.T) {
	ask := func(role, method, query string) int {
		r := httptest.NewRequest(method, "/api/v1/system/edge-stats"+query, nil)
		r = r.WithContext(debugCtx(role))
		w := httptest.NewRecorder()
		handleSystemEdgeStats(w, r)
		return w.Code
	}
	for _, c := range []struct {
		role, method, query string
		want                int
	}{
		{webdet.CtxRoleAdmin, "GET", "", 200},
		{webdet.CtxRoleAdmin, "GET", "?window=24h", 200},
		{webdet.CtxRoleAdmin, "GET", "?window=25h", 400},
		{webdet.CtxRoleAdmin, "GET", "?window=x", 400},
		{webdet.CtxRoleAdmin, "GET", "?points=12", 200},
		{webdet.CtxRoleAdmin, "GET", "?points=181", 400},
		{webdet.CtxRoleAdmin, "POST", "", http.StatusMethodNotAllowed},
		{webdet.CtxRoleScoped, "GET", "", 403},
		{"", "GET", "", 403},
	} {
		if got := ask(c.role, c.method, c.query); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}
