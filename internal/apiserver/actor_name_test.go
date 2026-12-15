package apiserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	webdet "cfm/internal/webdetector"
)

// The middleware names the principal for the manual challenge rows' "by":
// the local token is "local-cli", a scoped token its label (its id when
// unlabelled); the admin token carries no name (cfm-web names its operator).
func TestTokenMiddleware_SetsTheActorName(t *testing.T) {
	const admin, local = "admin-secret-0123456789abcdef", "local-secret-0123456789abcdef"
	store := NewTokenStore()
	labelled := store.Issue([]string{"shop.gr"}, nil, nil, "viewer", "cpanel-user-foo", time.Hour)
	unlabelled := store.Issue([]string{"shop.gr"}, nil, nil, "viewer", "", time.Hour)
	if labelled == nil || unlabelled == nil {
		t.Fatal("issue failed")
	}
	var got string
	h := TokenMiddleware(admin, store, WithAdminTokenIPBinding("off", "", ""), WithLocalToken(local))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, _ = r.Context().Value(webdet.CtxActorNameKey{}).(string)
			w.WriteHeader(http.StatusOK)
		}))
	for _, tc := range []struct{ name, tok, want string }{
		{"admin token", admin, ""},
		{"local token", local, "local-cli"},
		{"scoped token", labelled.Token, "cpanel-user-foo"},
		{"unlabelled scoped token", unlabelled.Token, unlabelled.ID},
	} {
		got = "unset"
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, localTokenRequest(tc.tok, "127.0.0.1:4000", nil))
		if rr.Code != http.StatusOK || got != tc.want {
			t.Errorf("%s: status %d, name %q, want %q", tc.name, rr.Code, got, tc.want)
		}
	}
}
