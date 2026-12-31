package apiserver

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
)

// A panel whose accounts CFM cannot see (NGM) says how many a reseller's token
// covers. The count survives a restart and reaches the page.
func TestTokenAccounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	server := func() http.Handler {
		store, h := newScopeTestServer(t)
		if err := store.Load(path); err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := server()
	mint := func(body string) string {
		rr := doAuthReq(h, http.MethodPost, "/api/v1/auth/token", "admin-secret", []byte(body), false)
		var out tokenIssueResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || rr.Code != http.StatusOK {
			t.Fatalf("mint: %d %v %s", rr.Code, err, rr.Body)
		}
		return out.Token
	}
	accounts := func(h http.Handler, tok string) int {
		rr := doAuthReq(h, http.MethodGet, "/api/v1/tokens/me", tok, nil, false)
		var out struct{ Accounts int }
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || rr.Code != http.StatusOK {
			t.Fatalf("me: %d %v %s", rr.Code, err, rr.Body)
		}
		return out.Accounts
	}
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"vhosts":["a.gr","b.gr","c.gr"],"role":"viewer","ttl":"1h","accounts":3}`, 3},
		{`{"vhosts":["a.gr","b.gr"],"role":"viewer","ttl":"1h"}`, 1},
		{`{"vhosts":["a.gr"],"role":"viewer","ttl":"1h","accounts":-5}`, 1},
		{`{"vhosts":["a.gr","b.gr"],"role":"viewer","ttl":"1h","accounts":9000}`, 2},
	} {
		tok := mint(tc.body)
		if got := accounts(h, tok); got != tc.want {
			t.Errorf("%s: accounts %d, want %d", tc.body, got, tc.want)
		}
		if got := accounts(server(), tok); got != tc.want {
			t.Errorf("%s: after a restart %d, want %d", tc.body, got, tc.want)
		}
	}
}
