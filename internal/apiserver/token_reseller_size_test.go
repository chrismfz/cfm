package apiserver

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

// A reseller with a hundred accounts is well past the 16 KB the issue endpoint
// once read; every host must be in the token, and nothing else.
func TestTokenIssueTakesAResellersHostList(t *testing.T) {
	_, h := newScopeTestServer(t)
	var hosts []string
	for i := range 1000 {
		hosts = append(hosts, fmt.Sprintf("www.a-rather-long-customer-domain-name-%04d.example.gr", i))
	}
	body, _ := json.Marshal(map[string]any{"vhosts": hosts, "role": "viewer", "ttl": "4h", "label": "whm-reseller:rita"})
	rr := doAuthReq(h, http.MethodPost, "/api/v1/auth/token", "admin-secret", body, false)
	var out tokenIssueResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &out); rr.Code != http.StatusOK || err != nil || len(out.Vhosts) != len(hosts) {
		t.Fatalf("issue of %d bytes: %d, %d hosts, %v", len(body), rr.Code, len(out.Vhosts), err)
	}
	// The detector knows neither host: in scope is its 404, out of it a 403.
	for host, want := range map[string]int{hosts[999]: http.StatusNotFound, "www.someone-else.gr": http.StatusForbidden} {
		if got := doAuthReq(h, http.MethodGet, "/api/v1/challenge/vhost?host="+host, out.Token, nil, false).Code; got != want {
			t.Errorf("%s: %d, want %d", host, got, want)
		}
	}
}

// Every page load mints a token: a reload in a loop must not pile them up. Only
// the caller's own label is trimmed, and only when max_live asks for it.
func TestTokenIssueKeepsTheNewestOfALabel(t *testing.T) {
	_, h := newScopeTestServer(t)
	mint := func(label string, maxLive int) string {
		body, _ := json.Marshal(map[string]any{"vhosts": []string{"a.gr"}, "ttl": "4h", "label": label, "max_live": maxLive})
		var out tokenIssueResponse
		_ = json.Unmarshal(doAuthReq(h, http.MethodPost, "/api/v1/auth/token", "admin-secret", body, false).Body.Bytes(), &out)
		return out.Token
	}
	alive := func(tok string) bool {
		return doAuthReq(h, http.MethodGet, "/api/v1/challenge/vhost?host=a.gr", tok, nil, false).Code == http.StatusNotFound
	}
	other, manual := mint("whm-reseller:sam", 3), []string{mint("deploy", 0), mint("deploy", 0)}
	var toks []string
	for range 5 {
		toks = append(toks, mint("whm-reseller:rita", 3))
	}
	for i, tok := range toks {
		if got, want := alive(tok), i >= 2; got != want {
			t.Errorf("token %d of 5: alive=%v, want %v", i+1, got, want)
		}
	}
	for _, tok := range append(manual, other) {
		if !alive(tok) {
			t.Error("another label's token was dropped")
		}
	}
}
