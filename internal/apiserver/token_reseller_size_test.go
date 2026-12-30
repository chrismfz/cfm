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
