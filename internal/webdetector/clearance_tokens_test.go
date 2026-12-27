package webdetector

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The daemon says of the tokens in the shared fixture what the edge's Lua
// (cfm_clearance_native_test.lua) and cfm-edge (modules/cfm_clear) say.
func TestClearanceTokensFixture(t *testing.T) {
	old := clearanceBridgeTokenPath
	t.Cleanup(func() { clearanceBridgeTokenPath = old })
	clearanceBridgeTokenPath = filepath.Join(t.TempDir(), "token.lua")
	b, err := os.ReadFile("../../scripts/tests/fixtures/clearance_tokens.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 8 {
			t.Fatalf("%d fields: %q", len(f), l)
		}
		for i := range f {
			if f[i] == "-" {
				f[i] = ""
			}
		}
		now, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(clearanceBridgeTokenPath, []byte("return "+strconv.Quote(f[6])+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := verifyClearanceToken(f[7], f[3], f[4], f[5], time.Unix(now, 0)); got != (f[0] == "ok") {
			t.Errorf("%s: %v, want %s", f[1], got, f[0])
		}
		n++
	}
	if n < 35 {
		t.Errorf("%d tokens", n)
	}
}

// "|" parts the fields in what is signed.
func TestIssueClearanceTokenRefusesABar(t *testing.T) {
	useClearanceBridgeToken(t, unitTestBridgeSecret)
	exp := time.Now().Add(time.Minute)
	if tok := issueClearanceToken("203.0.113.7", "a|b", "web", exp); tok != "" {
		t.Errorf("a token for a host with a bar: %q", tok)
	}
	if tok := issueClearanceToken("203.0.113.7", "a.b", "web", exp); !verifyClearanceToken(tok, "203.0.113.7", "a.b", "web", time.Now()) {
		t.Error("and none for one without")
	}
}
