package webdetector

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestClickReading(t *testing.T) {
	sig := parseHumanityBody([]byte(`{"v":1,"ckt":2300,"ckmv":41,"ckhv":640,"ckdn":96,"ckpt":"m","ckdx":-12,"ckdy":30,"cksx":0,"cksy":85}`))
	if got := clickReading(sig); got != "t:2300,mv:41,hv:640,dn:96,pt:m,dx:-12,dy:30,sx:0,sy:85" {
		t.Fatalf("reading %q", got)
	}
	// A keyboard press: no position.
	if got := clickReading(parseHumanityBody([]byte(`{"v":1,"ckt":900,"ckmv":0,"ckpt":"k"}`))); got != "t:900,mv:0,pt:k" {
		t.Fatalf("key %q", got)
	}
	// Out of range or unknown: absent, never a fabricated value.
	bad := parseHumanityBody([]byte(`{"v":1,"ckt":-1,"ckmv":10001,"ckhv":600001,"ckdn":5,"ckpt":"x","ckdx":101,"ckdy":-101,"cksx":20001,"cksy":-20001}`))
	if got := clickReading(bad); got != "dn:5" {
		t.Fatalf("sanitized %q", got)
	}
	// No click readings (every other solve): nothing.
	if clickReading(parseHumanityBody([]byte(`{"v":1,"ptr":3}`))) != "" || clickReading(nil) != "" {
		t.Fatal("a reading without a click")
	}
	if clickReading(parseHumanityBody([]byte(`{"v":1,"ckmv":3}`))) != "" {
		t.Fatal("mv alone is no click")
	}
}

// v2_clk= rides a confirmed solve's line only, after v2_confirm=.
func TestClickSuffix(t *testing.T) {
	s := ChallengeSolve{HumanityScored: true, V2Clk: "t:900,mv:0,pt:k"}
	if strings.Contains(s.HumanitySuffix(), "v2_clk=") {
		t.Fatal("v2_clk without a confirm")
	}
	s.V2Confirm, s.V2ConfirmMS = confirmClicked, 1200
	if !strings.Contains(s.HumanitySuffix(), " v2_confirm=clicked v2_confirm_ms=1200 v2_clk=t:900,mv:0,pt:k") {
		t.Fatalf("suffix %q", s.HumanitySuffix())
	}
}

func TestChallengePage_ClkLogic(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is required in CI for the challenge-page click test")
		}
		t.Skip("node not installed")
	}
	page := challengeHTML()
	begin, end := strings.Index(page, "// BEGIN cfmClkLogic"), strings.Index(page, "// END cfmClkLogic")
	if begin < 0 || end < begin {
		t.Fatal("cfmClkLogic markers not found")
	}
	script := page[begin:end] + `
const assert = require("assert");
const r = {left: 100, top: 200, width: 200, height: 40};
// A mouse click right of centre and low, after hovering.
let o = cfmClkFields({shown: 1000, mv: 37, hv: 2500, dn: 2900, pt: "mouse"},
  {detail: 1, clientX: 250, clientY: 230, screenX: 250, screenY: 315}, r, 3000);
assert.deepStrictEqual(o, {ckt: 2000, ckmv: 37, ckhv: 500, ckpt: "m", ckdn: 100, ckdx: 50, ckdy: 50, cksx: 0, cksy: 85});
// A script's click at the exact centre, no hover, no pointer down.
o = cfmClkFields({shown: 1000, mv: 0}, {detail: 1, clientX: 200, clientY: 220, screenX: 200, screenY: 220}, r, 1100);
assert.deepStrictEqual(o, {ckt: 100, ckmv: 0, ckpt: "u", ckdx: 0, ckdy: 0, cksx: 0, cksy: 0});
// A keyboard press: no position.
o = cfmClkFields({shown: 1000, mv: 2, hv: 1500}, {detail: 0, clientX: 0, clientY: 0}, r, 2000);
assert.deepStrictEqual(o, {ckt: 1000, ckmv: 2, ckhv: 500, ckpt: "k"});
// Outside the box (a rounding edge): clamped.
o = cfmClkFields({shown: 1000, mv: 0, pt: "touch", dn: 1000}, {detail: 1, clientX: 900, clientY: -50, screenX: 900, screenY: -50}, r, 1000);
assert.strictEqual(o.ckdx, 100); assert.strictEqual(o.ckdy, -100); assert.strictEqual(o.ckpt, "t");
// A second click replaces every reading of the first.
const hs = {v: 1, ptr: 3};
cfmClkSet(hs, {ckt: 5, ckmv: 1, ckpt: "m", ckdx: 3, ckdy: 4, cksx: 0, cksy: 80, ckhv: 9, ckdn: 7});
cfmClkSet(hs, {ckt: 9, ckmv: 0, ckpt: "k"});
assert.deepStrictEqual(hs, {v: 1, ptr: 3, ckt: 9, ckmv: 0, ckpt: "k"});
`
	fn := filepath.Join(t.TempDir(), "clk.js")
	if err := os.WriteFile(fn, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, fn).CombinedOutput(); err != nil {
		t.Fatalf("clk logic: %v\n%s", err, out)
	}
}
