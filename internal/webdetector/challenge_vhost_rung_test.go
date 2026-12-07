package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Every vhost challenge is ChallengeV2 (2026-12-07): a manual arm is always
// at v2, whatever rung an older caller names, and the verify gate covers its
// host (and the www variant of an apex arm) through challengeV2VhostTier.

// (a) A manual arm that names no rung is {v2, manual} — for its host and for
// the www variant of an apex arm — through the resolver and the gate alike.
func TestManualArm_IsAlwaysV2(t *testing.T) {
	e := newTestEngineForChallengeHandlers()
	e.ManualChallengeVhost("shop.gr", time.Hour, "manual")
	for _, h := range []string{"shop.gr", "www.shop.gr"} {
		if got := e.challengeV2VhostTier(h); got.Rung != "v2" || got.Source != tierSourceManual || got.via() != "manual" {
			t.Fatalf("%s: tier %+v via=%q, want {v2 manual} via=manual", h, got, got.via())
		}
		if armed, via := e.challengeV2GateTier(h); !armed || via != "manual" {
			t.Fatalf("%s: gate armed=%v via=%q, want true manual", h, armed, via)
		}
	}
	// A www-only arm does not expand to the apex; nothing covers other hosts.
	e.ManualChallengeVhost("www.only.gr", time.Hour, "manual")
	for _, h := range []string{"only.gr", "other.gr", ""} {
		if armed, _ := e.challengeV2GateTier(h); armed {
			t.Fatalf("%q: gate armed without a covering arm", h)
		}
	}
	// A wildcard arm is a manual arm with no tier: the gate resolves concrete
	// hosts exactly, so the surfaces must not claim a v2 it never applies.
	e.ManualChallengeVhost("*.wild.gr", time.Hour, "manual")
	if got := e.challengeV2VhostTier("*.wild.gr"); got.Rung != "" || got.Source != tierSourceManual {
		t.Fatalf("wildcard arm tier %+v, want {\"\" manual}", got)
	}
	if armed, _ := e.challengeV2GateTier("a.wild.gr"); armed {
		t.Fatalf("a wildcard arm armed a concrete host's vhost grain")
	}
}

// (b) A persist file from any earlier build — rung "", "v2" or absent —
// loads, every arm is v2, and a save writes "rung":"v2" (for a rollback
// build, which reads an absent rung as v1), except on a wildcard host.
func TestManualChalPersist_LegacyRungsLoadAsV2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manual.json")
	exp := time.Now().Add(time.Hour).Format(time.RFC3339Nano)
	legacy := `[
 {"host":"plain.gr","expires_at":"` + exp + `","reason":"manual","ttl_sec":3600,"rung":""},
 {"host":"v2shop.gr","expires_at":"` + exp + `","reason":"manual","ttl_sec":3600,"rung":"v2"},
 {"host":"old.gr","expires_at":"` + exp + `","reason":"manual","ttl_sec":3600}
]`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy snapshot: %v", err)
	}
	e := &Engine{}
	e.manualChal.init(path)
	for _, h := range []string{"plain.gr", "v2shop.gr", "old.gr"} {
		if ok, _, _ := e.manualChal.active(h); !ok {
			t.Fatalf("%s not restored", h)
		}
		if got := e.challengeV2VhostTier(h); got.Rung != "v2" || got.Source != tierSourceManual {
			t.Fatalf("%s: tier %+v, want v2 manual", h, got)
		}
	}

	// Any write re-saves every arm with "rung":"v2" (a wildcard without it).
	e.ManualChallengeVhost("*.wild.gr", time.Hour, "manual")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatalf("persist file: %v\n%s", err, b)
	}
	if len(rows) != 4 {
		t.Fatalf("persist rows = %d, want 4:\n%s", len(rows), b)
	}
	for _, r := range rows {
		want := "v2"
		if strings.Contains(anyStr(r["host"]), "*") {
			want = "<absent>"
		}
		if got := anyStr(r["rung"]); got != want {
			t.Fatalf("%v: persisted rung %q, want %q", r["host"], got, want)
		}
	}

	// And it loads back the same.
	var s2 manualChalState
	s2.init(path)
	if len(s2.snapshot()) != 4 {
		t.Fatalf("reload: %v", s2.snapshot())
	}
}

// anyStr renders a decoded JSON string value ("<absent>" for a missing key).
func anyStr(v any) string {
	if v == nil {
		return "<absent>"
	}
	s, _ := v.(string)
	return s
}

// (c) vhost/add: every accepted rung spelling arms the one challenge and
// answers rung "v2"; a v1 spelling adds rung_note; a typo is still refused.
func TestHandleChallengeVhostAdd_RungSpellings(t *testing.T) {
	e := newTestEngineForChallengeHandlers()
	add := func(qs string) (*httptest.ResponseRecorder, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/challenge/vhost/add?"+qs, nil)
		rr := httptest.NewRecorder()
		e.handleChallengeVhostAdd(rr, req)
		var m map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		return rr, m
	}
	for i, rung := range []string{"", "v2", "challenge_v2", "V2", "v1", "challenge", " V1 "} {
		host := "h" + string(rune('a'+i)) + ".gr"
		qs := "host=" + host + "&ttl=1h"
		if rung != "" {
			qs += "&rung=" + strings.ReplaceAll(rung, " ", "%20")
		}
		rr, m := add(qs)
		if rr.Code != http.StatusOK || m["rung"] != "v2" {
			t.Fatalf("rung %q: code=%d body=%v", rung, rr.Code, m)
		}
		if tier, _ := m["tier"].(map[string]any); tier["rung"] != "v2" || tier["source"] != "manual" {
			t.Fatalf("rung %q: tier %v", rung, m["tier"])
		}
		if _, has := m["rung_default"]; has {
			t.Fatalf("rung %q: rung_default is retired: %v", rung, m)
		}
		retired := strings.EqualFold(strings.TrimSpace(rung), "v1") || rung == "challenge"
		if note := anyStr(m["rung_note"]); retired != (note == rungRetiredNote) {
			t.Fatalf("rung %q: rung_note %q", rung, note)
		}
		if got := e.challengeV2VhostTier(host); got.Rung != "v2" {
			t.Fatalf("rung %q armed %+v, want v2", rung, got)
		}
	}
	// A typo fails closed and arms nothing.
	if rr, _ := add("host=typo.gr&ttl=1h&rung=v3"); rr.Code != http.StatusBadRequest {
		t.Fatalf("rung=v3: %d, want 400", rr.Code)
	}
	if ok, _, _ := e.manualChal.active("typo.gr"); ok {
		t.Fatalf("a refused add armed the host")
	}
	// JSON body spelling, same answer.
	jreq := httptest.NewRequest(http.MethodPost, "/api/v1/challenge/vhost/add",
		strings.NewReader(`{"host":"json.gr","ttl":"1h","rung":"v1"}`))
	jreq.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	e.handleChallengeVhostAdd(rr, jreq)
	var m map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &m)
	if rr.Code != http.StatusOK || m["rung"] != "v2" || m["rung_note"] != rungRetiredNote {
		t.Fatalf("json v1 add: %d %v", rr.Code, m)
	}
	// A wildcard host is armed (as it always was, at v1 then) and the note
	// says the vhost grain does not reach the hosts it matches.
	rr, m = add("host=*.wild.gr&ttl=1h&rung=v2")
	if rr.Code != http.StatusOK || m["rung"] != "v2" || !strings.Contains(anyStr(m["rung_note"]), "wildcard host") {
		t.Fatalf("wildcard add: %d %v", rr.Code, m)
	}
	if ok, _, _ := e.manualChal.active("*.wild.gr"); !ok {
		t.Fatalf("wildcard add did not arm")
	}
}

// (d) The tier endpoints are gone: no route answers vhost/rung or vhost/tier
// (a POST is neither a re-tier nor a pin), and the arm is untouched.
func TestTierRoutesRemoved(t *testing.T) {
	e := newTestEngineForChallengeHandlers()
	mux := http.NewServeMux()
	e.RegisterHTTP(mux)
	e.ManualChallengeVhost("shop.gr", time.Hour, "manual")
	for _, path := range []string{"/api/v1/challenge/vhost/rung", "/api/v1/challenge/vhost/tier"} {
		for _, rt := range e.apiRoutes() {
			if rt.path == path {
				t.Fatalf("%s is still in the route table", path)
			}
		}
		for _, m := range []string{http.MethodGet, http.MethodPost} {
			req := httptest.NewRequest(m, path+"?host=shop.gr&rung=v1", nil).WithContext(adminCtx())
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			if rr.Code != http.StatusNotFound {
				t.Fatalf("%s %s: %d, want 404 (%s)", m, path, rr.Code, rr.Body.String())
			}
		}
	}
	if got := e.challengeV2VhostTier("shop.gr"); got.Rung != "v2" {
		t.Fatalf("the arm changed: %+v", got)
	}
	// The neighbours are still routed.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/challenge/vhost/status?host=shop.gr", nil).WithContext(adminCtx())
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("vhost/status: %d", rr.Code)
	}
}

// The status body carries the tier (rung / rung_source / rung_trigger) and
// none of the retired pin and default fields.
func TestHandleChallengeVhostStatus_NoRetiredTierFields(t *testing.T) {
	e := newTestEngineForChallengeHandlers()
	e.ManualChallengeVhost("armed.gr", time.Hour, "manual")
	for host, want := range map[string][2]string{"armed.gr": {"v2", "manual"}, "www.armed.gr": {"v2", "manual"}, "plain.gr": {"", ""}} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/challenge/vhost/status?host="+host, nil)
		rr := httptest.NewRecorder()
		e.handleChallengeVhostStatus(rr, req)
		var m map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		if m["rung"] != want[0] || m["rung_source"] != want[1] {
			t.Fatalf("status %s: rung=%v rung_source=%v, want %v", host, m["rung"], m["rung_source"], want)
		}
		for _, k := range []string{"rung_pin", "rung_auto", "manual_default_rung", "rung_pin_locked", "rung_unpin_locked"} {
			if _, has := m[k]; has {
				t.Fatalf("status %s still carries %s: %v", host, k, m)
			}
		}
	}
}

func TestChallengeV2HostArmed_ApexCoversWWWAndWiring(t *testing.T) {
	e := newTestEngineForChallengeHandlers()
	// The production resolver (a manual-only engine: no bridge, no notes).
	SetChallengeV2HostArmed(func(host string) bool { return e.challengeV2VhostTier(host).Rung == "v2" })
	t.Cleanup(func() { SetChallengeV2HostArmed(nil) })

	if challengeV2HostArmed("nothing.gr") || challengeV2HostArmed("") {
		t.Fatalf("v2 gate armed without an arm")
	}
	// An arm on the apex covers the www variant (the bridge challenges both).
	e.ManualChallengeVhost("shop.gr", 2*time.Hour, "attack")
	if !challengeV2HostArmed("shop.gr") || !challengeV2HostArmed("www.shop.gr") {
		t.Fatalf("an apex arm must cover apex and www")
	}
	// ...but a www-only arm does not expand to the apex (same rule as covering).
	e.ManualChallengeVhost("www.onlywww.gr", time.Hour, "manual")
	if challengeV2HostArmed("onlywww.gr") {
		t.Fatalf("www-only arm must not cover the apex")
	}
	// Disarm (remove) drops the gate.
	e.ClearManualChallengeVhost("shop.gr")
	if challengeV2HostArmed("shop.gr") {
		t.Fatalf("v2 gate survived the manual challenge removal")
	}
}

// The PRODUCTION wiring: NewEngine must hook the package-level verify gate to
// its own manual store (review finding: the wiring line was untested — the
// sibling test above wires its own closure, so deleting the NewEngine line
// would leave the suite green while the teeth silently vanish).
func TestNewEngineWiresChallengeV2HostArmed(t *testing.T) {
	SetChallengeV2HostTier(nil) // no previous engine's hook to answer through
	t.Cleanup(func() { SetChallengeV2HostArmed(nil) })
	// Isolated store path: FillDefaults would otherwise point manualChal at
	// the REAL /var/lib/cfm snapshot — on a root-run test host this would
	// persist "wired.gr" into production state (second-review finding).
	e := NewEngine(Config{
		Every:                    time.Second,
		Window:                   time.Minute,
		ChallengeManualStorePath: filepath.Join(t.TempDir(), "manual.json"),
	})
	e.ManualChallengeVhost("wired.gr", time.Hour, "manual")
	if !challengeV2HostArmed("wired.gr") {
		t.Fatalf("NewEngine did not wire the v2 vhost gate to its manual store")
	}
}

func TestChallengeVhostStatusAPI_ReportsRung(t *testing.T) {
	e := newTestEngineForChallengeHandlers()
	e.chalAPI = NewChallengeAPIStore(100)
	e.ManualChallengeVhost("v2shop.gr", time.Hour, "manual")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/challenge/vhost?host=v2shop.gr", nil).WithContext(adminCtx())
	rr := httptest.NewRecorder()
	e.handleChallengeVhost(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if !strings.Contains(body, `"rung":"v2"`) || !strings.Contains(body, `"rung_source":"manual"`) {
		t.Fatalf("single-vhost status missing the tier: %s", body)
	}
	for _, k := range []string{"rung_pin", "rung_auto", "rung_pin_locked", "rung_unpin_locked"} {
		if strings.Contains(body, `"`+k+`"`) {
			t.Fatalf("single-vhost status still carries %s: %s", k, body)
		}
	}
}

// A wildcard manual arm puts no tier of its own, but its row must agree with
// the gate: when an ARMED automatic source covers the wildcard entry, the
// gate holds the matching hosts at v2/auto, so the row reads v2/auto too
// (CLAUDE.md §6, ONE resolver); without one it reads a manual arm, no tier.
func TestWildcardManualArmReadsTheArmedAutoSource(t *testing.T) {
	e := &Engine{}
	e.manualChal.init("")
	e.cfg.ChallengeVHost = []string{"cpanel.*"}
	e.autoV2Armed = map[string]bool{"vhost_config": true}
	e.nginxBridge = NewNginxBridge(t.TempDir()+"/no-edge.sock", "tok", time.Minute, time.Minute)
	e.nginxBridge.ChallengeVhostWithReason("cpanel.*", time.Hour, "vhost_config")
	e.manualChal.set("cpanel.*", time.Hour, "panic-button")

	row := e.challengeV2VhostTier("cpanel.*")
	if row.Rung != "v2" || row.Source != tierSourceAuto || row.Trigger != "vhost_config" {
		t.Fatalf("wildcard arm + armed vhost_config: row %+v, want v2/auto/vhost_config", row)
	}
	if armed, via := e.challengeV2GateTier("cpanel.example.gr"); !armed || via != "auto:vhost_config" {
		t.Fatalf("gate for a matching host: %v %q, want true auto:vhost_config", armed, via)
	}

	e.autoV2Armed = map[string]bool{} // the knob leaves vhost_config out
	row = e.challengeV2VhostTier("cpanel.*")
	if row.Rung != "" || row.Source != tierSourceManual {
		t.Fatalf("wildcard arm, source not armed: row %+v, want no tier / manual", row)
	}
	if armed, _ := e.challengeV2GateTier("cpanel.example.gr"); armed {
		t.Fatal("gate held a matching host at v2 with no armed source")
	}
}

// A manual arm reaches the bridge with the fixed reason "manual", never the
// caller's free text: that is what src=vhost:<reason> reads, and a tenant
// typing "suspicious_vhost" must not pass for an auto challenge.
func TestManualChallengeBridgeReasonIsFixed(t *testing.T) {
	b := NewNginxBridge(t.TempDir()+"/no-edge.sock", "tok", time.Minute, time.Minute)
	e := &Engine{nginxBridge: b}
	e.manualChal.init("")
	e.ManualChallengeVhost("shop.gr", time.Hour, "suspicious_vhost")
	b.mu.RLock()
	got := b.vhState["shop.gr"].Reason
	b.mu.RUnlock()
	if got != "manual" {
		t.Fatalf("bridge reason = %q, want manual", got)
	}
	if ok, _, reason := e.manualChal.active("shop.gr"); !ok || reason != "suspicious_vhost" {
		t.Fatalf("the operator's text must stay in the manual store: %v %q", ok, reason)
	}
}
