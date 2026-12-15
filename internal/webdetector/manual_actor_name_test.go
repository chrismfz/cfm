package webdetector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// actorName: the login's own name wins; an admin caller may name its
// operator (an admin token has no name of its own); a scoped caller never can.
func TestActorName(t *testing.T) {
	req := func(ctx context.Context) *http.Request {
		return httptest.NewRequest(http.MethodPost, "/x", nil).WithContext(ctx)
	}
	named := func(ctx context.Context, n string) context.Context {
		return context.WithValue(ctx, CtxActorNameKey{}, n)
	}
	cases := []struct {
		name    string
		r       *http.Request
		claimed string
		want    string
	}{
		{"session name wins over a claim", req(named(adminCtx(), "alice")), "bob", "alice"},
		{"admin token names its operator", req(adminCtx()), "bob", "bob"},
		{"admin token, no claim", req(adminCtx()), "", ""},
		{"scoped claim ignored", req(scopedCtx("shop.gr")), "bob", ""},
		{"scoped token's label", req(named(scopedCtx("shop.gr"), "cpanel-user-foo")), "bob", "cpanel-user-foo"},
		{"unauthenticated claim ignored", req(context.Background()), "bob", ""},
		{"nil request", nil, "bob", ""},
		{"control chars stripped", req(adminCtx()), "bo\nb\r\x00", "bob"},
	}
	for _, c := range cases {
		if got := actorName(c.r, c.claimed); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if got := actorName(req(adminCtx()), strings.Repeat("a", 300)); len(got) != maxActorNameLen {
		t.Fatalf("cap: len %d", len(got))
	}
	long := strings.Repeat("α", 100) // 2 bytes a rune: the cut must not split one
	got := actorName(req(adminCtx()), long)
	if len(got) > maxActorNameLen || !utf8.ValidString(got) || got == "" {
		t.Fatalf("rune-safe cap: %q (len %d)", got, len(got))
	}
}

// The manual rows record who: an admin caller's named operator on add,
// lockdown and remove; a scoped token's own label, never what it claims.
func TestManualChallengeHistoryCarriesBy(t *testing.T) {
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e := &Engine{history: hs}
	e.manualChal.init("")

	do := func(h func(http.ResponseWriter, *http.Request), ctx context.Context, target, body string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body)).WithContext(ctx)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h(rr, r)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", target, rr.Code, rr.Body.String())
		}
	}
	last := func(host, typ string) HistoryEvent {
		t.Helper()
		evs, err := hs.QueryEvents(host, "", typ, 5)
		if err != nil || len(evs) == 0 {
			t.Fatalf("%s %s: %v (err=%v)", host, typ, evs, err)
		}
		return evs[0]
	}

	do(e.handleChallengeVhostAdd, adminCtx(), "/api/v1/challenge/vhost/add?host=shop.gr&ttl=1h&by=chris", "")
	if ev := last("shop.gr", "challenge_vhost_manual_on"); ev.Payload["by"] != "chris" || ev.Payload["actor"] != "admin" {
		t.Fatalf("manual_on: %#v", ev.Payload)
	}
	do(e.handleChallengeVhostLockdown, adminCtx(), "/api/v1/challenge/vhost/lockdown", `{"host":"shop.gr","lockdown":true,"ttl":"30m","by":"chris"}`)
	if ev := last("shop.gr", "challenge_vhost_lockdown"); ev.Payload["by"] != "chris" {
		t.Fatalf("lockdown: %#v", ev.Payload)
	}
	do(e.handleChallengeVhostRemove, adminCtx(), "/api/v1/challenge/vhost/remove?host=shop.gr&by=chris", "")
	if ev := last("shop.gr", "challenge_vhost_manual_off"); ev.Payload["by"] != "chris" || ev.Payload["actor"] != "admin" {
		t.Fatalf("manual_off: %#v", ev.Payload)
	}

	// A scoped token: its own label, whatever it claims.
	scoped := context.WithValue(scopedCtx("tenant-a.example.com"), CtxActorNameKey{}, "cpanel-user-foo")
	do(e.handleChallengeVhostAdd, scoped, "/api/v1/challenge/vhost/add?host=tenant-a.example.com&ttl=1h&by=chris", "")
	if ev := last("tenant-a.example.com", "challenge_vhost_manual_on"); ev.Payload["by"] != "cpanel-user-foo" || ev.Payload["actor"] != "scoped" {
		t.Fatalf("scoped manual_on: %#v", ev.Payload)
	}
	// Unnamed and unclaimed: no key, never a fabricated one.
	do(e.handleChallengeVhostAdd, adminCtx(), "/api/v1/challenge/vhost/add?host=other.gr&ttl=1h", "")
	if ev := last("other.gr", "challenge_vhost_manual_on"); ev.Payload["by"] != nil {
		t.Fatalf("by without a name: %#v", ev.Payload)
	}
}

// by is an operator's identity: a scoped history read never carries it; the
// actor stays.
func TestRedactScopedHistoryRows_StripsBy(t *testing.T) {
	rows := []HistoryEvent{{Type: "challenge_vhost_manual_on", Host: "shop.example.com", Payload: map[string]interface{}{"by": "chris", "actor": "admin"}}}
	redactScopedHistoryRows(httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(scopedCtx("shop.example.com")), rows)
	if _, ok := rows[0].Payload["by"]; ok || rows[0].Payload["actor"] != "admin" {
		t.Fatalf("scoped: %#v", rows[0].Payload)
	}
	admin := []HistoryEvent{{Type: "challenge_vhost_manual_on", Payload: map[string]interface{}{"by": "chris"}}}
	redactScopedHistoryRows(httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(adminCtx()), admin)
	if admin[0].Payload["by"] != "chris" {
		t.Fatalf("admin: %#v", admin[0].Payload)
	}
}

// An auto_off row names what armed the arm it ends (the ledger's trigger),
// read before the ledger closes it; a host the ledger never booked gets none.
func TestRecordVhostAutoOff_CarriesTheTrigger(t *testing.T) {
	e, _ := newStep3Engine(t)
	if e.chalAPI == nil {
		t.Skip("engine has no challenge API store")
	}
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e.history = hs
	vhostArms.reset()
	t.Cleanup(vhostArms.reset)

	now := time.Now()
	vhostArms.openArm("shop.gr", "uniqip_max", SuspiciousRow{Score: 0.7, UniqueIPs: 400}, time.Hour, e.armEngineID(), now)
	e.RecordVhostAuto("shop.gr", false, SuspiciousRow{}, 0.72, 0.6, time.Hour, map[string]interface{}{"off_reason": "auto_off"})
	e.armClosed("shop.gr", "auto_off", now)
	evs, err := hs.QueryEvents("shop.gr", "", "challenge_vhost_auto_off", 5)
	if err != nil || len(evs) != 1 || evs[0].Payload["trigger"] != "uniqip_max" || evs[0].Payload["off_reason"] != "auto_off" {
		t.Fatalf("auto_off: %#v (err=%v)", evs, err)
	}

	e.RecordVhostAuto("unbooked.gr", false, SuspiciousRow{}, 0.72, 0.6, time.Hour, map[string]interface{}{"off_reason": "auto_off"})
	evs, _ = hs.QueryEvents("unbooked.gr", "", "challenge_vhost_auto_off", 5)
	if len(evs) != 1 || evs[0].Payload["trigger"] != nil {
		t.Fatalf("unbooked: %#v", evs)
	}

	// A trigger the caller already set is kept.
	vhostArms.openArm("kept.gr", "score_on", SuspiciousRow{Score: 0.8}, time.Hour, e.armEngineID(), now)
	e.RecordVhostAuto("kept.gr", false, SuspiciousRow{}, 0.72, 0.6, time.Hour, map[string]interface{}{"trigger": "mine"})
	evs, _ = hs.QueryEvents("kept.gr", "", "challenge_vhost_auto_off", 5)
	if len(evs) != 1 || evs[0].Payload["trigger"] != "mine" {
		t.Fatalf("kept: %#v", evs)
	}
}
