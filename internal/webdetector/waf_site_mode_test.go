package webdetector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSiteMode_WhatCounts(t *testing.T) {
	s := newWAFExcludeStore("")
	in := func(h ...string) map[string]struct{} {
		m := map[string]struct{}{}
		for _, x := range h {
			m[x] = struct{}{}
		}
		return m
	}
	add := func(typ, v string, scope map[string]struct{}, ids []int, mode string) {
		t.Helper()
		if !s.AddEntry(typ, v, scope, ids, excludeOpts{Mode: mode, Change: true}) {
			t.Fatalf("refused %s %s %v %q", typ, v, ids, mode)
		}
	}
	// the same list as cfm-edge's tests/excludes.rs `another_mode`
	add("host", "a.gr", nil, []int{402, 333}, "block")
	add("path", "/import/", in("a.gr"), []int{333}, "logonly")
	add("host", "a.gr", nil, []int{333}, "challenge_v2")
	add("path", "/import/", in("a.gr"), []int{701}, "challenge_click")
	add("host", "a.gr", nil, []int{701}, "")
	add("path", "/quiet", in("a.gr"), nil, "logonly")
	add("path", "/quiet/not", in("a.gr"), []int{402}, "block")
	add("host", "b.gr", nil, nil, "logonly")
	add("host", "b.gr", nil, []int{501}, "")
	for _, c := range []struct {
		host, path string
		want       map[int]string
	}{
		{"www.a.gr", "/", map[int]string{333: "challenge_v2", 402: "block", 701: ""}},
		{"a.gr", "/import/x", map[int]string{333: "logonly", 402: "block", 701: "challenge_click"}},
		{"a.gr", "/quiet", map[int]string{0: "logonly"}},
		{"a.gr", "/quiet/not", map[int]string{0: "logonly", 402: "block"}},
		{"b.gr", "/", map[int]string{0: "logonly", 501: ""}},
		{"c.gr", "/", nil},
	} {
		if all, got, crit := s.MatchWAFModes(c.host, c.path, "", 0); all || crit || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s%s: %v %v, want %v", c.host, c.path, all, got, c.want)
		}
	}
	// and only what is off is excluded
	if all, ids := s.MatchWAFRules("a.gr", "/"); all || !reflect.DeepEqual(ids, map[int]struct{}{701: {}}) {
		t.Errorf("excluded on a.gr: %v %v", all, ids)
	}
	if _, off := s.FirstWAFHostMatch("b.gr"); off {
		t.Error("a site where all rules only log is shown with its WAF off")
	}
	// the operator's add with another mode changes the entry; so does one without
	n := len(s.List())
	add("host", "b.gr", nil, nil, "")
	if _, off := s.FirstWAFHostMatch("b.gr"); !off || len(s.List()) != n {
		t.Errorf("not changed in place: %d entries, was %d", len(s.List()), n)
	}
	if s.AddEntry("host", "b.gr", nil, nil, excludeOpts{}) {
		t.Error("the same again is no change")
	}
	// the entry's age and end stay, unless the change brings an end of its own
	get := func() excludeEntry { e, _ := s.Get("host", "end.gr", nil, []int{402}); return e }
	s.AddEntry("host", "end.gr", nil, []int{402}, excludeOpts{ExpiresUnix: 4_000_000_000})
	was := get()
	add("host", "end.gr", nil, []int{402}, "logonly")
	if s.AddEntry("host", "end.gr", nil, []int{402}, excludeOpts{}) || get().Mode != "logonly" {
		t.Error("a plain add dropped the mode")
	}
	if e := get(); e.Mode != "logonly" || e.ExpiresUnix != was.ExpiresUnix || !e.CreatedAt.Equal(was.CreatedAt) {
		t.Errorf("changed to %+v, was %+v", e, was)
	}
	if s.AddEntry("host", "b.gr", nil, nil, excludeOpts{Mode: "logonly", Change: true, ExpiresUnix: 4_000_000_000}) {
		t.Error("an entry without an end got one with its new mode: at the end it would be gone")
	}
	if !s.AddEntry("host", "end.gr", nil, []int{402}, excludeOpts{ExpiresUnix: 4_100_000_000, Change: true}) || get().ExpiresUnix != 4_100_000_000 || get().Mode != "" {
		t.Errorf("a change with an end of its own: %+v", get())
	}
	if !s.RemoveWithRuleIDs("host", "a.gr", nil, []int{333}) {
		t.Error("a remove needs no mode")
	}
}

func TestSiteMode_Refused(t *testing.T) {
	s := newWAFExcludeStore("")
	for _, c := range []struct {
		ids []int
		opt excludeOpts
	}{
		{nil, excludeOpts{Mode: "block"}},
		{nil, excludeOpts{Mode: "challenge_v2"}},
		{[]int{402}, excludeOpts{Mode: "teapot"}},
		{[]int{402}, excludeOpts{Mode: "off"}},
		{[]int{499}, excludeOpts{Mode: "logonly"}},
		{[]int{402}, excludeOpts{Mode: "logonly", By: excludeByScoped}},
		{nil, excludeOpts{Mode: "logonly", KeepCritical: true}},
		{nil, excludeOpts{Mode: "logonly", CountryIn: []string{"GR"}}},
	} {
		if s.AddEntry("host", "a.gr", nil, c.ids, c.opt) {
			t.Errorf("taken: %v %+v", c.ids, c.opt)
		}
	}
	for _, r := range WAFRules() {
		if r.DefaultMode == "disabled" && s.AddEntry("host", "a.gr", nil, []int{r.ID}, excludeOpts{Mode: "block"}) {
			t.Errorf("rule %d is off in the file, and a site has it on", r.ID)
		}
	}
	if newExcludeStore("").AddEntry("host", "a.gr", nil, nil, excludeOpts{Mode: "logonly"}) {
		t.Error("the challenge's list took a mode")
	}
}

// An older cfm must not read an entry with a mode as an exclude: it would switch off
// a rule that somebody made stronger.
func TestSiteMode_OnDiskAndForTheEdge(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.json")
	s := newWAFExcludeStore(p)
	s.AddEntry("host", "a.gr", nil, []int{402}, excludeOpts{Mode: "block"})
	s.AddEntry("host", "a.gr", nil, nil, excludeOpts{Mode: "logonly"})
	s.AddEntry("path", "/x", nil, []int{402}, excludeOpts{Mode: "challenge_v2", CountryIn: []string{"GR"}})
	s.AddEntry("path", "/x", nil, []int{402}, excludeOpts{})
	b, _ := os.ReadFile(p)
	var raw []struct{ Type, Mode string }
	if err := json.Unmarshal(b, &raw); err != nil || len(raw) != 4 {
		t.Fatalf("%v %s", err, b)
	}
	for _, e := range raw {
		if _, _, ok := (&excludeStore{}).normalize(e.Type, "/x"); ok != (e.Mode == "") {
			t.Errorf("type %q: an older load would take it: %v", e.Type, ok)
		}
	}
	back := newWAFExcludeStore(p).List()
	if len(back) != 4 {
		t.Fatalf("reloaded %+v", back)
	}
	rows, left := edgeExcludesRows(back)
	for _, want := range []string{"e host logonly 0 0 0 0 0 a.gr\n", "e host block 0 1 0 0 0 a.gr\nr 402\n", "e path challenge_v2 0 1 0 1 0 /x\nr 402\nc GR\n", "e path rules 0 1 0 0 0 /x\nr 402\n", "end 4\n"} {
		if !strings.Contains(string(rows), want) {
			t.Errorf("no %q in\n%s", want, rows)
		}
	}
	if left != nil {
		t.Errorf("left out: %v", left)
	}
	for _, bad := range []string{
		`[{"type":"host","value":"a.gr","rule_ids":[402],"mode":"block"}]`,
		`[{"type":"mode-host","value":"a.gr","rule_ids":[402]}]`,
		`[{"type":"mode-host","value":"a.gr","rule_ids":[402],"mode":"teapot"}]`,
		`[{"type":"mode-host","value":"a.gr","mode":"block"}]`,
		`[{"type":"mode-host","value":"a.gr","rule_ids":[402],"mode":"logonly","by":"scoped"}]`,
		`[{"type":"mode-host","value":"a.gr","mode":"logonly","country_in":["GR"]}]`,
		`[{"type":"client-mode-host","value":"a.gr","rule_ids":[402],"mode":"logonly","country_in":["GR"]}]`,
	} {
		_ = os.WriteFile(p, []byte(bad), 0o600)
		if got := newWAFExcludeStore(p).List(); len(got) != 0 {
			t.Errorf("%s loaded as %+v", bad, got)
		}
	}
}

func TestSiteModeAPI(t *testing.T) {
	e := newTenantWAFEngine(t)
	const base = "/api/v1/waf/exclude/"
	call := func(h http.HandlerFunc, r *http.Request, code int) string {
		t.Helper()
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != code {
			t.Fatalf("%s: %d %s, want %d", r.URL, w.Code, w.Body, code)
		}
		return w.Body.String()
	}
	add := func(q string, code int) string {
		return call(e.handleWAFExcludeAdd, adminReq("POST", base+"add?"+q), code)
	}
	for _, q := range []string{
		"type=host&value=t1.gr&rule_ids=402&mode=logonly", // a mode in a plain type: an older daemon would have switched it off
		"type=mode-host&value=t1.gr&rule_ids=402",         // the type without a mode
		"type=mode-host&value=t1.gr&rule_ids=402&mode=off",
		"type=mode-host&value=t1.gr&rule_ids=402&mode=teapot",
		"type=mode-host&value=t1.gr&mode=block",
	} {
		add(q, 400)
	}
	if n := len(e.WAFExcludeList()); n != 0 {
		t.Fatalf("a refused add stored %d", n)
	}
	if b := add("type=mode-host&value=t1.gr&rule_ids=701&mode=monitor", 200); strings.Contains(b, "note") {
		t.Errorf("a note: %s", b)
	}
	if b := add("type=mode-host&value=t1.gr&rule_ids=701&mode=block", 200); !strings.Contains(b, "bans nobody") {
		t.Errorf("no note: %s", b)
	}
	if l := e.WAFExcludeList(); len(l) != 1 || l[0].Mode != "block" {
		t.Fatalf("%+v", l)
	}
	if b := add("type=mode-host&value=t1.gr&rule_ids=701&mode=logonly&ttl=24h", 400); !strings.Contains(b, "does not expire") {
		t.Errorf("why not: %s", b)
	}
	if b := add("type=host&value=t1.gr&rule_ids=701", 400); !strings.Contains(b, "block") {
		t.Errorf("a plain add over it: %s", b)
	}
	add("type=host&value=t1.gr&rule_ids=701&mode=off", 200)
	add("type=mode-host&value=t1.gr&rule_ids=701&mode=block", 200)
	add("type=mode-host&value=t1.gr&rule_ids=701&mode=block&change_only=1", 400) // (it has that mode)
	add("type=mode-host&value=t1.gr&rule_ids=701&mode=logonly&change_only=1", 200)
	add("type=mode-host&value=t1.gr&rule_ids=701&mode=block&change_only=1", 200)
	if b := add("type=mode-host&value=gone.gr&rule_ids=701&mode=logonly&change_only=1", 404); !strings.Contains(b, "no longer there") {
		t.Errorf("gone: %s", b)
	}
	if !e.wafExcludes.AddEntry("host", "own.gr", map[string]struct{}{"own.gr": {}}, []int{402}, excludeOpts{By: excludeByScoped, ExpiresUnix: 4_000_000_000}) {
		t.Fatal("a site owner's exclude")
	}
	if b := add("type=mode-host&value=own.gr&rule_ids=402&mode=logonly&scope_hosts=own.gr", 400); !strings.Contains(b, "owner") {
		t.Errorf("over a site owner's: %s", b)
	}
	e.wafExcludes.RemoveWithRuleIDs("host", "own.gr", map[string]struct{}{"own.gr": {}}, []int{402})
	// a site's owner neither writes, sees nor takes it back
	for _, q := range []string{"type=mode-host&value=t1.gr&rule_ids=701&mode=logonly&ttl=24h", "type=host&value=t1.gr&rule_ids=701&mode=logonly&ttl=24h", "type=mode-host&value=t1.gr"} {
		call(e.handleWAFExcludeAdd, scopedReq("POST", base+"add?"+q, "t1.gr"), 403)
		call(e.handleWAFExcludeRemove, scopedReq("POST", base+"remove?"+q, "t1.gr"), 403)
	}
	if b := call(e.handleWAFExcludeList, scopedReq("GET", base+"list", "t1.gr"), 200); strings.Contains(b, "701") {
		t.Errorf("a scoped list shows it: %s", b)
	}
	add("type=mode-host&value=t1.gr&rule_ids=402&mode=block&scope_hosts=t1.gr", 200)
	call(e.handleWAFExcludeRemove, scopedReq("POST", base+"remove?type=host&value=t1.gr&rule_ids=402", "t1.gr"), 403)
	if b := call(e.handleWAFExcludeAdd, scopedReq("POST", base+"add?type=host&value=t1.gr&rule_ids=402&ttl=24h", "t1.gr"), 403); strings.Contains(b, "block") {
		t.Errorf("a site's owner is told the mode: %s", b)
	}
	if l := e.WAFExcludeList(); len(l) != 2 {
		t.Fatalf("%+v", l)
	}
	call(e.handleWAFExcludeRemove, adminReq("POST", base+"remove?type=mode-host&value=t1.gr&rule_ids=701"), 200)
	call(e.handleWAFExcludeRemove, adminReq("POST", base+"remove?type=host&value=t1.gr&rule_ids=402&scope_hosts=t1.gr"), 200)
}

func TestSiteModeCLI(t *testing.T) {
	var got []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path+"?"+r.URL.Query().Encode())
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer ts.Close()
	run := func(a ...string) error { return runGenericExclude(ts.URL, "waf", "exclude", a) }
	for _, a := range [][]string{
		{"add", "a.gr", "--rule", "701", "--mode", "challenge"},
		{"add", "/x", "--type=path", "--mode=logonly"},
		{"add", "a.gr", "--rule", "701", "--country", "GR", "--mode", "block"},
		{"add", "a.gr", "--rule", "701", "--mode", "off"},
		{"remove", "a.gr", "--rule", "701", "--mode", "block"},
	} {
		if err := run(a...); err != nil {
			t.Fatalf("%v: %v", a, err)
		}
	}
	const p = "/api/v1/waf/exclude/"
	want := []string{
		p + "add?mode=challenge_v2&rule_ids=701&type=mode-host&value=a.gr",
		p + "add?mode=logonly&type=mode-path&value=%2Fx",
		p + "add?country_in=GR&mode=block&rule_ids=701&type=mode-client-host&value=a.gr",
		p + "add?mode=off&rule_ids=701&type=host&value=a.gr",
		p + "remove?rule_ids=701&type=host&value=a.gr",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("asked %q", got)
	}
	for _, a := range [][]string{{"add", "a.gr", "--mode", "teapot"}, {"add", "a.gr", "--mode="}, {"add", "a.gr", "--mode"}} {
		if err := run(a...); err == nil {
			t.Errorf("taken: %v", a)
		}
	}
	if err := runGenericExclude(ts.URL, "challenge", "exclude", []string{"add", "a.gr", "--mode", "logonly"}); err == nil || len(got) != len(want) {
		t.Errorf("challenge took --mode: %v", err)
	}
}

// What the edge says of a hit goes to the log and the history; a block that is only the
// site's keeps no decision on the address and reaches no ban.
func TestSiteMode_AHit(t *testing.T) {
	for _, c := range []struct {
		action, modes string
		want          []string
		own           bool
	}{
		// a challenge set for one site must not be every site's
		{"challenge_v2", `["701:none"]`, []string{"701:none"}, true},
		{"challenge_v2", `["701:logonly"]`, []string{"701:logonly"}, true},
		{"challenge_click", `["701:challenge_v2"]`, []string{"701:challenge_v2"}, true},
		{"challenge_v2", `["701:block"]`, []string{"701:block"}, true},
		{"challenge_v2", `["701:challenge_v2"]`, []string{"701:challenge_v2"}, false},
		{"challenge_v2", `["701:challenge"]`, []string{"701:challenge"}, false},
		{"challenge_v2", `[]`, nil, false},
		{"block", `["701:challenge_v2","402:block"]`, []string{"701:challenge_v2", "402:block"}, true},
		{"block", `["701:none"]`, []string{"701:none"}, true},
		{"block", `["701:block"]`, []string{"701:block"}, false},
		{"block", `["402:logonly"]`, []string{"402:logonly"}, false}, // another rule's
		{"logonly", `["701:block"]`, []string{"701:block"}, true},
		{"block", `["701:teapot","x",7,"0701:none"," 701:none"]`, nil, false},
		{"block", `"701:none"`, nil, false}, // no list: the push still counts
		{"block", `null`, nil, false},
	} {
		b := NewNginxBridge("/tmp/cfm-test-sitemode.sock", "tok", time.Minute, time.Minute)
		var got []string
		called := false
		b.SetTriggerHook(func(_, _, _ string, _ time.Duration, _, _, _ string, _ int, _, _, _, _ string, _ []int, _ string, modes []string) {
			called, got = true, modes
		})
		code := postIPPush(t, b, fmt.Sprintf(`{"ip":"203.0.113.72","action":%q,"host":"a.gr","uri":"/","reason":"WAF_SSRF:X","waf_rule_id":701,"ttl_sec":60,"site_modes":%s}`, c.action, c.modes))
		if code != http.StatusOK || !called || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s: %d, hook %v got %q", c.action, c.modes, code, called, got)
		}
		b.mu.Lock()
		_, kept := b.ipState["203.0.113.72"]
		b.mu.Unlock()
		if want := c.action != "logonly" && !c.own; kept != want {
			t.Errorf("%s %s: a decision on the address: %v", c.action, c.modes, kept)
		}
		if o := siteModeOwn(c.action, 701, got); o != c.own {
			t.Errorf("%s %s: only the site's: %v", c.action, c.modes, o)
		}
		// a challenge is still asked as one, and its solve says what challenged it
		if src := strings.Join(b.challengeSources("", "203.0.113.72", "a.gr", "GR", 1), ","); strings.HasPrefix(c.action, "challenge") != (src == "waf:701") {
			t.Errorf("%s %s: src=%s", c.action, c.modes, src)
		}
		siteModeNotes.delete(challengeV2MarkKey("203.0.113.72", "a.gr"))
	}

	e := newTenantWAFEngine(t)
	var evs []WAFHitEvent
	on := true
	SubscribeWAFHitEvents(func(ev WAFHitEvent) {
		if on {
			evs = append(evs, ev)
		}
	})
	defer func() { on = false }()
	for _, m := range [][]string{{"701:challenge_v2"}, {"701:block"}, nil} {
		e.RecordWAFTrigger("203.0.113.73", "a.gr", "/", "get", "block", "WAF_SSRF:X", time.Minute, 0, "", "", "", 701, "", "", "", "", nil, "", m)
	}
	if len(evs) != 3 || !evs[0].SiteOnly || evs[1].SiteOnly || evs[2].SiteOnly {
		t.Errorf("events %+v", evs)
	}
}

func TestSiteMode_VhostRow(t *testing.T) {
	e := newTenantWAFEngine(t)
	e.wafExcludes.AddEntry("host", "logs.gr", nil, nil, excludeOpts{Mode: "logonly"})
	e.wafExcludes.AddEntry("path", "/x", nil, nil, excludeOpts{Mode: "logonly"})
	for _, c := range []struct {
		r    *http.Request
		want bool
	}{
		{adminReq("GET", "/api/v1/webdet/vhosts"), true},
		{scopedReq("GET", "/api/v1/webdet/vhosts", "logs.gr"), false},
	} {
		w := httptest.NewRecorder()
		e.handleWebdetVhosts(w, c.r)
		if b := w.Body.String(); strings.Contains(b, "waf_only_logs") != c.want || strings.Contains(b, `"waf_enabled":false`) {
			t.Errorf("want %v: %s", c.want, b)
		}
	}
	if row := e.vhostControlRow(e.vhostControlInputs(), "other.gr"); row.WAFOnlyLogs {
		t.Error("a path's entry is not the host's")
	}
}

// An entry of before 2026-12-30 may name every site of an account. It stays as it is, next
// to one for its host alone, and is changed where it is.
func TestSiteMode_AnOlderEntrysScope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ex.json")
	old := `[{"type":"host","value":"a.gr","scope_hosts":["a.gr","b.gr"],"rule_ids":[402],"created_at":"2026-12-01T10:00:00Z"},
		{"type":"host","value":"a.gr","scope_hosts":["a.gr"],"rule_ids":[402],"by":"scoped","expires_unix":4000000000,"created_at":"2026-12-05T10:00:00Z"}]`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	both, one := map[string]struct{}{"a.gr": {}, "b.gr": {}}, map[string]struct{}{"a.gr": {}}
	s := newWAFExcludeStore(path)
	if n := len(s.List()); n != 2 {
		t.Fatalf("%d entries, both are loaded", n)
	}
	for _, e := range s.List() {
		if !s.there(e) {
			t.Errorf("listed, so it is there: %+v", e)
		}
	}
	if !s.AddEntry("host", "a.gr", both, []int{402}, excludeOpts{Mode: "logonly", Change: true}) {
		t.Fatal("the operator's own entry takes a mode")
	}
	wide, ok := s.Get("host", "a.gr", both, []int{402})
	if !ok || wide.Mode != "logonly" || len(wide.ScopeHosts) != 2 || wide.CreatedAt.Day() != 1 {
		t.Errorf("changed where it is: %+v", wide)
	}
	if owners, ok := s.Get("host", "a.gr", one, []int{402}); !ok || owners.By != excludeByScoped || owners.Mode != "" || len(s.List()) != 2 {
		t.Errorf("the site owner's stays: %+v", s.List())
	}
	// a plain add does not go around the mode, and a renewal finds an entry that was stored narrower
	if s.AddEntry("host", "a.gr", both, []int{402}, excludeOpts{}) {
		t.Error("a plain exclude over a mode")
	}
	if !s.AddEntry("host", "c.gr", map[string]struct{}{"c.gr": {}, "d.gr": {}}, []int{402}, excludeOpts{By: excludeByScoped, ExpiresUnix: 4000000000}) {
		t.Fatal("add")
	}
	if _, ok := s.Get("host", "c.gr", map[string]struct{}{"c.gr": {}, "d.gr": {}}, []int{402}); !ok {
		t.Error("the owner's own entry, asked for with the scope of the token")
	}
	if again := newWAFExcludeStore(path); len(again.List()) != 3 {
		t.Errorf("saved: %+v", again.List())
	}
}
