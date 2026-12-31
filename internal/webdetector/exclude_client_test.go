package webdetector

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
)

func clientOpt(cc []string, asn []uint32) excludeOpts { return excludeOpts{CountryIn: cc, ASNIn: asn} }

// The fixture the edge runs too (cfm-edge's modules/cfm_waf/tests/excludes.rs).
func TestWAFExcludeClient_EdgeParity(t *testing.T) {
	f, err := os.Open("../../scripts/tests/fixtures/waf_exclude_client.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	for sc := bufio.NewScanner(f); sc.Scan(); {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fs := strings.Fields(line)
		if len(fs) != 5 {
			t.Fatalf("bad line %q", line)
		}
		var opt excludeOpts
		if fs[0] != "-" {
			opt.CountryIn = strings.Split(fs[0], ",")
		}
		if fs[1] != "-" {
			for _, a := range strings.Split(fs[1], ",") {
				v, _ := strconv.ParseUint(a, 10, 32)
				opt.ASNIn = append(opt.ASNIn, uint32(v))
			}
		}
		country, asn := strings.Trim(fs[2], "-"), uint64(0)
		if fs[3] != "-" {
			asn, _ = strconv.ParseUint(fs[3], 10, 32)
		}
		s := newExcludeStore(filepath.Join(t.TempDir(), "x.json"))
		if !s.AddEntry("path", "/x", nil, []int{402}, opt) {
			t.Fatalf("add %q", line)
		}
		_, ids, _ := s.MatchWAFClient("shop.gr", "/x", country, uint32(asn))
		if _, got := ids[402]; got != (fs[4] == "1") {
			t.Errorf("%q: got %v", line, got)
		}
		n++
	}
	if n < 20 {
		t.Fatalf("read %d cases", n)
	}
}

func TestClientExclude_WhatIsRefused(t *testing.T) {
	s := newExcludeStore(filepath.Join(t.TempDir(), "x.json"))
	gr := clientOpt([]string{"gr"}, nil)
	for _, c := range []struct {
		typ, value string
		rules      []int
		opt        excludeOpts
	}{
		{"host", "shop.gr", nil, gr},             // the whole WAF
		{"host", "shop.gr", []int{10033}, gr},    // WAF_CVE
		{"host", "shop.gr", []int{402, 413}, gr}, // WAF_WEBSHELL among others
		{"host", "shop.gr", []int{402, 999}, gr}, // no such rule (a range)
		{"host", "*", []int{402}, gr},            // every host
		{"host", "gr", []int{402}, gr},           // a public suffix
		{"host", "*.com.gr", []int{402}, gr},     //
		{"path", "/", []int{402}, gr},            // every path
		{"path", "/*", []int{402}, gr},           //
		{"host", "shop.gr", []int{402}, clientOpt([]string{"GRE"}, nil)},
		{"host", "shop.gr", []int{402}, clientOpt([]string{"1;"}, nil)},
		{"host", "shop.gr", []int{402}, clientOpt(nil, []uint32{0})},
	} {
		if s.AddEntry(c.typ, c.value, nil, c.rules, c.opt) {
			t.Errorf("accepted %+v", c)
		}
	}
	if len(s.List()) != 0 {
		t.Fatalf("stored: %+v", s.List())
	}
	for _, v := range []string{"shop.gr", "*.shop.gr"} {
		if !s.AddEntry("host", v, nil, []int{402}, gr) {
			t.Errorf("refused %s", v)
		}
	}
}

// An older cfm that reads the file must not apply the entry to every client.
func TestClientExclude_OnDisk(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.json")
	s := newExcludeStore(p)
	s.AddEntry("path", "/x", nil, []int{402}, clientOpt([]string{"gr", "CY"}, []uint32{6799}))
	s.AddWithRuleIDs("path", "/x", nil, []int{402})
	s.AddWithRuleIDs("path", "/y", nil, []int{402})
	b, _ := os.ReadFile(p)
	var raw []struct {
		Type      string   `json:"type"`
		CountryIn []string `json:"country_in"`
	}
	if err := json.Unmarshal(b, &raw); err != nil || len(raw) != 3 {
		t.Fatalf("%v %s", err, b)
	}
	for _, e := range raw {
		if plain := e.Type == "path"; plain == (len(e.CountryIn) > 0) {
			t.Errorf("stored as %+v", e)
		}
		if _, _, ok := (&excludeStore{}).normalize(e.Type, "/x"); ok != (e.Type == "path") {
			t.Errorf("type %q: an older load would take it: %v", e.Type, ok)
		}
	}
	back := newExcludeStore(p)
	if got, want := len(back.List()), 3; got != want {
		t.Fatalf("reloaded %d", got)
	}
	if e := back.List()[0]; e.Type != "path" {
		t.Errorf("reloaded type %q", e.Type)
	}
	// the entry on everyone goes, the one for some clients stays, and the reverse
	if !back.RemoveWithRuleIDs("path", "/x", nil, []int{402}) || len(back.List()) != 2 {
		t.Fatal("remove of the plain entry")
	}
	if back.RemoveWithRuleIDs("path", "/x", nil, []int{402}) {
		t.Fatal("a remove without clients took the entry for some")
	}
	if !back.RemoveEntry("path", "/x", nil, []int{402}, []string{"GR", "CY"}, []uint32{6799}) || len(back.List()) != 1 {
		t.Fatal("remove of the entry for some clients")
	}

	// a file edited by hand: nothing unreadable is applied to everyone
	for _, bad := range []string{
		`[{"type":"path","value":"/x","rule_ids":[402],"country_in":["GR"]}]`,
		`[{"type":"client-path","value":"/x","rule_ids":[402]}]`,
		`[{"type":"client-path","value":"/x","country_in":["GR"]}]`,
		`[{"type":"client-path","value":"/x","rule_ids":[10033],"country_in":["GR"]}]`,
		`[{"type":"client-path","value":"/x","rule_ids":[422,611],"country_in":["GR"]}]`, // both removed: not the whole WAF
		`[{"type":"client-host","value":" *.COM.GR","rule_ids":[402],"country_in":["GR"]}]`,
		`[{"type":"client-path","value":"/x","rule_ids":[402],"country_in":["GR"],"scope_hosts":["t.gr"],"by":"scoped"}]`,
	} {
		_ = os.WriteFile(p, []byte(bad), 0o600)
		if got := newExcludeStore(p).List(); len(got) != 0 {
			t.Errorf("%s loaded as %+v", bad, got)
		}
	}
	// a removed rule (611) does not take the entry's other rules with it
	_ = os.WriteFile(p, []byte(`[{"type":"client-path","value":"/x","rule_ids":[611,701],"country_in":["GR"]}]`), 0o600)
	if got := newExcludeStore(p).List(); len(got) != 1 || !reflect.DeepEqual(got[0].RuleIDs, []int{701}) {
		t.Errorf("611 and 701 loaded as %+v", got)
	}
	// one entry nobody can read does not take the others with it
	_ = os.WriteFile(p, []byte(`[{"type":"client-path","value":"/x","rule_ids":[402],"asn_in":["AS6799"]},{"type":"path","value":"/keep"}]`), 0o600)
	if got := newExcludeStore(p).List(); len(got) != 1 || got[0].Value != "/keep" {
		t.Errorf("loaded %+v", got)
	}
}

// A tenant's remove never takes the operator's entry for some clients.
func TestClientExclude_TenantCannotRemoveIt(t *testing.T) {
	s := newExcludeStore(filepath.Join(t.TempDir(), "x.json"))
	scope := map[string]struct{}{"shop.gr": {}}
	if !s.AddEntry("host", "shop.gr", scope, []int{402}, clientOpt([]string{"GR"}, nil)) {
		t.Fatal("add")
	}
	if s.RemoveWithRuleIDs("host", "shop.gr", map[string]struct{}{"shop.gr": {}, "b.gr": {}}, []int{402}) {
		t.Fatal("removed")
	}
	if got := filterExcludeListForScope(s.List(), scope); len(got) != 0 {
		t.Fatalf("listed to the tenant: %+v", got)
	}
}

func TestClientExclude_BridgeGivesItOnlyToAnEdgeThatKnows(t *testing.T) {
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.ListWAFExcludes = func() []excludeEntry {
		return []excludeEntry{
			{Type: "path", Value: "/a", RuleIDs: []int{402}},
			{Type: "path", Value: "/b", RuleIDs: []int{402}, CountryIn: []string{"GR"}, ASNIn: []uint32{6799}},
		}
	}
	for url, want := range map[string]int{"/nginx/waf/excludes": 1, "/nginx/waf/excludes?client=1": 2} {
		req := httptest.NewRequest(http.MethodGet, url, nil)
		req.Header.Set("X-CFM-Token", "tok")
		w := httptest.NewRecorder()
		b.handleWAFExcludes(w, req)
		var got struct {
			Entries []excludeEntry `json:"entries"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Entries) != want {
			t.Errorf("%s: %v %s", url, err, w.Body)
		}
	}
}

func TestClientExcludeAPI(t *testing.T) {
	old := edgeGeoDropIn
	edgeGeoDropIn = filepath.Join(t.TempDir(), "cfm-geo.conf")
	defer func() { edgeGeoDropIn = old }()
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
	admin := func(op, q string) *http.Request { return adminReq("POST", base+op+"?"+q) }

	for _, q := range []string{
		"type=host&value=t1.gr&country_in=GR",              // the whole WAF
		"type=host&value=t1.gr&rule_ids=4xx&country_in=GR", // ids nobody knows
		"type=host&value=t1.gr&rule_ids=10033&asn_in=6799", // WAF_CVE
		"type=host&value=t1.gr&rule_ids=402&country_in=",   // asked, and empty
		"type=host&value=t1.gr&rule_ids=402&asn_in=ASx",    //
		"type=client-host&value=t1.gr&rule_ids=402",        // the type without a list
		"type=path&value=/&rule_ids=402&asn_in=6799",       //
	} {
		call(e.handleWAFExcludeAdd, admin("add", q), 400)
	}
	if n := len(e.WAFExcludeList()); n != 0 {
		t.Fatalf("a refused add stored %d", n)
	}
	const q = "type=host&value=t1.gr&rule_ids=402&country_in=gr&asn_in=AS6799"
	if b := call(e.handleWAFExcludeAdd, admin("add", q), 200); !strings.Contains(b, "geo native on") {
		t.Errorf("no note: %s", b)
	}
	if clientExcludeNote(1) == "" || clientExcludeNote(0) != "" {
		t.Error("the note is for an exclude with a country or an ASN, and only that")
	}
	// a scoped token: neither writes, removes nor sees it
	call(e.handleWAFExcludeAdd, scopedReq("POST", base+"add?"+q+"&ttl=24h", "t1.gr"), 403)
	call(e.handleWAFExcludeRemove, scopedReq("POST", base+"remove?"+q, "t1.gr"), 403)
	call(e.handleWAFExcludeAdd, scopedReq("POST", base+"add?type=client-host&value=t1.gr&rule_ids=402&ttl=24h", "t1.gr"), 403)
	if b := call(e.handleWAFExcludeList, scopedReq("GET", base+"list", "t1.gr"), 200); strings.Contains(b, "6799") {
		t.Errorf("a scoped list shows it: %s", b)
	}
	if b := call(e.handleWAFExcludeList, adminReq("GET", base+"list"), 200); !strings.Contains(b, `"country_in":["GR"]`) || !strings.Contains(b, `"asn_in":[6799]`) {
		t.Errorf("admin list: %s", b)
	}
	// without the lists the remove means another entry
	w := httptest.NewRecorder()
	e.handleWAFExcludeRemove(w, admin("remove", "type=host&value=t1.gr&rule_ids=402"))
	if w.Code == 200 || len(e.WAFExcludeList()) != 1 {
		t.Fatalf("remove without the lists: %d", w.Code)
	}
	call(e.handleWAFExcludeRemove, admin("remove", "type=client-host&value=t1.gr&rule_ids=402&country_in=GR&asn_in=6799"), 200)
	if err := os.WriteFile(edgeGeoDropIn, []byte(edgenative.GeoNativeLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := clientExcludeNote(1); n != "" {
		t.Errorf("the table decides here, still a note: %q", n)
	}
}

// The CLI sends the type an older daemon refuses.
func TestClientExcludeCLI(t *testing.T) {
	var got []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path+"?"+r.URL.Query().Encode())
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer ts.Close()
	if err := runGenericExclude(ts.URL, "waf", "exclude", []string{"add", "/x/", "--type", "path", "--rule", "402", "--country", "GR", "--country=CY", "--asn", "AS6799"}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "/api/v1/waf/exclude/add?asn_in=AS6799&country_in=GR%2CCY&rule_ids=402&type=client-path&value=%2Fx%2F" {
		t.Fatalf("%q", got)
	}
	if err := runGenericExclude(ts.URL, "challenge", "exclude", []string{"add", "a.gr", "--country", "GR"}); err == nil || len(got) != 1 {
		t.Fatalf("challenge took --country: %v", err)
	}
	if _, _, ok := (&excludeStore{}).normalize("client-path", "/x/"); ok {
		t.Fatal("an older daemon would take the type")
	}
}
