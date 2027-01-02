package edgenative

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
)

func TestGeoOn(t *testing.T) {
	for conf, want := range map[string]bool{
		"":                            false,
		"cfm_geo_table /x;\n":         true,
		"  cfm_geo_table\t/x;":        true,
		"a b; cfm_geo_table /x;":      true,
		"# cfm_geo_table /x;\n":       false,
		"a b; # cfm_geo_table /x;\n":  false,
		"log cfm_geo_table;\n":        false,
		"cfm_geo_tables /x;\n":        false,
		"# note\ncfm_geo_table /x;\n": true,
	} {
		if GeoOn([]byte(conf)) != want {
			t.Errorf("%q: want %v", conf, want)
		}
	}
}

func TestGeoNative(t *testing.T) {
	for conf, want := range map[string]bool{
		"":                                     false,
		GeoNativeLine:                          true,
		"a b; # note\n" + GeoNativeLine + "\n": true,
		"map 1 $cfm_geo_native {\n  default \"on\"; # x\n}\n":      true,
		"# " + GeoNativeLine + "\n":                                false,
		"map 1 $cfm_geo_native { default off; }":                   false,
		"map 1 $cfm_geo_native_x { default on; }":                  false,
		GeoNativeLine + "\nmap 1 $cfm_geo_alone { default on; }\n": true, // an older drop-in
		"map 1 $cfm_geo_native {\n# default on;\n}\n":              false,
	} {
		if GeoNative([]byte(conf)) != want {
			t.Errorf("%q: want %v", conf, want)
		}
	}
}

func TestASNShadow(t *testing.T) {
	var s ASNShadow
	own := func(ip string) (uint, string, uint64) {
		switch ip {
		case "192.0.2.1":
			return 6799, "OTE", 100
		case "2001:db8::1":
			return 0, "", 100
		}
		return 0, "", 0 // no database
	}
	for _, x := range []struct{ ip, asn, asnb string }{
		{"192.0.2.1", "", ""},          // off, or an older edge: not counted
		{"192.0.2.1", "6799", ""},      // no build: the same
		{"192.0.2.1", "6799", "100"},   // agree
		{"192.0.2.1", "6799", "99"},    // another version
		{"192.0.2.1", "", "0"},         // on, not reported
		{"192.0.2.1", "x", "100"},      // unreadable
		{"192.0.2.9", "6799", "100"},   // the daemon has no database
		{"2001:db8::1", "0", "100"},    // no record on both sides
		{"2001:db8::1", "3329", "100"}, // differ
	} {
		s.See(x.ip, x.asn, x.asnb, own)
	}
	got := s.Read()
	if got.V4 != (Counts{Agree: 1, OtherVersion: 1, NotReported: 2, Failed: 1}) || got.V6 != (Counts{Agree: 1, AgreeNone: 1, Differ: 1}) || got.Since == 0 || got.Differ() != 1 {
		t.Errorf("%+v", got)
	}
	if d := s.See("2001:db8::1", "3329", "100", own); d != "" {
		t.Errorf("a second line within 30 s: %q", d)
	}
	var fresh ASNShadow
	if d := fresh.See("2001:db8::1", "3329", "100", own); d != "daemon=0 native=3329 build=100" {
		t.Errorf("the first difference: %q", d)
	}
	if fresh.See("192.0.2.1", "", "", own); (&ASNShadow{}).Read() != (Compared{}) {
		t.Error("nothing seen is not nothing")
	}
}

func TestFetch(t *testing.T) {
	SetToken("tok")
	t.Cleanup(func() { SetToken("") })
	reply := func(w http.ResponseWriter) {}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cfm-admin/native-stats" || r.Header.Get("X-CFM-Token") != "tok" {
			t.Errorf("asked %s with token %q", r.URL.Path, r.Header.Get("X-CFM-Token"))
		}
		reply(w)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	native := func(code int, body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("X-CFM-Native", "1")
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}

	reply = native(200, `{"ts":1,"native":{"v":1,"geo":{"state":"shadow","reader_slot":true,"table":{"gen":3,"country":{"from":"MaxMind","build":5},"asn":{"from":"absent","build":0}},"trouble":null}},"geo_decides":{"by":"native","native":32,"none":3,"none_at":8},"tables_seen":{"native":true,"ban":{"yes":4}}}`)
	st, err := Fetch(context.Background(), port)
	if err != nil || st.Native.Geo.Table.Gen != 3 || st.Native.Geo.Table.Country.Build != 5 || st.Native.Geo.Trouble != nil ||
		*st.Decides != (Decides{By: "native", Native: 32, None: 3, NoneAt: 8}) || !*st.TablesSeen.Native || st.TablesSeen.Ban.Yes != 4 {
		t.Errorf("%+v %v", st, err)
	}
	reply = native(200, `{"ts":1,"not_reported":"no such function"}`)
	if st, err = Fetch(context.Background(), port); err != nil || st.Native != nil || st.NotReported == "" {
		t.Errorf("not reported: %+v %v", st, err)
	}
	// an older cfm-edge under this config: its cfm_stats gives the other page. Nothing of it may read as "none" or 0
	reply = native(200, `{"v":1,"now":1,"since":1,"conn":{"active":1},"workers":[],"doing":null,"flow":{"static":true},"ask":{"state":"on"},"zones":[]}`)
	if _, err = Fetch(context.Background(), port); !errors.Is(err, ErrOldBinary) {
		t.Errorf("an older cfm-edge: %v", err)
	}
	reply = native(403, `{"error":"forbidden"}`)
	if _, err = Fetch(context.Background(), port); err == nil || errors.Is(err, ErrOldEdge) {
		t.Errorf("403: %v", err)
	}
	// an older config proxies /cfm-admin/ to the daemon's own pages
	for _, code := range []int{200, 302, 401, 404} {
		reply = func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(code)
		}
		if _, err = Fetch(context.Background(), port); !errors.Is(err, ErrOldEdge) {
			t.Errorf("an older edge's %d: %v", code, err)
		}
	}
}

// Answers in a row that could not be compared are counted until one is.
func TestASNShadowUnsure(t *testing.T) {
	var s ASNShadow
	own := func(build uint64) func(string) (uint, string, uint64) {
		return func(string) (uint, string, uint64) { return 6799, "", build }
	}
	s.See("192.0.2.1", "6799", "5", own(5))
	if r := s.Read(); r.Unsure != 0 || r.UnsureSince != 0 {
		t.Fatalf("compared: %+v", r)
	}
	s.See("192.0.2.1", "6799", "5", own(6)) // the daemon has another database
	s.See("192.0.2.1", "6799", "5", own(0)) // the daemon has none
	s.See("192.0.2.1", "", "5", own(5))     // the edge has no answer
	if r := s.Read(); r.Unsure != 2 || r.UnsureSince == 0 || r.UnsureLast < r.UnsureSince {
		t.Fatalf("not compared: %+v", r)
	}
	s.See("192.0.2.1", "1", "5", own(5)) // differs, so compared
	if r := s.Read(); r.Unsure != 0 {
		t.Fatalf("compared again: %+v", r)
	}
}

// As the edge's Lua writes it: cjson makes {} of an empty list. All of Stats hangs on it.
func TestStatsWithAnEmptyList(t *testing.T) {
	for in, want := range map[string]int{`{}`: 0, `[]`: 0, ` {} `: 0, `null`: 0, `["a","b"]`: 2} {
		var st Stats
		err := json.Unmarshal([]byte(`{"native":{"waf_settings":{"enabled":true,"own":1,"refused":`+in+`},"flow":{"front":true}}}`), &st)
		if err != nil || st.Native == nil || st.Native.Flow == nil || !st.Native.Flow.Front || st.Native.WAFSettings.Own != 1 || len(st.Native.WAFSettings.Refused) != want {
			t.Errorf("%s: %v %+v", in, err, st.Native)
		}
	}
	var st Stats
	if err := json.Unmarshal([]byte(`{"native":{"waf_settings":{"refused":{"a":1}}}}`), &st); err == nil {
		t.Error("that is no list")
	}
}
