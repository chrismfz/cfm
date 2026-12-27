package edgewaf

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const file = `{"version":1,"engine_min":1,"window":32768,"rules":[
 {"id":416,"engine_min":1},{"id":10044},{"id":402,"engine_min":2,"legs":[]}]}`

func parsed(t *testing.T) Rules {
	t.Helper()
	r, err := Parse([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func line(r Rules, engine, rest string) string {
	return "nginx: [warn] 1#1: ngx_cfm: cfm_waf_rules /usr/share/cfm/configs/cfm-waf.rules: engine=" + engine +
		" sha256=" + r.SHA256 + " set=" + r.Set() + " window=32768 " + rest + "\nnginx: configuration file test is successful\n"
}

func TestParse(t *testing.T) {
	r := parsed(t)
	if len(r.SHA256) != 64 || r.Set() != r.SHA256[:12] {
		t.Errorf("sha %q set %q", r.SHA256, r.Set())
	}
	must, newer := r.For(1)
	if IDs(must) != "416,10044" || IDs(newer) != "402" {
		t.Errorf("engine 1: must %v newer %v", must, newer)
	}
	if must, newer = r.For(2); IDs(must) != "416,10044,402" || len(newer) != 0 {
		t.Errorf("engine 2: must %v newer %v", must, newer)
	}
	// a file for a newer engine: that engine loads nothing of it
	f, err := Parse([]byte(`{"engine_min":2,"rules":[{"id":1}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if must, newer = f.For(1); len(must) != 0 || IDs(newer) != "1" {
		t.Errorf("file engine_min: must %v newer %v", must, newer)
	}
	for _, bad := range []string{"", "x", "[]", `{"rules":[{}]}`, `{"rules":[{"id":"416"}]}`, `{"rules":[{"id":1,"engine_min":"2"}]}`, `{"rules":[{"id":416},{"id":416}]}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestLoadProblem(t *testing.T) {
	r := parsed(t)
	other, _ := Parse([]byte(`{"rules":[{"id":416}]}`))
	for _, c := range []struct {
		name, out, want, newer string
	}{
		{"engine 2, all", line(r, "2", "loaded=3"), "", ""},
		// engine 1 names the wrong reason: the file decides, not the text
		{"engine 1, 402 left out", line(r, "1", "loaded=2 not_loaded=402:rule%3A%20unknown%20field%20legs"), "", "402"},
		{"engine 1, line cut before 402's reason", line(r, "1", "loaded=2 not_loaded=402:ru..."), "", "402"},
		{"engine 1, line cut after loaded=", line(r, "1", "loaded=2 not_loa"), "", "402"},
		{"engine 1, another rule out too", line(r, "1", "loaded=1 not_loaded=402:x,416:where.t%20args"), "left rules out: not_loaded=416:where.t%20args", "402"},
		// cut before 416 is named: the count says it
		{"engine 1, 416 out, cut", line(r, "1", "loaded=1 not_loaded=402:x"), "engine 1 loaded 1 rules, and 2 of the file's are for it", "402"},
		{"engine 2, 402 out", line(r, "2", "loaded=2 not_loaded=402:engine_min%203"), "left rules out: not_loaded=402", ""},
		{"a rule without an id", line(r, "2", "loaded=3 not_loaded=#3:no%20id"), "left rules out: not_loaded=#3", ""},
		{"an id that only starts alike", line(r, "1", "loaded=2 not_loaded=4160:x"), "", "402"},
		{"engine 1, an id cut short", line(r, "1", "loaded=2 not_loaded=402:x,416"), "", "402"},
		{"error", line(r, "1", "loaded=0 error=not%20JSON"), "loaded no rule: error=not%20JSON", ""},
		{"no count", line(r, "1", ""), "no loaded= count", ""},
		{"another file", line(other, "1", "loaded=2"), "read another rules file", ""},
		{"no line", "nginx: configuration file test is successful\n", "no cfm_waf_rules load line", ""},
		{"the last line counts", line(r, "2", "loaded=1") + line(r, "2", "loaded=3"), "", ""},
	} {
		got, newer := r.LoadProblem([]byte(c.out))
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) || IDs(newer) != c.newer {
			t.Errorf("%s: %q newer %v, want %q newer %s", c.name, got, newer, c.want, c.newer)
		}
	}
	// nothing for this engine: `on` would switch nothing on
	only2, _ := Parse([]byte(`{"rules":[{"id":402,"engine_min":2}]}`))
	if got, _ := only2.LoadProblem([]byte(line(only2, "1", "loaded=0 not_loaded=402:x"))); !strings.Contains(got, "loaded no rule") {
		t.Errorf("no rule for the engine: %q", got)
	}
}

func TestDirectivePath(t *testing.T) {
	for _, c := range []struct{ conf, want string }{
		{"cfm_waf_rules /a/b.rules;\n", "/a/b.rules"},
		{"# cfm_waf_rules /no;\ncfm_waf_rules\n  \"/a b\";", "/a b"},
		{"cfm_waf_rules /a /b;", "unread"},
		{"cfm_waf_rules /a", "unread"},
		{"include other.conf;", "unread"},
		{"# include other.conf;\n", ""},
		{"# x\n  cfm_waf_rules   '/a/b';", "/a/b"},
		{"#cfm_waf_rules /a;\n", ""},
		{"cfm_waf_rules /a#b;", "/a#b"},
		{"other on; cfm_waf_rules /a;", "/a"},
		{"xcfm_waf_rules /a;", ""},
		{"", ""},
	} {
		got, on := DirectivePath([]byte(c.conf))
		if on && got == "" {
			got = "unread"
		}
		if got != c.want {
			t.Errorf("%q: %q, want %q", c.conf, got, c.want)
		}
	}
}

func TestReadTheShippedFile(t *testing.T) {
	r, err := Read("../../configs/cfm-waf.rules")
	if err != nil || len(r.Rules) == 0 {
		t.Fatalf("%v %v", r, err)
	}
	// What each released engine prints of it: a rule's engine_min, and whether it has
	// legs, in the file's order.
	shipped := []struct {
		id   string
		min  int
		legs bool
	}{
		{"416", 1, false}, {"402", 2, true}, {"415", 3, true}, {"426", 2, true}, {"438", 2, false}, {"437", 2, false},
		{"434", 2, true}, {"431", 4, false}, {"433", 4, false}, {"435", 4, false}, {"436", 4, false}, {"423", 2, false},
		{"424", 2, false}, {"425", 2, false}, {"430", 2, true}, {"421", 2, true}, {"422", 2, false}, {"432", 2, true},
		{"403", 5, false}, {"404", 5, true}, {"405", 5, false}, {"412", 5, true}, {"417", 5, true}, {"439", 5, false},
		{"401", 6, true}, {"414", 6, false}, {"104", 7, true}, {"336", 7, false}, {"410", 7, false}, {"413", 7, false},
		{"602", 7, false}, {"612", 7, true}, {"102", 8, false}, {"103", 8, false}, {"201", 8, true}, {"202", 7, false},
		{"308", 8, false}, {"321", 7, true}, {"411", 7, false}, {"603", 8, true}, {"604", 8, true}, {"607", 8, false},
		{"608", 8, false}, {"609", 8, false}, {"610", 8, true}, {"613", 8, false}, {"10012", 8, false}, {"10023", 8, true},
		{"10032", 8, false}, {"101", 9, true}, {"302", 9, true}, {"306", 9, true}, {"310", 9, false}, {"312", 9, false}, {"313", 9, false},
		{"314", 9, false}, {"315", 9, false}, {"316", 9, false}, {"317", 9, false}, {"320", 9, true}, {"332", 9, false}, {"335", 9, true}, {"801", 9, false},
		{"301", 10, true}, {"303", 10, true}, {"304", 10, false}, {"305", 10, false}, {"307", 10, false}, {"309", 10, true}, {"318", 10, true}, {"319", 10, true},
		{"322", 10, true}, {"323", 10, false}, {"324", 10, true}, {"325", 10, false}, {"326", 10, true}, {"327", 10, true}, {"328", 10, true}, {"330", 10, false},
		{"331", 10, false}, {"334", 10, true}, {"601", 10, true}, {"605", 10, false}, {"606", 10, true}, {"611", 10, true}, {"701", 15, false}, {"702", 10, true},
		{"329", 11, false}, {"333", 11, false}, {"440", 11, false}, {"503", 11, false}, {"530", 11, false}, {"10004", 11, false}, {"10005", 11, false},
		{"10006", 11, true}, {"10007", 11, false}, {"10008", 11, false}, {"10009", 11, false}, {"10010", 11, false}, {"10011", 11, false}, {"10013", 11, false},
		{"10017", 11, false}, {"10018", 11, false}, {"10019", 11, false}, {"10020", 11, false}, {"10025", 11, false}, {"10026", 11, false}, {"10029", 11, false},
		{"10030", 11, false}, {"10034", 11, false}, {"10035", 11, false}, {"10036", 11, false}, {"10037", 11, false}, {"10042", 11, false}, {"10043", 11, false},
		{"10001", 12, false}, {"10002", 12, false}, {"10003", 12, false}, {"10014", 12, false}, {"10016", 12, false}, {"10021", 12, false}, {"10022", 12, false}, {"10024", 12, false}, {"10027", 12, false},
		{"10028", 12, false}, {"10031", 12, false}, {"10033", 12, false}, {"10038", 12, false}, {"10039", 12, false}, {"10040", 12, false}, {"10041", 12, false}, {"10044", 12, false},
		{"338", 13, false}, {"339", 13, false}, {"10045", 13, false},
		{"337", 14, false}, {"418", 14, false}, {"419", 14, false}, {"420", 14, false}, {"501", 14, false}, {"502", 14, false}, {"510", 14, false}, {"511", 14, false}, {"512", 14, false}, {"531", 14, false},
	}
	left := func(engine int) (loaded int, reasons, ids string) {
		var rs, is []string
		for _, r := range shipped {
			if r.min <= engine {
				loaded++
				continue
			}
			why := fmt.Sprintf("engine_min%%20%d%%3A%%20this%%20engine%%20is%%20%d", r.min, engine)
			if r.legs && engine == 1 {
				why = "rule%3A%20unknown%20field%20legs"
			}
			rs, is = append(rs, r.id+":"+why), append(is, r.id)
		}
		return loaded, strings.Join(rs, ","), strings.Join(is, ",")
	}
	// Engine 1 (cfm-edge before 2026-12-24) names a field it does not know before
	// engine_min, and nginx may cut the line anywhere: every rule but 416 is left out as
	// expected, and `waf on` goes on.
	_, reasons, newer1 := left(1)
	whole := line(r, "1", "loaded=1 not_loaded="+reasons)
	for n := strings.Index(whole, " not_loaded="); n < strings.IndexByte(whole, '\n'); n++ {
		if got, newer := r.LoadProblem([]byte(whole[:n] + "\n")); got != "" || IDs(newer) != newer1 {
			t.Errorf("engine 1, cut to %q: %q, newer %v", whole[:n], got, newer)
		}
	}
	// how many rules an engine loads of this file
	for engine, want := range map[int]int{1: 1, 2: 13, 3: 14, 4: 18, 5: 24, 6: 26, 7: 35, 8: 49, 9: 63, 10: 86, 11: 114, 12: 131, 13: 134, 14: 144, 15: 145} {
		loaded, reasons, ids := left(engine)
		tail := fmt.Sprintf("loaded=%d", loaded)
		if reasons != "" {
			tail += " not_loaded=" + reasons
		}
		got, newer := r.LoadProblem([]byte(line(r, strconv.Itoa(engine), tail)))
		if loaded != want || got != "" || IDs(newer) != ids {
			t.Errorf("engine %d: %d loaded, want %d; %q, newer %v, want %s", engine, loaded, want, got, newer, ids)
		}
	}
	// an engine that leaves one of its own out is a fault
	if got, _ := r.LoadProblem([]byte(line(r, "6", "loaded=25 not_loaded=433:x"))); got == "" {
		t.Error("engine 6 without 433: no problem reported")
	}
	big := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(big, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(big, maxFile+1); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a file past the engine's limit: %v", err)
	}
}
