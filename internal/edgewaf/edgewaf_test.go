package edgewaf

import (
	"os"
	"path/filepath"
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
	// What each released engine prints of it. Engine 1 (cfm-edge before
	// 2026-12-24) names a field it does not know before engine_min, and nginx may
	// cut the line anywhere: every rule but 416 is left out as expected, and
	// `waf on` goes on.
	whole := line(r, "1", "loaded=1 not_loaded=402:rule%3A%20unknown%20field%20legs,415:rule%3A%20unknown%20field%20legs,426:rule%3A%20unknown%20field%20legs,"+
		"438:engine_min%202%3A%20this%20engine%20is%201,437:engine_min%202%3A%20this%20engine%20is%201,434:rule%3A%20unknown%20field%20legs,"+
		"431:engine_min%204%3A%20this%20engine%20is%201,433:engine_min%204%3A%20this%20engine%20is%201,435:engine_min%204%3A%20this%20engine%20is%201,436:engine_min%204%3A%20this%20engine%20is%201,"+
		"423:engine_min%202%3A%20this%20engine%20is%201,424:engine_min%202%3A%20this%20engine%20is%201,425:engine_min%202%3A%20this%20engine%20is%201,430:rule%3A%20unknown%20field%20legs,"+
		"421:rule%3A%20unknown%20field%20legs,422:engine_min%202%3A%20this%20engine%20is%201,432:rule%3A%20unknown%20field%20legs,"+
		"403:engine_min%205%3A%20this%20engine%20is%201,404:rule%3A%20unknown%20field%20legs,405:engine_min%205%3A%20this%20engine%20is%201,412:rule%3A%20unknown%20field%20legs,"+
		"417:rule%3A%20unknown%20field%20legs,439:engine_min%205%3A%20this%20engine%20is%201,"+
		"401:rule%3A%20unknown%20field%20legs,414:engine_min%206%3A%20this%20engine%20is%201,"+
		"104:rule%3A%20unknown%20field%20legs,336:engine_min%207%3A%20this%20engine%20is%201,410:engine_min%207%3A%20this%20engine%20is%201,413:engine_min%207%3A%20this%20engine%20is%201,"+
		"602:engine_min%207%3A%20this%20engine%20is%201,612:rule%3A%20unknown%20field%20legs")
	if got, newer := r.LoadProblem([]byte(whole)); got != "" || IDs(newer) != "402,415,426,438,437,434,431,433,435,436,423,424,425,430,421,422,432,403,404,405,412,417,439,401,414,104,336,410,413,602,612" {
		t.Errorf("engine 1: %q, newer %v", got, newer)
	}
	head := whole[:strings.Index(whole, " not_loaded=")]
	for n := len(head); n < strings.IndexByte(whole, '\n'); n++ {
		if got, newer := r.LoadProblem([]byte(whole[:n] + "\n")); got != "" || IDs(newer) != "402,415,426,438,437,434,431,433,435,436,423,424,425,430,421,422,432,403,404,405,412,417,439,401,414,104,336,410,413,602,612" {
			t.Errorf("engine 1, cut to %q: %q, newer %v", whole[len(head):n], got, newer)
		}
	}
	// engine 2 (the first cfm-edge of 2026-12-24) has not 415's checks, neither
	// it nor engine 3 those of 431, 433, 435 and 436, and none before engine 5
	// those of 403, 404, 405, 412, 417 and 439, or before engine 6 those of 401
	// and 414, or before engine 7 the rules on a request without its body
	left := func(engine string, ids ...string) string {
		for i, id := range ids {
			min := "4"
			switch id {
			case "415":
				min = "3"
			case "403", "404", "405", "412", "417", "439":
				min = "5"
			case "401", "414":
				min = "6"
			case "104", "336", "410", "413", "602", "612":
				min = "7"
			}
			ids[i] = id + ":engine_min%20" + min + "%3A%20this%20engine%20is%20" + engine
		}
		return " not_loaded=" + strings.Join(ids, ",")
	}
	for _, c := range []struct{ engine, tail, newer string }{
		{"2", "loaded=13" + left("2", "415", "431", "433", "435", "436", "403", "404", "405", "412", "417", "439", "401", "414", "104", "336", "410", "413", "602", "612"), "415,431,433,435,436,403,404,405,412,417,439,401,414,104,336,410,413,602,612"},
		{"3", "loaded=14" + left("3", "431", "433", "435", "436", "403", "404", "405", "412", "417", "439", "401", "414", "104", "336", "410", "413", "602", "612"), "431,433,435,436,403,404,405,412,417,439,401,414,104,336,410,413,602,612"},
		{"4", "loaded=18" + left("4", "403", "404", "405", "412", "417", "439", "401", "414", "104", "336", "410", "413", "602", "612"), "403,404,405,412,417,439,401,414,104,336,410,413,602,612"},
		{"5", "loaded=24" + left("5", "401", "414", "104", "336", "410", "413", "602", "612"), "401,414,104,336,410,413,602,612"},
		{"6", "loaded=26" + left("6", "104", "336", "410", "413", "602", "612"), "104,336,410,413,602,612"},
		{"7", "loaded=32", ""},
	} {
		if got, newer := r.LoadProblem([]byte(line(r, c.engine, c.tail))); got != "" || IDs(newer) != c.newer {
			t.Errorf("engine %s: %q, newer %v", c.engine, got, newer)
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
