package edgewaf

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	if got, _ := only2.LoadProblem([]byte(line(only2, "1", "loaded=0 not_loaded=402:x"))); !strings.Contains(got, "upgrade cfm-edge") {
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

// The rules on arguments and cookies share one budget and are asked in the file's order: one that acts stands
// before all that only log, or a body made to spend the budget leaves it unasked.
func TestRulesOnArgumentsThatActStandFirst(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-waf.rules")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Rules []json.RawMessage }
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	args, n, logs := regexp.MustCompile(`"t":\s*"(args|args_get|args_post|cookies)"`), 0, 0
	for _, raw := range file.Rules {
		var r struct {
			ID   int
			Mode string
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		if !args.Match(raw) {
			continue
		}
		n++
		if r.Mode == "logonly" && logs == 0 {
			logs = r.ID
		} else if r.Mode != "logonly" && logs != 0 {
			t.Errorf("rule %d (%s) stands behind rule %d, which only logs", r.ID, r.Mode, logs)
		}
	}
	if n < 8 {
		t.Errorf("%d rules on arguments found, want 8 or more", n)
	}
}

func TestReadTheShippedFile(t *testing.T) {
	r, err := Read("../../configs/cfm-waf.rules")
	if err != nil || len(r.Rules) == 0 {
		t.Fatalf("%v %v", r, err)
	}
	// Every rule has a `mode`, which engine 16 is the first to know: an older one names
	// each as one for a later engine and loads none.
	// 441 to 443 open base64, which engine 17 is the first to do.
	var ids, left, later, left16 []string
	for _, x := range r.Rules {
		want := 16
		if x.ID >= 441 && x.ID <= 443 {
			want = 17
		} else if x.ID == 614 { // phase unanswered
			want = 18
		} else if slices.Contains([]int{105, 340, 341, 448, 451, 452, 453, 10046, 10047, 10048, 10049, 10050}, x.ID) { // the arguments by name, and a body of another method
			want = 23
		} else if x.ID == 454 { // each field without SQL's comments
			want = 25
		}
		if x.EngineMin != want {
			t.Errorf("rule %d: engine_min %d, want %d", x.ID, x.EngineMin, want)
		}
		id := strconv.Itoa(x.ID)
		ids = append(ids, id)
		left = append(left, fmt.Sprintf("%s:engine_min%%20%d%%3A%%20this%%20engine%%20is%%2015", id, want))
		if want > 16 {
			later = append(later, id)
			left16 = append(left16, fmt.Sprintf("%s:engine_min%%20%d%%3A%%20this%%20engine%%20is%%2016", id, want))
		}
	}
	n := len(ids)
	got, newer := r.LoadProblem([]byte(line(r, "15", "loaded=0 not_loaded="+strings.Join(left, ","))))
	if !strings.Contains(got, "upgrade cfm-edge") || IDs(newer) != strings.Join(ids, ",") {
		t.Errorf("engine 15: %q, newer %v", got, newer)
	}
	for tail, want := range map[string]string{
		fmt.Sprintf("loaded=%d", n):              "",
		fmt.Sprintf("loaded=%d disabled=202", n): "",
		// an engine that leaves one of its own out is a fault
		fmt.Sprintf("loaded=%d not_loaded=431:x", n-1): "left rules out: not_loaded=431",
		fmt.Sprintf("loaded=%d", n-1):                  "of the file's are for it",
	} {
		if got, newer := r.LoadProblem([]byte(line(r, "25", tail))); (want == "") != (got == "") || !strings.Contains(got, want) || len(newer) != 0 {
			t.Errorf("engine 25, %s: %q, newer %v, want %q", tail, got, newer, want)
		}
	}
	// engine 16 leaves the newer ones out, and that is no fault
	tail := fmt.Sprintf("loaded=%d not_loaded=%s", n-len(later), strings.Join(left16, ","))
	if got, newer := r.LoadProblem([]byte(line(r, "16", tail))); got != "" || IDs(newer) != strings.Join(later, ",") {
		t.Errorf("engine 16: %q, newer %v, want none and %v", got, newer, later)
	}
	// a line that nginx cut anywhere says the same of engine 15
	whole := line(r, "15", "loaded=0 not_loaded="+strings.Join(left, ","))
	for n := strings.Index(whole, " not_loaded="); n < strings.IndexByte(whole, '\n'); n += 7 {
		if cut, newer := r.LoadProblem([]byte(whole[:n] + "\n")); cut != got || IDs(newer) != strings.Join(ids, ",") {
			t.Errorf("engine 15, cut to %q: %q, newer %v", whole[:n], cut, newer)
		}
	}
}

func TestReadRefusesAFilePastTheEnginesLimit(t *testing.T) {
	big := filepath.Join(t.TempDir(), "big.rules")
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
