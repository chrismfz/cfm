package webdetector

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// excludesAndAsks makes n entries and what to ask about them, from parts that nearly match.
func excludesAndAsks(rnd *rand.Rand, n, asks int) (*excludeStore, [][4]string) {
	one := func(l ...string) string { return l[rnd.Intn(len(l))] }
	host := func() string {
		return one("", "", "www.", "x.", "a.b.") + one("shop", "myshop", "αβ", "s-1", "blog", "forum", "mail", "xn--shop-9ta") + one(".gr", ".gr", ".com.gr", ".example")
	}
	path := func() string {
		p := ""
		for range 1 + rnd.Intn(3) {
			p += "/" + one("admin", "wp-admin", "wp-json", "Κατάλογος", "a", "ab", "caf\u00e9", "img[1].jpg", "x y", "api", "")
		}
		return p + one("", "", "/", ".php")
	}
	wild := func(v string) string {
		r := []rune(v)
		for range 1 + rnd.Intn(2) {
			switch i := rnd.Intn(len(r)); rnd.Intn(3) {
			case 0:
				r[i] = '?'
			case 1:
				r = append(r[:i:i], append([]rune("*"), r[min(i+1+rnd.Intn(4), len(r)):]...)...)
			default:
				r = append(r, '*')
			}
		}
		return string(r)
	}
	s := newWAFExcludeStore("")
	for range n {
		typ, v := "path", ""
		if rnd.Intn(3) == 0 {
			typ, v = "host", host()
		} else {
			v = path()
		}
		if rnd.Intn(4) == 0 {
			v = wild(v)
		}
		scope := map[string]struct{}{}
		for range rnd.Intn(4) {
			h := host()
			if rnd.Intn(6) == 0 {
				h = wild(h)
			}
			scope[h] = struct{}{}
		}
		opt := excludeOpts{By: one("", "", excludeByScoped)}
		var ids []int
		switch rnd.Intn(8) {
		case 0:
		case 1:
			opt.KeepCritical = true
		default:
			for range 1 + rnd.Intn(3) {
				ids = append(ids, []int{201, 402, 415, 404, 701, 10033, 499}[rnd.Intn(7)])
			}
		}
		if rnd.Intn(3) == 0 {
			opt.ExpiresUnix = 4_000_000_000
		}
		if len(ids) > 0 && opt.By == "" && rnd.Intn(3) == 0 {
			if rnd.Intn(2) == 0 {
				opt.CountryIn = []string{"GR", "CY"}
			}
			if rnd.Intn(2) == 0 {
				opt.ASNIn = []uint32{6799, 4294967294}
			}
		}
		// a third with a mode; what a site's owner may not write is refused, and just not there
		if rnd.Intn(3) == 0 && opt.By == "" && !opt.KeepCritical {
			if opt.Mode = one("logonly", "challenge_v2", "challenge_click", "block"); len(ids) == 0 {
				opt.Mode = "logonly"
			}
		}
		s.AddEntry(typ, v, scope, ids, opt) // one that is refused is just not there
	}
	var out [][4]string
	for range asks {
		h, p := host(), path()
		if l := s.List(); len(l) > 0 && rnd.Intn(8) > 0 { // what an entry is about, or nearly
			e := l[rnd.Intn(len(l))]
			fill := strings.NewReplacer("*", one("", "a", "αβ"), "?", one("x", "é"))
			if len(e.ScopeHosts) > 0 {
				h = one("", "", "", "www.") + fill.Replace(e.ScopeHosts[rnd.Intn(len(e.ScopeHosts))])
			}
			if e.Type == "path" {
				p = fill.Replace(e.Value) + one("", "", "/", "/x", "x")
			} else if len(e.ScopeHosts) == 0 || rnd.Intn(2) == 0 {
				h = one("", "", "x.", "x") + fill.Replace(e.Value)
			}
		}
		if rnd.Intn(8) == 0 {
			h, p = strings.ToUpper(h), strings.ToUpper(p)
		}
		if rnd.Intn(12) == 0 {
			p += "\xe9"
		}
		out = append(out, [4]string{h, p, one("", "GR", "CY", "US"), one("", "6799", "3329", "4294967294")})
	}
	return s, out
}

func excludesFixture(s *excludeStore, asks [][4]string) (policy, answers []byte) {
	rows, _ := edgeExcludesRows(s.List())
	var b bytes.Buffer
	esc := func(v string) string { return strings.ReplaceAll(url.PathEscape(v), "%2F", "/") }
	for _, a := range asks {
		asn, _ := strconv.ParseUint(a[3], 10, 32)
		all, ids, critical := s.MatchWAFModes(a[0], a[1], a[2], uint32(asn))
		want := "all"
		if !all {
			var l []int
			for id := range ids {
				l = append(l, id)
			}
			slices.Sort(l)
			var said []string
			for _, id := range l {
				said = append(said, strings.TrimSuffix(fmt.Sprint(id, "=", ids[id]), "="))
			}
			want = strings.Join(said, ",")
			if critical {
				want += "+critical"
			}
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\n", esc(a[0]), esc(a[1]), a[2], a[3], want)
	}
	return edgePolicyEncode(edgeExcludesMagic, 7, 1_798_000_000, rows), b.Bytes()
}

// The file as the daemon writes it, and what it excludes for requests: cfm-edge has both
// (modules/cfm_waf/tests/excludes/) and must say the same.
func TestEdgeExcludesFixture(t *testing.T) {
	policy, answers := excludesFixture(excludesAndAsks(rand.New(rand.NewSource(33)), 90, 700))
	said := map[string]int{}
	for _, l := range strings.Split(strings.TrimSuffix(string(answers), "\n"), "\n") {
		said[l[strings.LastIndexByte(l, '\t')+1:]]++
	}
	for _, m := range []string{"0=", "=logonly", "=challenge_v2", "=challenge_click", "=block"} {
		if strings.Count(string(answers), m) < 5 {
			t.Errorf("too little of %s in it", m)
		}
	}
	if said["all"] < 30 || said["+critical"] < 5 || said[""] < 100 || len(said) < 20 {
		t.Errorf("too little in it: %v", said)
	}
	for name, got := range map[string][]byte{"waf_excludes.policy": policy, "waf_excludes.asks": answers} {
		f := filepath.Join("../../scripts/tests/fixtures", name)
		if *updateEdgeParity {
			if err := os.WriteFile(f, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want, err := os.ReadFile(f); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s is not what the daemon writes now (%v): -update-edge-parity, and look at the difference", name, err)
		}
	}
	// many more, for a comparison by hand (cfm-edge tests/excludes.rs)
	if dir := os.Getenv("CFM_EXCLUDES_OUT"); dir != "" {
		for i := range 200 {
			rnd := rand.New(rand.NewSource(int64(1000 + i)))
			p, a := excludesFixture(excludesAndAsks(rnd, 1+rnd.Intn(120), 3000))
			_ = os.WriteFile(filepath.Join(dir, fmt.Sprint(i, ".policy")), p, 0o644)
			_ = os.WriteFile(filepath.Join(dir, fmt.Sprint(i, ".asks")), a, 0o644)
		}
	}
}

func TestEdgeExcludesRows(t *testing.T) {
	at := func(d int) time.Time { return time.Unix(1_700_000_000+int64(d), 0) }
	rows, left := edgeExcludesRows([]excludeEntry{
		{Type: "host", Value: "late.gr", By: excludeByScoped, KeepCritical: true, CreatedAt: at(2), ScopeHosts: []string{"early.gr", "late.gr"}},
		{Type: "host", Value: "early.gr", By: excludeByScoped, KeepCritical: true, CreatedAt: at(1), ExpiresUnix: -5},
		{Type: "path", Value: "/x y\nend 0", RuleIDs: []int{402, 415}, ScopeHosts: []string{"*.a.gr"}, CountryIn: []string{"GR"}, ASNIn: []uint32{6799}, CreatedAt: at(3), ExpiresUnix: 1_900_000_000},
		{Type: "path", Value: "/z", ScopeHosts: []string{"a.gr\nend 0"}},
		{Type: "client-path", Value: "/z"},
		{Type: "path", Value: "/k", RuleIDs: []int{402}, KeepCritical: true},
	})
	want := "e path rules 1900000000 2 1 1 1 /x%20y%0Aend%200\nr 402\nr 415\ns *.a.gr\nc GR\nn 6799\n" +
		"e path rules 0 1 0 0 0 /k\nr 402\n" +
		"e host critical 0 0 0 0 0 early.gr\ne host critical 0 0 1 0 0 late.gr\ns late.gr\nend 4\n"
	if string(rows) != want {
		t.Errorf("rows:\n%s", rows)
	}
	if len(left) != 2 {
		t.Errorf("left out: %v", left)
	}
	if rows, left := edgeExcludesRows(nil); string(rows) != "end 0\n" || left != nil {
		t.Errorf("none: %q %v", rows, left)
	}
	// more than fits: the newest site owner's go
	many := []excludeEntry{{Type: "path", Value: "/operator"}}
	for i := range wafExcludeMax + 5 {
		many = append(many, excludeEntry{Type: "path", Value: fmt.Sprint("/", i), By: excludeByScoped, CreatedAt: at(-i)})
	}
	rows, left = edgeExcludesRows(many)
	if len(left) != 6 || left[5] != `path "/0"` || !bytes.HasPrefix(rows, []byte("e path all 0 0 0 0 0 /operator\n")) {
		t.Errorf("left out of too many: %v", left)
	}
}

func TestEdgeExcludesWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), edgeExcludesFile)
	edgeExcludes = edgeExcludesState{}
	t.Cleanup(func() { edgeExcludes = edgeExcludesState{} })
	s := newWAFExcludeStore("")
	b := NewNginxBridge("/tmp/edge-excludes-test.sock", "tok", time.Minute, time.Minute)
	b.ListWAFExcludes = s.List
	unread := true
	b.WAFExcludesUnread = func() bool { return unread }
	now := time.Unix(1_800_000_000, 0)
	expect := func(why string, seq uint64, written int64, rows string) {
		t.Helper()
		if !b.writeEdgeExcludes(context.Background(), path, now) {
			t.Fatalf("%s: not written", why)
		}
		f, err := os.ReadFile(path)
		if rows == "" {
			if !os.IsNotExist(err) {
				t.Errorf("%s: there is a file", why)
			}
			return
		}
		gotSeq, gotWritten, got, err := edgePolicyDecode(edgeExcludesMagic, f)
		if err != nil || gotSeq != seq || gotWritten-1_800_000_000 != written || string(got) != rows {
			t.Errorf("%s: content %d, +%d, %q, %v", why, gotSeq, gotWritten-1_800_000_000, got, err)
		}
	}
	expect("a list that cannot be read", 0, 0, "")
	unread = false
	expect("none", 1, 0, "end 0\n")
	s.Add("host", "a.gr", nil)
	expect("one", 2, 1, "e host all 0 0 0 0 0 a.gr\nend 1\n")
	unread = true
	s.Remove("host", "a.gr", nil)
	expect("not known any more: what was there stays", 2, 1, "e host all 0 0 0 0 0 a.gr\nend 1\n")
	unread = false
	expect("taken back", 3, 2, "end 0\n")
	now = now.Add(62 * time.Second)
	expect("a minute later", 3, 62, "end 0\n")
	expect("and not again", 3, 62, "end 0\n")
}

// An engine's own list, by its API, to the file and to the edge's Lua: every link between them.
func TestEdgeExcludes_ThroughTheEngine(t *testing.T) {
	t.Cleanup(SetDefaultDirsForTest(t.TempDir()))
	edgeExcludes = edgeExcludesState{}
	wanted := edgeTablesWanted
	edgeTablesWanted = func() bool { return true }
	t.Cleanup(func() { edgeTablesWanted = wanted; edgeExcludes = edgeExcludesState{} })
	dir := t.TempDir()
	path := filepath.Join(dir, "w.json")
	engine := func() *Engine {
		return NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, WAFExcludeStorePath: path, OpenRestySock: filepath.Join(dir, "b.sock"), OpenRestyToken: "tok"})
	}
	call := func(h http.HandlerFunc, r *http.Request) (int, string) {
		w := httptest.NewRecorder()
		h(w, r)
		return w.Code, w.Body.String()
	}
	expect := func(what string, code int, text string) func(int, string) {
		return func(gotCode int, got string) {
			t.Helper()
			if gotCode != code || !strings.Contains(got, text) {
				t.Errorf("%s: %d %s", what, gotCode, got)
			}
		}
	}
	const add, remove = "/api/v1/waf/exclude/add?", "/api/v1/waf/exclude/remove?"

	// a list that cannot be read: nothing is written for the edge, nothing changes
	if err := os.WriteFile(path, []byte("[{"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := engine()
	if e.nginxBridge == nil {
		t.Fatal("no bridge")
	}
	file := defaultStatePath(edgeExcludesFile)
	if e.nginxBridge.writeEdgeExcludes(context.Background(), file, time.Now()); fileExists(file) {
		t.Error("a list that is not known was written")
	}
	if unread, err := WAFExcludesTrouble(); !unread || err == nil {
		t.Errorf("trouble: %v %v", unread, err)
	}
	expect("an add", 503, "cannot be read")(call(e.handleWAFExcludeAdd, adminReq("POST", add+"type=host&value=a.gr")))
	expect("a remove", 503, "cannot be read")(call(e.handleWAFExcludeRemove, adminReq("POST", remove+"type=host&value=a.gr")))
	if err := os.WriteFile(path, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}

	// a node that never had one: its empty list has a number too
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	e = engine()
	e.nginxBridge.writeEdgeExcludes(context.Background(), file, time.Now())
	if b, _ := os.ReadFile(file); !bytes.HasPrefix(b, []byte("CFMEXCL1 1 ")) || !bytes.HasSuffix(b, []byte("\nend 0\n")) {
		t.Errorf("an empty list: %q", b)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}

	// repaired: what is added is in the file, and the edge's Lua is told its number
	e = engine()
	expect("one", 200, "ok")(call(e.handleWAFExcludeAdd, adminReq("POST", add+"type=host&value=a.gr")))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.nginxBridge.runEdgeExcludes(ctx) }()
	for range 100 {
		if fileExists(file) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	b, _ := os.ReadFile(file)
	seq, _, rows, err := edgePolicyDecode(edgeExcludesMagic, b)
	if err != nil || string(rows) != "e host all 0 0 0 0 0 a.gr\nend 1\n" {
		t.Fatalf("%q %v", rows, err)
	}
	expect("another", 200, "ok")(call(e.handleWAFExcludeAdd, adminReq("POST", add+"type=host&value=b.gr")))
	e.nginxBridge.writeEdgeExcludes(context.Background(), file, time.Now())
	b, _ = os.ReadFile(file)
	if next, _, rows, err := edgePolicyDecode(edgeExcludesMagic, b); err != nil || next != seq+1 || !strings.HasSuffix(string(rows), "end 2\n") {
		t.Fatalf("%d after %d: %q %v", next, seq, rows, err)
	}

	// a list with an entry that the file has not
	e.wafExcludes.entries["x"] = excludeEntry{Type: "path", Value: "/" + strings.Repeat("x", 1100)}
	e.wafExcludes.rebuildCompiledLocked()
	e.nginxBridge.writeEdgeExcludes(context.Background(), file, time.Now())
	if f, _ := EdgeWAFExcludesFile(); f.Left != 1 {
		t.Errorf("left out: %+v", f)
	}
	delete(e.wafExcludes.entries, "x")
	e.wafExcludes.rebuildCompiledLocked()

	// what does not fit, and in whose words
	expect("a value of two lines is one", 200, "ok")(call(e.handleWAFExcludeAdd, adminReq("POST", add+"type=path&value=/x%0Aend%200")))
	expect("a long one", 400, "longer than 1024")(call(e.handleWAFExcludeAdd, adminReq("POST", add+"type=path&value=/"+strings.Repeat("x", 1100))))
	for i := range wafExcludeOwnersMax {
		e.wafExcludes.entries[fmt.Sprint(i)] = excludeEntry{Type: "path", Value: fmt.Sprint("/", i), By: excludeByScoped, ScopeHosts: []string{"other.gr"}}
	}
	expect("a site owner's", 429, "ask the administrator")(call(e.handleWAFExcludeAdd, scopedReq("POST", add+"type=host&value=t1.gr", "t1.gr")))
	// one account's share of the room
	var sites []string
	for i := range 900 {
		sites = append(sites, fmt.Sprintf("some-site-number-%d.t1.gr", i))
	}
	clear(e.wafExcludes.entries)
	codes := map[int]int{}
	for i := range 8 {
		code, _ := call(e.handleWAFExcludeAdd, scopedReq("POST", fmt.Sprint(add, "type=path&value=/p", i, "&rule_ids=402&ttl=24h"), sites...))
		codes[code]++
	}
	if codes[200] < 2 || codes[429] < 2 {
		t.Errorf("one account's paths on 900 sites: %v", codes)
	}
	expect("on one of them", 200, "ok")(call(e.handleWAFExcludeAdd, scopedReq("POST", add+"type=path&value=/p9&rule_ids=402&ttl=24h&scope_hosts="+sites[0], sites...)))
	expect("the operator's", 200, "ok")(call(e.handleWAFExcludeAdd, adminReq("POST", add+"type=host&value=c.gr")))
	clear(e.wafExcludes.entries)

	// a change that is not saved says so, survives a config reload and is saved by the loop
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	expect("not saved", 500, "not a directory")(call(e.handleWAFExcludeAdd, adminReq("POST", add+"type=host&value=d.gr")))
	_, text := call(e.handleWAFExcludeAdd, scopedReq("POST", add+"type=host&value=t1.gr", "t1.gr"))
	if !strings.Contains(text, "could not be saved") || strings.Contains(text, "directory") {
		t.Errorf("a site owner's, not saved: %s", text)
	}
	rule := add + "type=host&value=t1.gr&rule_ids=402&ttl=24h"
	for range 2 { // asked again, it is not "unchanged", "exists" or "not found"
		expect("a rule, not saved", 500, "could not be saved")(call(e.handleWAFExcludeAdd, scopedReq("POST", rule, "t1.gr")))
	}
	expect("the switch again", 500, "could not be saved")(call(e.handleWAFExcludeAdd, scopedReq("POST", add+"type=host&value=t1.gr", "t1.gr")))
	for range 2 {
		expect("the switch back", 500, "could not be saved")(call(e.handleWAFExcludeRemove, scopedReq("POST", remove+"type=host&value=t1.gr", "t1.gr")))
	}
	e = engine()
	if all, _ := e.wafExcludes.MatchWAFRules("d.gr", "/"); !all {
		t.Error("a config reload lost it")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	e.nginxBridge.writeEdgeExcludes(context.Background(), file, time.Now().Add(11*time.Second))
	if _, err := WAFExcludesTrouble(); err != nil {
		t.Errorf("not saved again: %v", err)
	}
	if saved, _ := os.ReadFile(path); !bytes.Contains(saved, []byte("d.gr")) {
		t.Errorf("in the file: %s", saved)
	}
}

// The file is renewed after a clock that was ahead, and in the spare too.
func TestEdgeExcludes_ClockAndSpare(t *testing.T) {
	dir := t.TempDir()
	path, old := filepath.Join(dir, "lib", edgeExcludesFile), edgeExcludesSpare
	edgeExcludesSpare = filepath.Join(dir, "spare")
	edgeExcludes = edgeExcludesState{}
	t.Cleanup(func() { edgeExcludesSpare = old; edgeExcludes = edgeExcludesState{} })
	b := NewNginxBridge("/tmp/edge-excludes-test.sock", "tok", time.Minute, time.Minute)
	b.ListWAFExcludes = func() []excludeEntry { return nil }
	now := time.Unix(1_800_000_000, 0)
	at := func(why string, ok bool, want int64) {
		t.Helper()
		if b.writeEdgeExcludes(context.Background(), path, now) != ok {
			t.Errorf("%s: written: %v", why, !ok)
		}
		if _, written, err := edgeExcludesKind().newest(path); err != nil || written != want {
			t.Errorf("%s: %d, %v", why, written-now.Unix(), err)
		}
	}
	at("no place for it", false, now.Unix())
	now = now.Add(61 * time.Second)
	at("the spare is renewed", false, now.Unix())
	if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	at("back in its place", true, now.Unix()+1)
	now = now.Add(-24 * time.Hour)
	at("the clock went back", true, now.Unix())
	now = now.Add(61 * time.Second)
	at("and goes on", true, now.Unix())
}

// CFM's edge config gives cfm-edge this file, and its spare.
func TestEdgeExcludes_Config(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-edge.conf")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^    cfm_waf_excludes /var/lib/cfm/` + regexp.QuoteMeta(edgeExcludesFile) + ` spare=/run/cfm/` + regexp.QuoteMeta(edgeExcludesFile) + ` max=2m;$`)
	if len(re.FindAll(b, -1)) != 1 {
		t.Error("no cfm_waf_excludes line, or not one")
	}
}
