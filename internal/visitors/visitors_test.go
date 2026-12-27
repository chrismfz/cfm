package visitors

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

// visit is a ledger line written min minutes after t0; more is the rest of
// its fields.
func visit(min int, host, ip, more string) string {
	return fmt.Sprintf(`{"ts":"%s","first":"x","last":"x","host":%q,"ip":%q,"cc":"CN","asn":45102,"asn_name":"Alibaba US","n":3,"pages":2,"assets":0,"posts":0,"st":"1/0/0/0","own":0,"ua_n":1,%s}`,
		t0.Add(time.Duration(min)*time.Minute).Format(time.RFC3339), host, ip, more)
}

func summarize(t *testing.T, q Query, lines ...string) Summary {
	t.Helper()
	z, err := NewSummarizer(q)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		z.Add([]byte(l + "\n"))
	}
	return z.Result()
}

func counts(g Group) string {
	return fmt.Sprintf("v%d c%d p%d f%d b%d n%d u%d free%d bot%d r%d h%d a%d", g.Visits, g.Clients, g.People, g.Farm, g.Both,
		g.NoInput, g.Unsolved, g.Free, g.Bots, g.Repeat, g.Hosts, g.ASNs)
}

// One SYN is one group, whichever layout its line was written in.
func TestTCPDimReadsTheOlderLayout(t *testing.T) {
	lines := []string{
		visit(0, "a.gr", "203.0.113.1", `"chal":0,"tcpfp":"64240_2-4-8-1-3_1460_7"`),
		visit(1, "a.gr", "203.0.113.2", `"chal":0,"tcpfp":"mstnw/64240/1460/7"`),
		visit(2, "a.gr", "203.0.113.3", `"chal":0,"tcpfp":"mnwnns/64240/1460/8"`),
	}
	for _, v := range []string{"mstnw/64240/1460/7", "64240_2-4-8-1-3_1460_7"} {
		s := summarize(t, Query{By: []string{"tcp"}, Where: []Filter{{"tcp", v}}}, lines...)
		if len(s.Top) != 1 || s.Top[0].Key["tcp"] != "mstnw/64240/1460/7" || s.Top[0].Clients != 2 {
			t.Errorf("%s: %+v", v, s.Top)
		}
	}
}

// Every label, by the fields that decide it, the first rule that holds first.
func TestLabels(t *testing.T) {
	for _, c := range []struct{ more, want string }{
		{`"chal":0`, "free"},
		{`"chal":2`, "unsolved"},
		{`"chal":1,"chk":{"asks":1,"rejects":0,"solves":0}`, "unsolved"},
		{`"chal":1,"chk":{"asks":0,"rejects":0,"solves":1,"solves_in":0}`, "no_input"},
		{`"chal":1,"chk":{"solves":1,"solves_in":1}`, "people"},
		{`"chal":1,"chk":{"rejects":2,"solves":1,"solves_in":1,"group":"g1"}`, "people"},
		{`"chal":1,"chk":{"rejects":1}`, "farm"},
		{`"chal":1,"chk":{"solves":1,"group":"g1"}`, "farm"},
		{`"chal":1,"pre":{"ck_any":true},"chk":{"rejects":1}`, "farm"},
		{`"chal":1,"pre":{"ck_any":true}`, "people"},
		{`"chal":1,"pre":{"ck_any":false}`, "unsolved"},
		{`"chal":0,"ck_any":true`, "free"}, // the site's cookies, set in the visit
		{`"chal":1,"bot":true,"chk":{"solves":1,"solves_in":1}`, "bot"},
		{`"chal":0,"bypass":true`, "bot"},
	} {
		s := summarize(t, Query{By: []string{"label"}}, visit(0, "a.gr", "203.0.113.5", c.more))
		if len(s.Top) != 1 || s.Top[0].Key["label"] != c.want {
			t.Errorf("%s: %+v, want %s", c.more, s.Top, c.want)
		}
	}
}

func TestGoDim(t *testing.T) {
	s := summarize(t, Query{By: []string{"host"}, Where: []Filter{{"go", "yes"}}},
		visit(0, "a.gr", "203.0.113.1", `"chal":0,"go":2`), visit(1, "b.gr", "203.0.113.2", `"chal":0`))
	if len(s.Top) != 1 || s.Top[0].Key["host"] != "a.gr" || s.Total.Visits != 1 {
		t.Errorf("%+v", s)
	}
}

func TestSummarize(t *testing.T) {
	farm := func(min int, host, ip string) string {
		return visit(min, host, ip, `"chal":1,"ja4n":"t13_x","chk":{"asks":1,"rejects":2,"solves":0,"gpu":"software","gpu_h":"0a","cvh":"c1"},"rep":{"unsolved":3,"half_days":2,"solved":false}`)
	}
	person := visit(5, "b.gr", "198.51.100.1", `"chal":1,"ja4n":"t13_x","chk":{"asks":0,"rejects":0,"solves":2,"solves_in":1,"clicks":1,"gpu":"intel","gpu_h":"0b"},"rep":{"unsolved":2,"solved":true}`)
	person = strings.Replace(strings.Replace(person, `"cc":"CN"`, `"cc":"GR"`, 1), `"asn":45102,"asn_name":"Alibaba US"`, `"asn":6799,"asn_name":"OTEnet"`, 1)
	lines := []string{
		farm(1, "a.gr", "2001:db8:1:2::1"), farm(2, "b.gr", "2001:db8:1:2::2"), // one client: a /64
		farm(3, "a.gr", "203.0.113.9"),
		person,
		visit(6, "a.gr", "203.0.113.9", `"chal":0,"ja4n":"t13_y"`),
		visit(7, "a.gr", "203.0.113.10", `"chal":0`),
		`{"ts":"2026-12-27T10:08:00Z","suppressed":4,"per_min":3000}`,
		`{"ts":"2026-12-27T10:08:00Z","capped_requests":5,"client_capped_requests":6}`,
		`{"ts":"2026-12-27T10:08:00Z","host":"a.gr","overflow_requests":7,"per_host":3000}`,
		`{"ts":"2026-12-27T10:08:00Z","verifies_no_visit":8}`,
		`{"ts":"2026-12-27T10:08:00Z","rep_since":"2026-12-26T10:00:00Z","rep_clients":1,"rep_dropped":9,"rep_refused":10}`,
		`not json`,
	}
	s := summarize(t, Query{By: []string{"ja4"}}, lines...)
	if got := counts(s.Total); got != "v6 c4 p1 f2 b0 n0 u0 free2 bot0 r2 h2 a2" {
		t.Error("total", got)
	}
	if s.NoValue != 1 || s.Groups != 2 || s.FirstTS != "2026-12-27T10:01:00Z" || s.LastTS != "2026-12-27T10:07:00Z" {
		t.Errorf("%+v", s)
	}
	if s.Missed != (Missed{LinesSuppressed: 4, RequestsCapped: 18, OutcomesNoVisit: 8, RepDropped: 9, RepRefused: 10, LinesUndecoded: 1}) || s.RepSince != "2026-12-26T10:00:00Z" {
		t.Errorf("%+v %s", s.Missed, s.RepSince)
	}
	x := s.Top[0]
	if x.Key["ja4"] != "t13_x" || counts(x) != "v4 c3 p1 f2 b0 n0 u0 free0 bot0 r2 h2 a2" {
		t.Errorf("%s %s", x.Key, counts(x))
	}
	if x.Asks != 3 || x.Rejects != 6 || x.Solves != 2 || x.SolvesIn != 1 || x.Clicks != 1 || x.Pages != 8 {
		t.Errorf("%+v", x)
	}

	// two dimensions, a missing one leaves the visit out; the ASN has a name
	s = summarize(t, Query{By: []string{"asn", "gpu"}, SortBy: "people"}, lines...)
	if len(s.Top) != 2 || s.Top[0].Key["asn"] != "AS6799" || s.Top[0].ASNName != "OTEnet" || s.Top[1].Key["gpu"] != "software 0a" || s.NoValue != 2 {
		t.Errorf("%+v", s)
	}
	// top bounds what is shown, not what is counted
	if s = summarize(t, Query{By: []string{"ip"}, Top: 1}, lines...); len(s.Top) != 1 || s.Groups != 4 || s.Top[0].Key["ip"] != "2001:db8:1:2::/64" {
		t.Errorf("%+v", s)
	}
	// a client that reads as both
	s = summarize(t, Query{By: []string{"cc"}}, farm(1, "a.gr", "203.0.113.9"), visit(2, "a.gr", "203.0.113.9", `"chal":1,"chk":{"solves":1,"solves_in":1}`))
	if got := counts(s.Top[0]); got != "v2 c1 p1 f1 b1 n0 u0 free0 bot0 r0 h1 a1" {
		t.Error(got)
	}

	for _, c := range []struct {
		where string
		want  int64
	}{
		{"host=A.gr", 4}, {"asn=45102", 5}, {"asn=as6799", 1}, {"cc=gr", 1}, {"gpu=software", 3}, {"gpu=soft", 0}, {"gpu=software 0a", 3},
		{"ip=203.0.113.9", 2}, {"ip=203.0.113.0/24", 3}, {"ip=2001:db8:1:2::/64", 2}, {"ip=2001:db8:1:2::1", 1}, {"ip=::ffff:203.0.113.9", 2},
		{"label=farm", 3}, {"canvas=c1", 3},
	} {
		f, err := ParseFilter(c.where)
		if err != nil {
			t.Fatal(err)
		}
		if s := summarize(t, Query{By: []string{"host"}, Where: []Filter{f}}, lines...); s.Total.Visits != c.want {
			t.Errorf("%s: %d visits, want %d", c.where, s.Total.Visits, c.want)
		}
	}
}

func TestQueryRefused(t *testing.T) {
	for _, q := range []Query{
		{}, {By: []string{"nope"}}, {By: []string{"cc", "cc"}}, {By: []string{"cc", "asn", "ja4", "ip"}},
		{By: []string{"cc"}, SortBy: "nope"}, {By: []string{"cc"}, Top: MaxTop + 1}, {By: []string{"cc"}, Where: []Filter{{"nope", "x"}}},
		{By: []string{"cc"}, Where: []Filter{{"asn", "x"}}}, {By: []string{"cc"}, Where: []Filter{{"ip", "x"}}},
	} {
		if _, err := NewSummarizer(q); err == nil {
			t.Errorf("%+v accepted", q)
		}
	}
	for _, s := range []string{"host", "host=", "=x"} {
		if f, err := ParseFilter(s); err == nil {
			if _, err := NewSummarizer(Query{By: []string{"cc"}, Where: []Filter{f}}); err == nil {
				t.Errorf("%q accepted", s)
			}
		}
	}
}

// repeat is a client that solved none, not one that solves in the very visit,
// and not a bot.
func TestRepeat(t *testing.T) {
	const rep = `,"rep":{"unsolved":2,"solved":false}`
	at := func(min int, ip, more string) string { return visit(min, "h"+strconv.Itoa(min)+".gr", ip, more) }
	s := summarize(t, Query{By: []string{"host"}, SortBy: "repeat"},
		at(1, "203.0.113.1", `"chal":1`+rep),
		at(2, "203.0.113.2", `"chal":1,"chk":{"solves":1,"solves_in":1}`+rep),
		at(3, "203.0.113.3", `"chal":1`+rep), at(4, "203.0.113.3", `"chal":1,"chk":{"solves":1}`), // solved on another vhost
		at(5, "203.0.113.4", `"chal":1,"bot":true`+rep),
		at(6, "203.0.113.5", `"chal":1,"rep":{"unsolved":1,"solved":false}`),
		at(7, "203.0.113.6", `"chal":1,"rep":{"unsolved":5,"solved":true}`))
	if s.Total.Repeat != 1 || s.Top[0].Key["host"] != "h1.gr" || s.Top[0].Repeat != 1 || s.Top[1].Repeat != 0 {
		t.Errorf("%+v", s)
	}
}

// Past its limits the view says that its counts are low.
func TestLimits(t *testing.T) {
	var lines []string
	for i := 0; i < 10; i++ {
		lines = append(lines, visit(i, "h"+strconv.Itoa(i)+".gr", "203.0.113."+strconv.Itoa(i), `"chal":1`))
	}
	s := summarize(t, Query{By: []string{"host"}, MaxGroups: 4}, lines...)
	if s.Groups != 4 || s.Missed != (Missed{VisitsOverGroups: 6}) || s.Total.Clients != 10 {
		t.Errorf("%+v", s)
	}
	// a client already in the total, new to a group past the limit
	same := []string{visit(0, "a.gr", "203.0.113.1", `"chal":1`), visit(1, "a.gr", "203.0.113.1", `"chal":1`), visit(2, "b.gr", "203.0.113.1", `"chal":1`)}
	s = summarize(t, Query{By: []string{"host"}, MaxMembers: 6}, same...)
	if s.Total.Visits != 3 || s.Missed != (Missed{VisitsOverMembers: 1}) {
		t.Errorf("%+v", s)
	}
	var out bytes.Buffer
	if Print(&out, s); !strings.Contains(out.String(), "Left out: 1 visits past this view's limit") {
		t.Error(out.String())
	}
}

// withLog writes the ledger and its rotated files and points LogPath at them.
func withLog(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	prev := LogPath
	LogPath = filepath.Join(dir, "cfm.clients.log")
	t.Cleanup(func() { LogPath = prev })
	return dir
}

func write(t *testing.T, path string, mtime time.Time, lines ...string) {
	t.Helper()
	b := []byte(strings.Join(lines, "\n") + "\n")
	if strings.HasSuffix(path, ".gz") {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		_, _ = w.Write(b)
		_ = w.Close()
		b = z.Bytes()
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func TestRun(t *testing.T) {
	dir := withLog(t)
	ctx := context.Background()
	q := Query{By: []string{"host"}, Since: t0}
	if _, err := Run(ctx, q); !errors.Is(err, ErrNoLog) {
		t.Fatal(err)
	}
	at := func(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }
	free := `"chal":0`
	write(t, LogPath+"-20261227-080000.gz", at(-120), visit(-121, "old.gr", "203.0.113.1", free)) // before the window: not opened
	write(t, LogPath+"-20261227-100500.gz", at(5), visit(-1, "old.gr", "203.0.113.1", free), visit(0, "a.gr", "203.0.113.1", free))
	write(t, LogPath+"-20261227-101000", at(10), visit(6, "b.gr", "203.0.113.1", free))
	// the live file: large enough to seek in, with a line without its end
	var live []string
	for i := 0; i < 5000; i++ {
		live = append(live, visit(-60, "old.gr", "203.0.113.1", free))
	}
	for i := 0; i < 3; i++ {
		live = append(live, visit(11, "c.gr", "203.0.113.1", free))
	}
	live = append(live, `{"ts":"2026-12-27T10:12:00Z","host":"cut.gr"`)
	write(t, LogPath, at(12), live...)
	if err := os.Truncate(LogPath, int64(len(strings.Join(live, "\n")))); err != nil {
		t.Fatal(err)
	}
	s, err := Run(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, g := range s.Top {
		got[g.Key["host"]] = g.Visits
	}
	if fmt.Sprint(got) != "map[a.gr:1 b.gr:1 c.gr:3]" || s.Missed != (Missed{}) {
		t.Fatalf("%v %+v", got, s.Missed)
	}

	// a cancelled read is an error, never a short answer
	done, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Run(done, q); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	// so is a rotated file that does not read
	write(t, LogPath+"-20261227-100600.gz", at(6), "x")
	if err := os.Truncate(LogPath+"-20261227-100600.gz", 5); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(LogPath+"-20261227-100600.gz", at(6), at(6)); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(ctx, q); err == nil || !strings.Contains(err.Error(), dir) {
		t.Fatal(err)
	}
}

// A ledger with nothing from the window is "no ledger", never zero visits; one
// whose lines the filters leave out is an answer.
func TestRunNothingWritten(t *testing.T) {
	withLog(t)
	ctx := context.Background()
	q := Query{By: []string{"host"}, Since: t0}
	write(t, LogPath, t0, visit(-60, "old.gr", "203.0.113.1", `"chal":0`))
	if _, err := Run(ctx, q); !errors.Is(err, ErrNoLog) || !strings.Contains(err.Error(), "last written 2026-12-27T10:00:00Z") {
		t.Error(err)
	}
	if err := os.WriteFile(LogPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(ctx, q); !errors.Is(err, ErrNoLog) || !strings.Contains(err.Error(), "empty") {
		t.Error(err)
	}
	write(t, LogPath, t0, `{"ts":"2026-12-27T10:01:00Z","rep_since":"2026-12-26T10:00:00Z"}`)
	if s, err := Run(ctx, q); err != nil || s.Total.Visits != 0 {
		t.Error(s, err)
	}
}

// Every state logrotate leaves the files in counts each line once.
func TestRunDuringRotation(t *testing.T) {
	free := `"chal":0`
	a, b := visit(1, "a.gr", "203.0.113.1", free), visit(2, "b.gr", "203.0.113.1", free)
	now := t0.Add(time.Hour)
	check := func(t *testing.T, want string) {
		t.Helper()
		s, err := Run(context.Background(), Query{By: []string{"host"}, Since: t0})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]int64{}
		for _, g := range s.Top {
			got[g.Key["host"]] = g.Visits
		}
		if fmt.Sprint(got) != want {
			t.Errorf("%v, want %s", got, want)
		}
	}
	t.Run("the .gz half written", func(t *testing.T) {
		withLog(t)
		write(t, LogPath+"-1", now, a)
		write(t, LogPath+"-1.gz", now, a)
		if err := os.Truncate(LogPath+"-1.gz", 20); err != nil {
			t.Fatal(err)
		}
		write(t, LogPath, now, b)
		check(t, "map[a.gr:1 b.gr:1]")
	})
	t.Run("copied, not truncated yet", func(t *testing.T) {
		withLog(t)
		write(t, LogPath+"-1", now, a, b)
		write(t, LogPath, now, a, b)
		check(t, "map[a.gr:1 b.gr:1]")
		if err := os.Truncate(LogPath+"-1", 300); err != nil { // still copying
			t.Fatal(err)
		}
		check(t, "map[a.gr:1 b.gr:1]")
	})
	t.Run("rotated under the read", func(t *testing.T) {
		withLog(t)
		write(t, LogPath, now, a)
		before, err := files(t0)
		if err != nil {
			t.Fatal(err)
		}
		same := func(want bool) {
			t.Helper()
			after, err := files(t0)
			if err != nil || sameFiles(before, after) != want {
				t.Errorf("%v %v %v, want same=%v", before, after, err, want)
			}
			before = after
		}
		same(true)
		write(t, LogPath, now, a, b)
		same(true) // it only grew
		write(t, LogPath+"-1", now, a, b)
		same(true) // the copy is left out
		write(t, LogPath, now)
		same(false) // truncated: the copy is in
		write(t, LogPath+"-1", now, a)
		same(false)
		if err := os.Remove(LogPath + "-1"); err != nil {
			t.Fatal(err)
		}
		same(false)
	})
	// a log that rotates under every read is an error, not a guess
	t.Run("reads again", func(t *testing.T) {
		withLog(t)
		write(t, LogPath, now, a)
		n := 0
		betweenReads = func() {
			n++
			write(t, LogPath+"-"+strconv.Itoa(n), now, b)
		}
		defer func() { betweenReads = func() {} }()
		if _, err := Run(context.Background(), Query{By: []string{"host"}, Since: t0}); err == nil || n != 3 {
			t.Error(n, err)
		}
		betweenReads = func() {
			if n++; n == 4 {
				write(t, LogPath+"-9", now, b)
			}
		}
		check(t, "map[a.gr:1 b.gr:4]")
	})
}

// A line longer than any ledger line is skipped and said.
func TestRunLongLine(t *testing.T) {
	withLog(t)
	long := visit(1, "long.gr", "203.0.113.1", `"chal":0,"ua":"`+strings.Repeat("x", 3*maxLine)+`"`)
	write(t, LogPath, t0, visit(0, "a.gr", "203.0.113.1", `"chal":0`), long, visit(2, "b.gr", "203.0.113.1", `"chal":0`))
	s, err := Run(context.Background(), Query{By: []string{"host"}, Since: t0})
	if err != nil || s.Total.Visits != 2 || s.Missed != (Missed{LinesUndecoded: 1}) {
		t.Errorf("%+v %v", s, err)
	}
}

// seekSince never starts after the first line of the window, wherever that is,
// and skips most of the old part.
func TestSeekSince(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l")
	var b strings.Builder
	var starts []int64
	for i := 0; i < 6000; i++ { // ~1.2 MB, one line a minute; some without a time
		starts = append(starts, int64(b.Len()))
		if i%7 == 3 {
			b.WriteString("junk\n")
			continue
		}
		b.WriteString(visit(i, "a.gr", "203.0.113.1", `"chal":0,"ua":"`+strings.Repeat("x", i%90)+`"`) + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := -5; i < 6005; i += 13 {
		off, err := seekSince(f, t0.Add(time.Duration(i)*time.Minute).Format(time.RFC3339))
		if err != nil {
			t.Fatal(err)
		}
		first := int64(b.Len())
		if j := max(i, 0); j < len(starts) {
			first = starts[j]
		}
		if off > first || first-off > 2*maxLine {
			t.Fatalf("minute %d: start at %d, the window's first line at %d", i, off, first)
		}
		if off > 0 && b.String()[off-1] != '\n' {
			t.Fatalf("minute %d: %d is not a line's start", i, off)
		}
	}
}

func TestCLI(t *testing.T) {
	withLog(t)
	for _, args := range [][]string{{}, {"help"}, {"-h"}, {"--help"}, {"ja4", "--help"}, {"ja4", "host=a.gr", "help"}} {
		var out bytes.Buffer
		if err := RunCLI(args, &out); err != nil || !strings.Contains(out.String(), "usage: cfm visitors") || !strings.Contains(out.String(), "canvas") {
			t.Errorf("%q: %v %q", args, err, out.String())
		}
	}
	for _, args := range [][]string{
		{"ja4", "asn"}, {"ja4", "--last"}, {"ja4", "--last", "0"}, {"ja4", "--last", "15d"}, {"ja4", "--last", "-5m"}, {"ja4", "--top", "0"}, {"ja4", "--top", "501"},
		{"ja4", "--nope"}, {"nope"}, {"host=a.gr"}, {"ja4", "host="}, {"ja4", "--sort", "nope"},
	} {
		var out bytes.Buffer
		if err := RunCLI(args, &out); err == nil || errors.Is(err, ErrNoLog) || out.Len() != 0 {
			t.Errorf("%q: %v %q", args, err, out.String())
		}
	}
	if err := RunCLI([]string{"ja4"}, &bytes.Buffer{}); !errors.Is(err, ErrNoLog) {
		t.Error(err)
	}
	now := time.Now()
	line := strings.Replace(visit(0, "a.gr", "203.0.113.1", `"chal":0,"ua":"evil\u001b[2J\u202e"`), t0.Format(time.RFC3339), now.UTC().Format(time.RFC3339), 1)
	write(t, LogPath, now, line)
	var out bytes.Buffer
	if err := RunCLI([]string{"UA,asn", "--last=2d", "--top", "5", "host=a.gr"}, &out); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !strings.Contains(s, "evil?[2J? | AS45102 Alibaba US") || strings.Contains(s, "\x1b") {
		t.Error(s)
	}
	out.Reset()
	if err := RunCLI([]string{"cc", "--json"}, &out); err != nil || !strings.Contains(out.String(), `"visits": 1`) {
		t.Error(err, out.String())
	}
}

func BenchmarkAdd(b *testing.B) {
	z, _ := NewSummarizer(Query{By: []string{"ja4"}})
	line := []byte(visit(0, "a.gr", "203.0.113.1", `"chal":1,"ja4n":"t13d1516h2_8daaf6152771_cb7bf5808d99","ua":"`+strings.Repeat("x", 120)+`","chk":{"rejects":1,"sig":{"a":1,"b":2}}`))
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		z.Add(line)
	}
}
