package webdetector

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
)

// withClientRepeat swaps in a fresh store at a file of its own.
func withClientRepeat(t *testing.T) *clientRepeatT {
	t.Helper()
	prev, prevPath := clientRepeat, ClientRepeatPath
	clientRepeat, ClientRepeatPath = newClientRepeat(), filepath.Join(t.TempDir(), "client_repeat.bin")
	t.Cleanup(func() { clientRepeat, ClientRepeatPath = prev, prevPath })
	return clientRepeat
}

func repeatOf(l *repeatLine) string {
	if l == nil {
		return "-"
	}
	return fmt.Sprintf("%d/%d %v %v", l.Unsolved, l.HalfDays, l.Solved, l.SolvedIn)
}

// binStart is a time at the start of a 12-hour period.
var binStart = time.Unix(41600*int64(clientRepeatBin/time.Second), 0).UTC()

func TestClientRepeat_Window(t *testing.T) {
	r := withClientRepeat(t)
	const ip = "203.0.113.5"
	want := func(at time.Time, w string) {
		t.Helper()
		if got := repeatOf(r.prior(ip, at)); got != w {
			t.Fatalf("at %s: %s, want %s", at, got, w)
		}
	}
	want(binStart, "-")
	r.note(ip, binStart, binStart, false, false)
	r.note(ip, binStart.Add(time.Hour), binStart.Add(time.Hour), false, false)
	want(binStart.Add(2*time.Hour), "2/1 false false") // one burst, one half day
	r.note(ip, binStart.Add(25*time.Hour), binStart.Add(25*time.Hour), false, false)
	want(binStart.Add(26*time.Hour), "3/2 false false")
	r.note(ip, binStart.Add(37*time.Hour), binStart.Add(37*time.Hour), true, false)
	want(binStart.Add(37*time.Hour), "3/2 true false")
	r.note(ip, binStart.Add(49*time.Hour), binStart.Add(49*time.Hour), true, true)
	want(binStart.Add(49*time.Hour), "3/2 true true")
	// an older visit closing late goes to its own period, not the newest
	r.note(ip, binStart.Add(2*time.Hour), binStart.Add(49*time.Hour), false, false)
	want(binStart.Add(49*time.Hour), "4/2 true true")
	// the first period is in the window until 84 h, out after
	want(binStart.Add(84*time.Hour-time.Second), "4/2 true true")
	want(binStart.Add(84*time.Hour), "1/1 true true")
	want(binStart.Add((37+84)*time.Hour), "0/0 true true") // the 49 h solve is left
	want(binStart.Add((49+84)*time.Hour), "-")
	// a visit older than the whole window changes nothing
	r.note(ip, binStart.Add(-84*time.Hour), binStart.Add(49*time.Hour), false, false)
	want(binStart.Add(49*time.Hour), "4/2 true true")
	// the count saturates
	for i := 0; i < 300; i++ {
		r.note("203.0.113.6", binStart, binStart, false, false)
	}
	if got := repeatOf(r.prior("203.0.113.6", binStart)); got != "255/1 false false" {
		t.Fatal(got)
	}
}

// An IPv6 client is its /64; no two kinds of key meet.
func TestClientRepeat_Key(t *testing.T) {
	r := withClientRepeat(t)
	r.note("2001:db8:1:2::9", binStart, binStart, false, false)
	if got := repeatOf(r.prior("2001:db8:1:2:ffff::1", binStart)); got != "1/1 false false" {
		t.Fatal(got)
	}
	for _, ip := range []string{"2001:db8:1:3::9", "0.0.0.1", "not an ip", ""} {
		if got := r.prior(ip, binStart); got != nil {
			t.Fatalf("%q: %+v", ip, got)
		}
	}
	r.note("not an ip", binStart, binStart, false, false)
	if r.clients() != 1 {
		t.Fatalf("%d clients", r.clients())
	}
	v4, _ := repeatKey("203.0.113.5")
	if m, _ := repeatKey("::ffff:203.0.113.5"); v4 != 0xcb007105 || m != v4 {
		t.Fatalf("%x %x", v4, m)
	}
	if ll, ok := repeatKey("fe80::1"); !ok || ll>>56 != 0xfe { // ungrouped: a whole address
		t.Fatalf("%x %v", ll, ok)
	}
}

// Full: expired clients make room, live ones are never dropped for a new one,
// and what is not counted is said.
func TestClientRepeat_Full(t *testing.T) {
	r := withClientRepeat(t)
	r.max = 1
	fill := func(at time.Time) {
		for i := 0; i < 400; i++ {
			r.note(fmt.Sprintf("203.0.%d.%d", i/250, i%250+1), at, at, false, false)
		}
	}
	fill(binStart)
	if n := r.clients(); n != clientRepeatShards {
		t.Fatalf("%d clients in %d shards of 1", n, clientRepeatShards)
	}
	r.since.Store(binStart.Unix())
	s := r.status(binStart.Add(time.Hour))
	if s != `{"ts":"`+binStart.Add(time.Hour).Format(time.RFC3339)+`","rep_since":"`+binStart.Format(time.RFC3339)+`","rep_clients":16,"rep_dropped":384,"rep_refused":0}` {
		t.Fatal(s)
	}
	if s := r.status(binStart.Add(90 * time.Minute)); s != "" { // once an hour
		t.Fatal(s)
	}
	later := binStart.Add(100 * time.Hour)
	fill(later)
	if n := r.clients(); n != clientRepeatShards || r.dropped.Load() != 384 {
		t.Fatalf("%d clients, %d dropped", n, r.dropped.Load())
	}
	for i := range r.shards {
		for _, e := range r.shards[i].m {
			if e.bin != repeatBin(later) {
				t.Fatalf("an expired client kept its place: %+v", e)
			}
		}
	}
}

func TestClientRepeat_SaveLoad(t *testing.T) {
	r := withClientRepeat(t)
	now := time.Now()
	r.note("203.0.113.5", now.Add(-13*time.Hour), now.Add(-13*time.Hour), false, false)
	r.note("203.0.113.5", now, now, true, true)
	r.note("2001:db8::1", now, now, false, false)
	r.note("203.0.113.7", now.Add(-100*time.Hour), now.Add(-100*time.Hour), false, false) // expired
	if err := SaveClientRepeat(true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ClientRepeatPath); !os.IsNotExist(err) {
		t.Fatalf("saved before the load: %v", err)
	}
	r.loaded.Store(true)
	since := now.Add(-50 * time.Hour).Unix()
	r.since.Store(since)
	if err := SaveClientRepeat(true); err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(ClientRepeatPath)
	if err != nil || len(file) != clientRepeatHead+2*clientRepeatRec+4 {
		t.Fatalf("%d bytes, %v", len(file), err)
	}
	fresh := func() { clientRepeat = newClientRepeat() }

	fresh()
	if n, err := LoadClientRepeat(); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	if got := repeatOf(clientRepeat.prior("203.0.113.5", now)); got != "1/1 true true" {
		t.Fatal(got)
	}
	if got := clientRepeat.since.Load(); got != since {
		t.Fatalf("since %d, want %d", got, since)
	}

	// after a long stop, or without a clean one, the counts stay but rep_since
	// is the load's (0 here: decode leaves it)
	// (never saved before now: encode drops what is booked in a later half day)
	for name, c := range map[string]struct {
		file []byte
		load time.Time
	}{
		"long stop": {r.encode(now, true), now.Add(6 * time.Minute)},
		"crash":     {r.encode(now, false), now.Add(time.Second)},
		"ahead":     {r.encode(now.Add(time.Minute), true), now},
	} {
		fresh()
		if n, err := clientRepeat.decode(c.file, c.load); n != 2 || err != nil || clientRepeat.since.Load() != 0 {
			t.Fatal(name, n, err, clientRepeat.since.Load())
		}
	}

	// damaged in any byte, cut, or another version: refused, then replaced
	for name, bad := range map[string][]byte{
		"empty":   {},
		"cut":     file[:len(file)-1],
		"flipped": append(append([]byte{}, file[:40]...), append([]byte{file[40] ^ 1}, file[41:]...)...),
		"version": append([]byte("cfmrep9\n"), file[8:]...),
	} {
		fresh()
		if err := os.WriteFile(ClientRepeatPath, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if n, err := LoadClientRepeat(); n != 0 || err == nil || clientRepeat.clients() != 0 {
			t.Fatalf("%s: %d %v", name, n, err)
		}
		if clientRepeat.since.Load() < now.Unix() {
			t.Fatalf("%s: since not reset", name)
		}
		if err := SaveClientRepeat(true); err != nil {
			t.Fatal(err)
		}
		if n, err := LoadClientRepeat(); n != 0 || err != nil {
			t.Fatalf("%s: not replaced: %d %v", name, n, err)
		}
	}

	// unreadable (here a directory): never overwritten
	fresh()
	if err := os.Remove(ClientRepeatPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ClientRepeatPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientRepeat(); err == nil {
		t.Fatal("read a directory")
	}
	if clientRepeat.loaded.Load() {
		t.Fatal("a save would replace a file that could not be read")
	}
}

// The ledger end to end: an unsolved visit is on the next line, wherever that
// visit is, never on its own; a solve is seen, a late one too; a line the
// budget refuses still counts.
func TestClientRepeat_Ledger(t *testing.T) {
	l, lines := withClientLedger(t) // a fresh store too
	const ip = "203.0.113.5"
	chal := LogRec{IP: ip, Method: "get", URI: "/", Status: 302, UA: "mozilla/5.0", UpstreamName: "cfm_challenge"}
	page := LogRec{IP: ip, Method: "get", URI: "/", Status: 200, UA: "mozilla/5.0"}
	reps := func() string {
		t.Helper()
		var out []string
		for _, s := range *lines {
			var c clientLine
			if err := json.Unmarshal([]byte(s), &c); err != nil {
				t.Fatal(err)
			}
			if c.IP != "" {
				out = append(out, c.Host+" "+repeatOf(c.Rep))
			}
		}
		*lines = nil
		return strings.Join(out, "; ")
	}
	at := binStart
	step := func(rec LogRec, host string) {
		at = at.Add(time.Hour)
		l.observe(rec, host, at)
		l.flush(at.Add(clientLedgerIdle), nil)
	}
	step(chal, "a.gr")
	if got := reps(); got != "a.gr -" { // never its own challenge
		t.Fatal(got)
	}
	step(page, "b.gr") // not challenged: reads, does not count
	step(chal, "b.gr")
	step(page, "a.gr")
	if got := reps(); got != "b.gr 1/1 false false; b.gr 1/1 false false; a.gr 2/1 false false" {
		t.Fatal(got)
	}

	// two visits open together do not see each other
	at = at.Add(time.Hour)
	l.observe(chal, "a.gr", at)
	l.observe(chal, "b.gr", at)
	l.flush(at.Add(clientLedgerIdle), nil)
	if got := reps(); got != "a.gr 2/1 false false; b.gr 2/1 false false" && got != "b.gr 2/1 false false; a.gr 2/1 false false" {
		t.Fatal(got)
	}

	// a visit that ends in a solve is solved, not unsolved
	at = at.Add(time.Hour)
	l.observe(chal, "a.gr", at)
	l.noteOutcome(outcomeRejected, &ChallengeSolve{Scope: "web", Host: "a.gr", IP: ip}, nil, at)
	l.noteOutcome(outcomeSolved, &ChallengeSolve{Scope: "web", Host: "a.gr", IP: ip}, nil, at)
	l.flush(at.Add(clientLedgerIdle), nil)
	step(page, "a.gr")
	if got := reps(); got != "a.gr 4/1 false false; a.gr 4/1 true false" {
		t.Fatal(got)
	}

	// a solve after the visit closed, and a reject, which is none
	late := &ChallengeSolve{Scope: "web", Host: "c.gr", IP: "203.0.113.9", HumanityInput: core.HumanityInputSome}
	l.noteOutcome(outcomeRejected, late, nil, at)
	if clientRepeat.prior(late.IP, at) != nil {
		t.Fatal("a late reject was booked")
	}
	l.noteOutcome(outcomeSolved, late, nil, at)
	if got := repeatOf(clientRepeat.prior(late.IP, at)); got != "0/0 true true" {
		t.Fatal(got)
	}

	// no line budget left: still counted
	busy := chal
	busy.IP = "203.0.113.10"
	at = at.Add(time.Hour)
	l.observe(busy, "a.gr", at)
	now := at.Add(clientLedgerIdle)
	l.minute, l.spent = now.Truncate(time.Minute), clientLedgerPerMin
	l.flush(now, nil)
	if got := repeatOf(clientRepeat.prior(busy.IP, now)); got != "1/1 false false" {
		t.Fatal(got)
	}
}

// A log line from the future is booked now, and a client booked while the
// clock was ahead does not stay frozen.
func TestClientRepeat_ClockAhead(t *testing.T) {
	r := withClientRepeat(t)
	const ip = "203.0.113.5"
	later := binStart.Add(30 * 24 * time.Hour)
	r.note(ip, later, binStart, false, false) // the line's time
	r.note(ip, binStart, binStart, false, false)
	if got := repeatOf(r.prior(ip, binStart)); got != "2/1 false false" {
		t.Fatal(got)
	}
	r.note(ip, later, later, false, false) // the node's own clock
	r.note(ip, binStart, binStart, false, false)
	if got := repeatOf(r.prior(ip, binStart)); got != "1/1 false false" {
		t.Fatal(got)
	}
	r.note(ip, later, later, false, false)
	r.encode(binStart, false) // every save prunes
	if r.clients() != 0 {
		t.Fatal("kept a client booked in the future")
	}
}

// flush writes the status line once an hour, with what the ledger's caps
// refused, and none while the ledger is off or the store has no start.
func TestClientRepeat_StatusLine(t *testing.T) {
	l, lines := withClientLedger(t)
	status := func(at time.Time) (n int, last string) {
		*lines = nil
		l.flush(at, nil)
		for _, s := range *lines {
			if strings.Contains(s, `"rep_since"`) {
				n, last = n+1, s
			}
		}
		return n, last
	}
	if n, _ := status(binStart); n != 0 {
		t.Fatal("a status line without a start")
	}
	clientRepeat.since.Store(binStart.Unix())
	for i := 0; i < clientLedgerPerClient+3; i++ {
		l.observe(LogRec{IP: "203.0.113.5", Method: "get", URI: "/", Status: 200}, fmt.Sprintf("h%d.gr", i), binStart)
	}
	if n, s := status(binStart); n != 1 || !strings.Contains(s, `"rep_refused":3}`) {
		t.Fatal(n, s)
	}
	if n, _ := status(binStart.Add(59 * time.Minute)); n != 0 {
		t.Fatal("twice in an hour")
	}
	ConfigureClientLedger(false)
	if n, _ := status(binStart.Add(time.Hour)); n != 0 {
		t.Fatal("written while off")
	}
	ConfigureClientLedger(true)
	if n, s := status(binStart.Add(2 * time.Hour)); n != 1 || !strings.Contains(s, `"rep_refused":0}`) {
		t.Fatal(n, s)
	}
}

// CLIENT_LEDGER off: nothing is saved, and back on the counts are complete
// only from then.
func TestClientRepeat_Off(t *testing.T) {
	withClientLedger(t)
	r := withClientRepeat(t)
	r.loaded.Store(true)
	r.since.Store(1)
	ConfigureClientLedger(true) // a reload with no change
	if r.since.Load() != 1 {
		t.Fatal("a reload reset since")
	}
	ConfigureClientLedger(false)
	if err := SaveClientRepeat(true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ClientRepeatPath); !os.IsNotExist(err) {
		t.Fatal("saved while off")
	}
	ConfigureClientLedger(true)
	if r.since.Load() <= 1 {
		t.Fatal("since not moved")
	}
}

// The daemon loads the store before the detectors (the log tailers) start, and
// saves it on a stop.
func TestClientRepeat_Wired(t *testing.T) {
	read := func(file string) string {
		b, err := os.ReadFile("../../cmd/cfm/" + file)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	main := read("main.go")
	load, start := strings.Index(main, "startClientRepeatPersist(ctx)"), strings.Index(main, `step("initial:detectorsStart")`)
	if load < 0 || start < load {
		t.Errorf("load at %d, detectors at %d", load, start)
	}
	if !strings.Contains(read("ttlban_persist.go"), "saveClientRepeatOnShutdown(sig.String())") {
		t.Error("not saved on a stop")
	}
}

func BenchmarkClientRepeatEncode(b *testing.B) {
	r := newClientRepeat()
	for i := 0; i < 640000; i++ {
		r.note(fmt.Sprintf("%d.%d.%d.7", 1+i>>16, i>>8&255, i&255), binStart, binStart, false, false)
	}
	b.ReportAllocs()
	for b.Loop() {
		r.encode(binStart, false)
	}
}
