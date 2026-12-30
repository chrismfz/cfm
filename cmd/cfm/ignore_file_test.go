package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"cfm/internal/filewatch"
	"cfm/internal/proxyipfilter"
)

// fakeIgnoreSets is nft's ignore_* sets: element -> timeout (0 = none).
type fakeIgnoreSets struct {
	hosts, nets map[string]time.Duration
	writes      int
	addErr      error
	listErr     error
}

func newFakeIgnoreSets() *fakeIgnoreSets {
	return &fakeIgnoreSets{hosts: map[string]time.Duration{}, nets: map[string]time.Duration{}}
}

func (f *fakeIgnoreSets) add(m map[string]time.Duration, k string, ttl *time.Duration) error {
	f.writes++
	if f.addErr != nil {
		return f.addErr
	}
	if _, has := m[k]; has {
		return nil // as nftlib: an element that is there keeps its timeout
	}
	if n, err := netip.ParsePrefix(k); err == nil {
		for o := range m {
			if p, err := netip.ParsePrefix(o); err == nil && p.Overlaps(n) {
				return fmt.Errorf("%s: interval overlaps with an existing one", k)
			}
		}
	}
	m[k] = 0
	if ttl != nil {
		m[k] = *ttl
	}
	return nil
}
func (f *fakeIgnoreSets) AddIgnore(ip net.IP, ttl *time.Duration) error {
	return f.add(f.hosts, ip.String(), ttl)
}
func (f *fakeIgnoreSets) RemoveIgnore(ip net.IP) error { delete(f.hosts, ip.String()); return nil }
func (f *fakeIgnoreSets) AddIgnoreNet(c string, ttl *time.Duration) error {
	return f.add(f.nets, c, ttl)
}
func (f *fakeIgnoreSets) RemoveIgnoreNet(c string) error {
	// nft lists a one-address network as the address.
	delete(f.nets, strings.TrimSuffix(strings.TrimSuffix(c, "/32"), "/128"))
	delete(f.nets, c)
	return nil
}
func (f *fakeIgnoreSets) ListSetElementsRaw(set string) ([]string, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	m := f.hosts
	if strings.HasSuffix(set, "_nets") {
		m = f.nets
	}
	var out []string
	for k := range m {
		if strings.Contains(k, ":") == strings.Contains(set, "v6") {
			out = append(out, k)
		}
	}
	return out, nil
}
func (f *fakeIgnoreSets) all() string {
	var out []string
	for _, m := range []map[string]time.Duration{f.hosts, f.nets} {
		for k, d := range m {
			if d != 0 {
				k += " " + d.String()
			}
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func newTestIgnoreFile(t *testing.T) (f *ignoreFile, be *fakeIgnoreSets, write func(string), logs *[]string, clock *time.Time) {
	t.Helper()
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	be, logs = newFakeIgnoreSets(), &[]string{}
	now := time.Now().Truncate(time.Second)
	clock = &now
	f = newIgnoreFile(be, func(s string, a ...any) { *logs = append(*logs, fmt.Sprintf(s, a...)) })
	f.now = func() time.Time { return *clock }
	path := filepath.Join(t.TempDir(), "cfm.ignore")
	write = func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		f.apply(path)
	}
	return f, be, write, logs, clock
}

func ignored(ip string) bool { return len(proxyipfilter.NoBan(ip)) > 0 }

func TestIgnoreFile_SparesFromEveryAutomaticBan(t *testing.T) {
	_, be, write, _, _ := newTestIgnoreFile(t)
	write("# comment\n192.0.2.10 # office\n198.51.100.0/24\n2001:db8:1::5\n2001:db8:2::/48\n203.0.113.4/32\nnot-an-ip\n")
	for _, ip := range []string{"192.0.2.10", "198.51.100.77", "2001:db8:1::5", "2001:db8:2:9::1", "203.0.113.4"} {
		if got := proxyipfilter.NoBan(ip); len(got) != 1 || got[0] != "cfm.ignore" {
			t.Errorf("NoBan(%s) = %v", ip, got)
		}
	}
	if ignored("192.0.2.11") || ignored("203.0.113.5") {
		t.Error("an address the file does not list is ignored")
	}
	// Neither an allow nor a block.
	if a := proxyipfilter.Allows("192.0.2.10"); a != nil {
		t.Errorf("cfm.ignore is an allow source: %v", a)
	}
	if v := proxyipfilter.Check("192.0.2.10"); v.Listed() {
		t.Errorf("cfm.ignore is a block source: %+v", v)
	}
	if !proxyipfilter.NoBanOverlaps(netip.MustParsePrefix("2001:db8:1::/64")) {
		t.Error("the /64 of a listed address can be banned whole")
	}
	want := "192.0.2.10,198.51.100.0/24,2001:db8:1::5,2001:db8:2::/48,203.0.113.4"
	if got := be.all(); got != want {
		t.Errorf("nft holds %s, want %s", got, want)
	}
	// Beside a feed: each names itself.
	proxyipfilter.PrepareNoBanFeed("MYIGNORE", []string{"192.0.2.10"}, nil).Publish()
	if got := fmt.Sprint(proxyipfilter.NoBan("192.0.2.10")); got != "[cfm.ignore feed:MYIGNORE]" {
		t.Errorf("NoBan = %s", got)
	}
}

func TestIgnoreFile_FollowsTheFile(t *testing.T) {
	_, be, write, logs, _ := newTestIgnoreFile(t)
	// What an earlier daemon left in the sets, which outlive it.
	be.hosts["192.0.2.99"], be.nets["198.51.100.0/24"], be.nets["203.0.113.9"] = 0, 0, 0
	write("192.0.2.10\n192.0.2.11\n")
	if got := be.all(); got != "192.0.2.10,192.0.2.11" {
		t.Fatalf("nft holds %s", got)
	}
	if len(*logs) != 3 {
		t.Errorf("a removal is not logged: %q", *logs)
	}
	n := be.writes
	write("192.0.2.11 # still here\n")
	if ignored("192.0.2.10") || !ignored("192.0.2.11") || be.all() != "192.0.2.11" {
		t.Fatalf("after a removed line: nft %s", be.all())
	}
	if be.writes != n {
		t.Errorf("an unchanged line was written to nft again (%d writes)", be.writes-n)
	}
	write("")
	if ignored("192.0.2.11") || be.all() != "" {
		t.Fatalf("an empty file leaves %s", be.all())
	}
}

func TestIgnoreFile_UnreadableChangesNothing(t *testing.T) {
	f, be, write, logs, _ := newTestIgnoreFile(t)
	write("192.0.2.10\n")
	f.apply(t.TempDir()) // a directory: a read error, not an absent file
	if !ignored("192.0.2.10") || be.all() != "192.0.2.10" || len(*logs) != 1 {
		t.Fatalf("nft %s logs %q", be.all(), *logs)
	}
}

// The watcher says nothing of a file that is gone: due does, once, and not for
// the moment an editor takes to replace it.
func TestIgnoreFile_Deleted(t *testing.T) {
	f, be, write, _, _ := newTestIgnoreFile(t)
	write("192.0.2.10\n")
	path := filepath.Join(t.TempDir(), "cfm.ignore")
	w := filewatch.New(path)
	tick := func() bool {
		_, ch := w.Changed()
		if !f.due(path, ch) {
			return false
		}
		f.apply(path)
		return true
	}
	save := func() {
		if err := os.WriteFile(path, []byte("192.0.2.10\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	save()
	if !tick() || tick() {
		t.Fatal("applied other than once for one save")
	}
	_ = os.Remove(path)
	if tick() {
		t.Fatal("a file missing for one check was taken for deleted")
	}
	save()
	if !tick() || !ignored("192.0.2.10") {
		t.Fatal("the replaced file is not in force")
	}
	_ = os.Remove(path)
	if tick(); !tick() || ignored("192.0.2.10") || be.all() != "" {
		t.Fatal("a deleted file still ignores")
	}
	if tick() {
		t.Fatal("applied again for the same deletion")
	}
}

// nft refuses overlapping networks in one set: the old one goes before the new
// comes, and of two nested lines the wider is written.
func TestIgnoreFile_OverlappingNetworks(t *testing.T) {
	_, be, write, logs, _ := newTestIgnoreFile(t)
	for _, step := range []struct{ body, want string }{
		{"10.1.0.0/16\n", "10.1.0.0/16"},
		{"10.0.0.0/8\n", "10.0.0.0/8"},
		{"10.1.0.0/16\n", "10.1.0.0/16"},
		{"10.1.0.0/16\n10.0.0.0/8\n10.1.2.3\n", "10.0.0.0/8,10.1.2.3"},
		{"10.1.0.0/16\n10.1.2.3\n", "10.1.0.0/16,10.1.2.3"},
	} {
		write(step.body)
		if got := be.all(); got != step.want {
			t.Fatalf("file %q: nft holds %s, want %s", step.body, got, step.want)
		}
		if !ignored("10.1.9.9") {
			t.Fatalf("file %q: 10.1.9.9 not ignored", step.body)
		}
	}
	for _, l := range *logs {
		if strings.Contains(l, "overlap") {
			t.Error(l)
		}
	}
}

// Of two lines for one address the longer holds, whichever comes last, and a
// line that loses its ttl= loses the timeout in nft.
func TestIgnoreFile_DuplicateLines(t *testing.T) {
	for _, body := range []string{"192.0.2.1 ttl=1h\n192.0.2.1\n", "192.0.2.1\n192.0.2.1/32 ttl=1h\n"} {
		_, be, write, _, _ := newTestIgnoreFile(t)
		write("192.0.2.1 ttl=1h\n")
		if be.all() != "192.0.2.1 1h0m0s" {
			t.Fatalf("nft holds %s", be.all())
		}
		write(body)
		if be.all() != "192.0.2.1" {
			t.Errorf("file %q: nft holds %s", body, be.all())
		}
	}
}

// nft failing must not take the list from the detectors, is retried at the
// next change, and never prunes on a failed read.
func TestIgnoreFile_NFTFailure(t *testing.T) {
	_, be, write, _, _ := newTestIgnoreFile(t)
	be.addErr = errors.New("nft: busy")
	write("192.0.2.10\n")
	if !ignored("192.0.2.10") {
		t.Fatal("nft's failure lost the entry")
	}
	be.addErr = nil
	write("192.0.2.10\n192.0.2.11\n")
	if got := be.all(); got != "192.0.2.10,192.0.2.11" {
		t.Fatalf("not retried: nft holds %s", got)
	}
	be.listErr = errors.New("x")
	write("192.0.2.11\n")
	if got := be.all(); got != "192.0.2.10,192.0.2.11" || ignored("192.0.2.10") {
		t.Fatalf("nft holds %s", got)
	}
}

func TestIgnoreFile_Times(t *testing.T) {
	_, be, write, _, clock := newTestIgnoreFile(t)
	past, later := clock.Add(-time.Hour).UTC().Format(time.RFC3339), clock.Add(2*time.Hour).UTC().Format(time.RFC3339)
	body := "192.0.2.1 until=" + past + "\n192.0.2.2 until=" + later + "\n192.0.2.3 ttl=30m\n"
	write(body)
	// An until= that has passed was once written as a permanent entry.
	if ignored("192.0.2.1") || !ignored("192.0.2.2") || !ignored("192.0.2.3") {
		t.Fatal("wrong entries in force")
	}
	if got := be.all(); got != "192.0.2.2 2h0m0s,192.0.2.3 30m0s" {
		t.Fatalf("nft holds %s", got)
	}
	// Another line changes 40 minutes later: the ttl= does not start over.
	*clock = clock.Add(40 * time.Minute)
	delete(be.hosts, "192.0.2.3") // nft timed it out
	write(body + "192.0.2.4\n")
	if ignored("192.0.2.3") || !ignored("192.0.2.2") || !ignored("192.0.2.4") {
		t.Fatal("a ttl= started over, or its neighbours were lost")
	}
}

func TestIgnoreFile_TooWide(t *testing.T) {
	_, be, write, logs, _ := newTestIgnoreFile(t)
	write("0.0.0.0/0\n::/0\n10.0.0.0/7\n10.0.0.0/8\n")
	if ignored("192.0.2.1") || ignored("2001:db8::1") || !ignored("10.1.1.1") || be.all() != "10.0.0.0/8" || len(*logs) != 3 {
		t.Fatalf("nft %s logs %q", be.all(), *logs)
	}
}

// A time that does not parse must not make the line permanent, unseen.
func TestIgnoreFile_BadTime(t *testing.T) {
	_, be, write, logs, _ := newTestIgnoreFile(t)
	write("192.0.2.1 until=2027-01-31\n192.0.2.2 ttl=2days\n192.0.2.3 ttl=0s\n192.0.2.4 untill=2027-01-31T00:00:00Z\n" +
		"192.0.2.5 # until=when he says\n198.51.100.0/24 until=\n192.0.2.6 ttl=1h\n")
	if got := be.all(); got != "192.0.2.5,192.0.2.6 1h0m0s" || !ignored("192.0.2.5") || ignored("192.0.2.1") || ignored("198.51.100.1") {
		t.Fatalf("nft holds %s", got)
	}
	if len(*logs) != 5 || !strings.Contains((*logs)[0], "line 1") {
		t.Fatalf("logs %q", *logs)
	}
}

// The shipped file parses, and lists only what it always did.
func TestIgnoreFile_StockFile(t *testing.T) {
	f, be, _, logs, _ := newTestIgnoreFile(t)
	f.apply("../../configs/cfm.ignore")
	if be.all() != "1.1.1.1,8.8.8.8" || len(*logs) != 0 {
		t.Fatalf("nft %s logs %q", be.all(), *logs)
	}
}

// Under a second left is a second in nft, never 0s, which nft takes as
// permanent.
func TestIgnoreFile_UnderASecondLeft(t *testing.T) {
	_, be, write, _, clock := newTestIgnoreFile(t)
	end := clock.Add(time.Hour)
	*clock = end.Add(-300 * time.Millisecond)
	write("192.0.2.1 until=" + end.UTC().Format(time.RFC3339) + "\n")
	if got := be.all(); got != "192.0.2.1 1s" {
		t.Fatalf("nft holds %q, want 192.0.2.1 for 1s", got)
	}
}
