package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestChromeMajor(t *testing.T) {
	cases := []struct {
		ua   string
		want int
	}{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36", 138},
		{"... Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0", 158},
		{"... CriOS/157.0.7000.1 Mobile/15E148", 157},
		{"Mozilla/5.0 (Macintosh) Version/18.0 Safari/605.1.15", 0},
		{"Chrome/9.0", 0}, // one digit: not a modern major
		{"", 0},
	}
	for _, c := range cases {
		if got := chromeMajor(c.ua); got != c.want {
			t.Errorf("chromeMajor(%q) = %d, want %d", c.ua, got, c.want)
		}
	}
}

func TestChromeCurrentTracker(t *testing.T) {
	var tr chromeCurrentTracker
	// No sample yet: unknown, and a no-input solve never feeds the sample.
	for i := 0; i < 2*chromeCurrentMin; i++ {
		if _, known := tr.observe(140, false); known {
			t.Fatalf("no-input solves made the median known")
		}
	}
	// 49 input solves at 158: still below the minimum.
	for i := 0; i < chromeCurrentMin-1; i++ {
		tr.observe(158, true)
	}
	if _, known := tr.observe(140, false); known {
		t.Fatalf("known below chromeCurrentMin")
	}
	// The 50th input solve reads the 49-sample (unknown), then joins it.
	if _, known := tr.observe(158, true); known {
		t.Fatalf("a solve measured against a sample that included itself")
	}
	lag, known := tr.observe(140, false)
	if !known || lag != 18 {
		t.Fatalf("lag = %d known=%v, want 18 true", lag, known)
	}
	if lag, known := tr.observe(160, false); !known || lag != -2 {
		t.Fatalf("ahead of the median: lag = %d known=%v, want -2", lag, known)
	}
	if _, known := tr.observe(0, true); known {
		t.Fatalf("a UA with no major got a lag")
	}
	// The ring is bounded: fill it past its size with 150 and the median moves.
	for i := 0; i < chromeCurrentRing+10; i++ {
		tr.observe(150, true)
	}
	if lag, _ := tr.observe(140, false); lag != 10 {
		t.Fatalf("after the ring wrapped, lag = %d, want 10", lag)
	}
}

func TestDevRepeatTracker(t *testing.T) {
	var tr devRepeatTracker
	t0 := time.Date(2026, 11, 28, 21, 0, 0, 0, time.UTC)
	k := "c28caa00|4|32|1|16.7"
	if n, ok := tr.observe(k, "79.196.35.46", t0); !ok || n != 1 {
		t.Fatalf("first = %d %v", n, ok)
	}
	// Same /24 again: still one network.
	if n, _ := tr.observe(k, "79.196.35.200", t0.Add(time.Minute)); n != 1 {
		t.Fatalf("same /24 = %d, want 1", n)
	}
	if n, _ := tr.observe(k, "92.209.154.130", t0.Add(2*time.Minute)); n != 2 {
		t.Fatalf("second /24 = %d, want 2", n)
	}
	// An IPv4-mapped address is its IPv4 /24.
	if n, _ := tr.observe(k, "::ffff:92.209.154.7", t0.Add(3*time.Minute)); n != 2 {
		t.Fatalf("mapped v4 = %d, want 2", n)
	}
	// IPv6 groups by /48.
	if n, _ := tr.observe(k, "2a02:587:1:2::1", t0.Add(4*time.Minute)); n != 3 {
		t.Fatalf("v6 = %d, want 3", n)
	}
	if n, _ := tr.observe(k, "2a02:587:1:ffff::9", t0.Add(4*time.Minute)); n != 3 {
		t.Fatalf("same /48 = %d, want 3", n)
	}
	// Another reading is counted on its own.
	if n, _ := tr.observe("c28caa00|8|8|1|16.7", "92.209.154.130", t0.Add(4*time.Minute)); n != 1 {
		t.Fatalf("other key = %d, want 1", n)
	}
	// Past the window the old networks drop out (the 79.196.35 /24 was last
	// seen at t0+1m).
	if n, _ := tr.observe(k, "5.5.5.5", t0.Add(11*time.Minute+time.Second)); n != 3 {
		t.Fatalf("after 79.196.35 expired = %d, want 3 (92.209.154, the v6 /48, 5.5.5)", n)
	}
	if _, ok := tr.observe(k, "not-an-ip", t0); ok {
		t.Fatalf("a bad address was counted")
	}
}

func TestDevRepeatTrackerCaps(t *testing.T) {
	var tr devRepeatTracker
	t0 := time.Date(2026, 11, 28, 21, 0, 0, 0, time.UTC)
	// The per-key network cap: networks past it still count for the solve.
	for i := 0; i < devRepeatMaxNets; i++ {
		tr.observe("k", fmt.Sprintf("10.%d.%d.1", i/256, i%256), t0)
	}
	if n, ok := tr.observe("k", "11.0.0.1", t0); !ok || n != devRepeatMaxNets+1 {
		t.Fatalf("past the per-key cap = %d %v, want %d", n, ok, devRepeatMaxNets+1)
	}
	// The key cap: a new key is refused while every key is live, and admitted
	// once the old ones have left the window.
	for i := 1; i < devRepeatMaxKeys; i++ {
		tr.observe(fmt.Sprintf("k%d", i), "1.1.1.1", t0)
	}
	if _, ok := tr.observe("new", "1.1.1.1", t0); ok {
		t.Fatalf("a new key was admitted to a full table")
	}
	if n, ok := tr.observe("new", "1.1.1.1", t0.Add(devRepeatWindow+time.Second)); !ok || n != 1 {
		t.Fatalf("after the sweep = %d %v, want 1 true", n, ok)
	}
}

func TestDeviceKeyAndInput(t *testing.T) {
	sig := (&humanitySignals{HC: iptr(4), DM: fptr(32), DPR: fptr(1), RAF: fptr(16.7), PTR: iptr(0), TCH: iptr(0), KEY: iptr(0)}).sigFields()
	if k := deviceKey("c28caa00", sig); k != "c28caa00|4|32|1|16.7" {
		t.Errorf("deviceKey = %q", k)
	}
	if sigInput(sig) {
		t.Errorf("all-zero ptr/tch/key read as input")
	}
	partial := (&humanitySignals{HC: iptr(8), KEY: iptr(2)}).sigFields()
	if k := deviceKey("", partial); k != "-|8|-|-|-" {
		t.Errorf("partial deviceKey = %q", k)
	}
	if !sigInput(partial) {
		t.Errorf("key:2 did not read as input")
	}
	if k := deviceKey("c28caa00", nil); k != "" {
		t.Errorf("no readings pooled as %q", k)
	}
}

func TestCorpusSuffixOnTheLines(t *testing.T) {
	s := ChallengeSolve{IP: "79.196.35.46", Host: "www.mathematica.gr", HumanityScored: true, V2Grain: "vhost",
		UALag: 20, UALagKnown: true, Dev24: 312, Dev24Known: true}
	if got := s.CorpusSuffix(); got != " ua_lag=20 dev24=312" {
		t.Fatalf("CorpusSuffix = %q", got)
	}
	if h := s.HumanitySuffix(); !strings.HasSuffix(h, " v2=vhost ua_lag=20 dev24=312") {
		t.Errorf("HumanitySuffix = %q, want the readings last", h)
	}
	if r := s.RejectLine(); !strings.HasSuffix(r, " ua_lag=20 dev24=312") {
		t.Errorf("RejectLine = %q, want the readings last", r)
	}
	// Unknown readings are absent, not zero.
	s.UALagKnown, s.Dev24Known = false, false
	if got := s.CorpusSuffix(); got != "" {
		t.Errorf("unknown readings rendered %q", got)
	}
	// An unscored solve renders no humanity field at all.
	u := ChallengeSolve{UALag: 3, UALagKnown: true}
	if got := u.CorpusSuffix(); got != "" {
		t.Errorf("unscored solve rendered %q", got)
	}
}
