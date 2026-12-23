package webdetector

import (
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
)

// The traffic mix keeps its keys for as long as its buckets live: none of
// them may be a piece of the log line it was read from, on the first request
// or a later one (a map write replaces the key).
func TestTrafficMix_KeysDoNotPinTheLogLine(t *testing.T) {
	line := strings.Clone("203.0.113.7 shop.gr mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0.0.0 " + strings.Repeat("x", 500))
	f := strings.SplitN(line, " ", 3)
	inLine := func(s string) bool { return pieceOf(s, line) }
	s := newTrafficMixStore()
	now := time.Now()
	rec := LogRec{IP: f[0], Host: f[1], UA: f[2], Method: "GET", URI: "/", Status: 200}
	if !inLine(rec.IP) || !inLine(rec.Host) {
		t.Fatal("precondition: the record is cut from the line")
	}
	// the class name is a piece of the line too: the store must not rely on
	// the caller to copy it
	for i := 0; i < 3; i++ {
		s.observe(rec, rec.Host, f[2][:7], now)
	}
	// ipkey.Client re-renders an ordinary address; a NAT64 one it returns as is
	line64 := strings.Clone("64:ff9b::7 " + strings.Repeat("x", 500))
	rec.IP = line64[:10]
	s.observe(rec, rec.Host, f[2][:7], now)
	seen := 0
	check := func(what, k string) {
		seen++
		if inLine(k) || pieceOf(k, line64) {
			t.Errorf("%s key %q pins the log line", what, k)
		}
	}
	for k := range s.ipState {
		check("ipState", k)
	}
	for _, b := range s.buckets {
		for k := range b.hosts {
			check("hosts", k)
		}
		for _, cm := range b.clients {
			for k, c := range cm {
				check("clients", k)
				for ip, n := range c.ips {
					check("client ips", ip)
					if want := map[string]int64{"203.0.113.7": 3, "64:ff9b::7": 1}[ip]; n != want {
						t.Errorf("%s counted %d times, want %d", ip, n, want)
					}
				}
				for h := range c.hosts {
					check("client hosts", h)
				}
			}
		}
	}
	if seen < 5 {
		t.Fatalf("only %d keys checked", seen)
	}
	runtime.KeepAlive(line)
	runtime.KeepAlive(line64)
}

// pieceOf reports whether s shares line's memory.
func pieceOf(s, line string) bool {
	p, b := uintptr(unsafe.Pointer(unsafe.StringData(s))), uintptr(unsafe.Pointer(unsafe.StringData(line)))
	return len(s) > 0 && p >= b && p < b+uintptr(len(line))
}

// The challenge event ring and the per-IP rows keep their strings for hours
// to days, and are fed the same pieces of a log line.
func TestChallengeAPIStore_DoesNotPinTheLogLine(t *testing.T) {
	line := strings.Clone("203.0.113.7 shop.gr /cart " + strings.Repeat("x", 500))
	f := strings.SplitN(line, " ", 4)
	s := NewChallengeAPIStore(10)
	for i := 0; i < 2; i++ {
		s.RecordIPChallenge(f[0], f[1], "R", f[2], "GET", 200, time.Minute)
	}
	st := s.ips["203.0.113.7"]
	if st == nil || st.Host != "shop.gr" || st.LastURI != "/cart" || s.size != 2 || s.events[1].IP != "203.0.113.7" || s.events[1].Host != "shop.gr" {
		t.Fatalf("row %+v events %+v", st, s.events[:2])
	}
	for k := range s.ips {
		if pieceOf(k, line) {
			t.Error("the row's key pins the line")
		}
	}
	for what, v := range map[string]string{"row ip": st.IP, "row host": st.Host, "row uri": st.LastURI,
		"event ip": s.events[1].IP, "event host": s.events[1].Host} {
		if pieceOf(v, line) {
			t.Errorf("%s pins the line", what)
		}
	}
	// every other writer of the ring, whose strings it does not copy itself
	s.addEvent(ChallengeEvent{Type: "auto_on", Host: f[1], IP: f[0]})
	if ev := s.events[2]; ev.Host != "shop.gr" || ev.IP != "203.0.113.7" || pieceOf(ev.Host, line) || pieceOf(ev.IP, line) {
		t.Errorf("addEvent keeps the caller's strings: %+v", ev)
	}
	runtime.KeepAlive(line)
}
