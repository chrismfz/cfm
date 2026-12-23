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
	inLine := func(s string) bool {
		p, b := uintptr(unsafe.Pointer(unsafe.StringData(s))), uintptr(unsafe.Pointer(unsafe.StringData(line)))
		return len(s) > 0 && p >= b && p < b+uintptr(len(line))
	}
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
	seen := 0
	check := func(what, k string) {
		seen++
		if inLine(k) {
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
					if n != 3 {
						t.Errorf("%s counted %d times, want 3", ip, n)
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
}
