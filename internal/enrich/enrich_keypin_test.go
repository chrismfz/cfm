package enrich

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"unsafe"
)

// inside reports whether s is a piece of buf (shares its memory).
func inside(s, buf string) bool {
	p, b := uintptr(unsafe.Pointer(unsafe.StringData(s))), uintptr(unsafe.Pointer(unsafe.StringData(buf)))
	return len(s) > 0 && p >= b && p < b+uintptr(len(buf))
}

// Neither cache keeps the caller's string: an IP cut out of a request line
// must not hold the line for as long as the entry lives. What the cache
// answers for that IP is unchanged.
func TestLookupKeyDoesNotPinTheCallersString(t *testing.T) {
	e, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()

	// The PTR comes from the persistent store, so no DNS query is made and
	// Lookup writes both caches.
	store, err := openPTRStore(t.TempDir()+"/ptr.db", ptrCacheTTL)
	if err != nil {
		t.Fatal(err)
	}
	resetSharedPTRForTest(t)
	t.Cleanup(func() { resetSharedPTRForTest(t) })
	sharedPTRMu.Lock()
	sharedPTR = store
	sharedPTRMu.Unlock()
	store.upsert(ptrRow{ip: "8.8.8.8", ptr: "cached.example.test"})

	line := strings.Clone("GET /nginx/decision?ip=8.8.8.8&host=shop.gr&ua=" + strings.Repeat("x", 2000))
	ip := line[23:30]
	first := e.Lookup(ip)
	if ip != "8.8.8.8" || !inside(ip, line) || first.PTR != "cached.example.test" {
		t.Fatalf("precondition: ip %q ptr %q", ip, first.PTR)
	}
	for name, keys := range map[string][]string{"cache": e.cache.Keys(), "ptrCache": e.ptrCache.Keys()} {
		if len(keys) != 1 || keys[0] != "8.8.8.8" {
			t.Fatalf("%s keys %q", name, keys)
		}
		if inside(keys[0], line) {
			t.Errorf("the %s key pins the request line", name)
		}
	}
	if again := e.Lookup("8.8.8.8"); again != first {
		t.Errorf("the cached answer changed: %+v, want %+v", again, first)
	}
	runtime.KeepAlive(line)
}

// The size of it: 3,000 lines of 8 KB are 24 MB if their IPs pin them.
func TestLookupFreesTheLines(t *testing.T) {
	e, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	for i := 0; i < 3000; i++ {
		line := fmt.Sprintf("10.0.%d.%d %s", i/250, i%250, strings.Repeat("x", 8192)) // private: no DNS
		ip, _, _ := strings.Cut(line, " ")
		e.Lookup(ip)
	}
	after := heap()
	if n := e.cache.Len(); n != 3000 {
		t.Fatalf("%d entries", n)
	}
	if after > before && after-before > 8<<20 {
		t.Errorf("%d MB still held by 3000 entries", (after-before)>>20)
	}
	runtime.KeepAlive(e)
}
