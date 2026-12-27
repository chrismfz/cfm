package webdetector

import (
	"strings"
	"testing"
	"time"
)

const (
	goUAChrome  = "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/148.0.0.0 safari/537.36"
	goUASafari  = "mozilla/5.0 (iphone; cpu iphone os 17_4 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/17.0 mobile/15e148 safari/604.1"
	goUAFirefox = "mozilla/5.0 (x11; linux x86_64; rv:133.0) gecko/20100101 firefox/133.0"
	goJA4H2     = "t13d1312h2_f57a46bbacb6_ab7e3b40a677"
	goJA4H1     = "t13d131100_f57a46bbacb6_f50d94e863eb"
)

func TestOnGoStack(t *testing.T) {
	h2 := LogRec{UA: goUAChrome, JA4N: goJA4H2, H2: 0xa361bdea, H2Known: true}
	h1 := LogRec{UA: goUAChrome, JA4N: goJA4H1}
	with := func(r LogRec, f func(*LogRec)) LogRec { f(&r); return r }
	for name, c := range map[string]struct {
		rec  LogRec
		want bool
	}{
		"chrome over http2":   {h2, true},
		"chrome over http1":   {h1, true},
		"safari":              {with(h2, func(r *LogRec) { r.UA = goUASafari }), true},
		"firefox":             {with(h1, func(r *LogRec) { r.UA = goUAFirefox }), true},
		"chrome on an iphone": {with(h1, func(r *LogRec) { r.UA = strings.Replace(goUASafari, "version/17.0", "crios/148.0", 1) }), true},
		// the pair is the key: neither half alone
		"another http2 stack":  {with(h2, func(r *LogRec) { r.H2 = 0x322617ad }), false},
		"http2 not reported":   {with(h2, func(r *LogRec) { r.H2Known = false }), false},
		"http2 on an h1 hello": {with(h1, func(r *LogRec) { r.H2, r.H2Known = 0x0129e347, true }), false},
		// Greek iPhones browse on this one
		"same ciphers, another part c": {with(h2, func(r *LogRec) {
			r.UA, r.JA4N, r.H2 = goUASafari, "t13d1313h2_f57a46bbacb6_7f0f34a4126d", 0x322617ad
		}), false},
		"a real chrome":      {with(h2, func(r *LogRec) { r.JA4N = "t13d1516h2_8daaf6152771_d8a2da3f94cd" }), false},
		"no ja4n":            {with(h1, func(r *LogRec) { r.JA4N = "" }), false},
		"behind cloudflare":  {with(h2, func(r *LogRec) { r.Proxied = true }), false},
		"bypass list":        {with(h2, func(r *LogRec) { r.Bypass = true }), false},
		"go's own name":      {with(h1, func(r *LogRec) { r.UA = "go-http-client/1.1" }), false},
		"no ua":              {with(h1, func(r *LogRec) { r.UA = "" }), false},
		"a declared bot":     {with(h1, func(r *LogRec) { r.UA = goUAChrome + " (compatible; examplebot/1.0)" }), false},
		"mozilla, no engine": {with(h1, func(r *LogRec) { r.UA = "mozilla/5.0 (compatible; courier-tracker)" }), false},
		"opera's servers":    {with(h2, func(r *LogRec) { r.UA = goUAChrome + " opr/105.0.0.0" }), false},
	} {
		if got := onGoStack(c.rec); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	for k := range goStacks {
		if parts := strings.Split(k.ja4n, "_"); len(parts) != 3 || parts[1] != "f57a46bbacb6" || strings.HasSuffix(parts[0], "h2") != (k.h2 != 0) {
			t.Errorf("pair %v", k)
		}
	}
}

// go= names the page or POST a challenge would have met first; the edge's own
// endpoints, page files and other methods are none.
func TestClientLedger_GoStack(t *testing.T) {
	l, lines := withClientLedger(t)
	t0 := time.Date(2026, 12, 27, 2, 0, 0, 0, time.UTC)
	visit := func(ip string, recs ...LogRec) string {
		t.Helper()
		*lines = nil
		for i, r := range recs {
			r.IP, r.UA, r.Status = ip, goUAChrome, 200
			l.observe(r, "shop.gr", t0.Add(time.Duration(i)*time.Second))
		}
		l.flush(t0.Add(time.Hour), nil)
		if len(*lines) != 1 {
			t.Fatalf("lines: %q", *lines)
		}
		return (*lines)[0]
	}
	bot := func(method, uri string) LogRec { return LogRec{Method: method, URI: uri, JA4N: goJA4H1} }
	if s := visit("192.0.2.1", bot("get", "/a"), bot("get", "/b")); !strings.Contains(s, `"go":1,`) {
		t.Error(s)
	}
	if s := visit("192.0.2.2", LogRec{Method: "get", URI: "/a"}, bot("get", "/x.css"), bot("options", "/a"),
		bot("get", "/__cfm_challenge?next=/a"), bot("post", "/a")); !strings.Contains(s, `"go":2,`) {
		t.Error(s)
	}
	if s := visit("192.0.2.3", LogRec{Method: "get", URI: "/a"}, bot("get", "/x.css")); strings.Contains(s, `"go"`) {
		t.Error(s)
	}
}

// Through the ingest line: the reading survives the parser's rules.
func TestOnGoStack_FromTheIngestColumn(t *testing.T) {
	for ext, want := range map[string]bool{
		`{"cr":1,"j":"` + goJA4H2 + `","h2":"a361bdea"}`:        true,
		`{"cr":1,"j":"` + goJA4H1 + `"}`:                        true,
		`{"cr":2,"j":"` + goJA4H1 + `"}`:                        false, // a later request reports no stack
		`{"px":1,"cr":1,"j":"` + goJA4H2 + `","h2":"a361bdea"}`: false,
	} {
		e := parseIngestExt(ext)
		if got := onGoStack(LogRec{UA: goUAChrome, JA4N: e.JA4N, H2: e.H2, H2Known: e.H2Known, Proxied: e.Proxied}); got != want {
			t.Errorf("%s: %v, want %v", ext, got, want)
		}
	}
}
