package webdetector

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// chkOf flushes the ledger and returns ip's line and its "chk" object (nil:
// absent).
func chkOf(t *testing.T, l *clientLedgerT, lines *[]string, ip string) (line, chk map[string]any) {
	t.Helper()
	*lines = nil
	l.flush(time.Now().Add(time.Hour), nil)
	for _, s := range *lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		if m["ip"] == ip {
			c, _ := m["chk"].(map[string]any)
			return m, c
		}
	}
	t.Fatalf("no line for %s: %q", ip, *lines)
	return nil, nil
}

func wantChk(t *testing.T, chk map[string]any, want map[string]any) {
	t.Helper()
	for k, v := range want {
		got, ok := chk[k]
		if v == nil {
			if ok {
				t.Errorf("chk.%s = %v, want absent", k, got)
			}
			continue
		}
		if !reflect.DeepEqual(got, v) {
			t.Errorf("chk.%s = %v, want %v", k, got, v)
		}
	}
}

// ledgerVisit opens the client's web visit: the page request the edge
// challenged.
func ledgerVisit(l *clientLedgerT, ip, host string) {
	l.observe(LogRec{IP: ip, Method: "get", URI: "/", Status: 302, UA: strings.ToLower(confirmUA), UpstreamName: "cfm_challenge"}, host, time.Now())
}

// Through the real verify: the visit's line says what its challenges ended in
// and what the page read, the last outcome's, next to the counts.
func TestClientLedgerCheck_Verify(t *testing.T) {
	const input = `{"v":1,"wd":false,"glr":"ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)","ptr":9,"tch":0,"key":0,"mv":240,"hc":8,"dm":32,"ow":1440,"oh":900,` +
		`"tz":"Europe/Athens","lng":"el-GR","sw":1440,"sh":900,"saw":1440,"sah":860,"cvh":"0a1b2c3d","fnt":3}`
	cases := []struct {
		name string
		cc   string
		run  func(r *outcomeRig, ip, host string)
		want map[string]any
	}{
		{"solve with input", "GR", func(r *outcomeRig, ip, host string) {
			postVerify(r.t, r.base, ip, host, confirmUA, input)
		}, map[string]any{"solves": 1.0, "solves_in": 1.0, "asks": 0.0, "rejects": 0.0, "clicks": 0.0, "out": "solve",
			"in": "some", "hs": 0.0, "tells": nil, "nopl": nil, "gpu": "nvidia", "gpu_h": gpuHash("ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
			"tz": "Europe/Athens", "tz_cc": "match", "lang": "el-GR", "scr": "1440x900,1440x860,1440x900", "cvh": "0a1b2c3d",
			"sig": map[string]any{"ptr": 9.0, "tch": 0.0, "key": 0.0, "mv": 240.0, "hc": 8.0, "dm": 32.0}, "resc": nil, "by": nil}},
		{"solve with no payload: nothing reported, never a clean 0", "US", func(r *outcomeRig, ip, host string) {
			postVerify(r.t, r.base, ip, host, confirmUA, "")
		}, map[string]any{"solves": 1.0, "solves_in": 0.0, "out": "solve", "nopl": true, "hs": nil, "in": nil, "sig": nil, "gpu": nil, "tz": nil, "scr": nil}},
		{"reject, then a rescued solve", "US", func(r *outcomeRig, ip, host string) {
			r.wafChallenged(ip)
			postVerify(r.t, r.base, ip, host, linuxChromeUA, fallbackFailing)
			// no window either: a failing score the real input clears
			postVerify(r.t, r.base, ip, host, linuxChromeUA, strings.Replace(outcomeRescued, `"ow":1920,"oh":1080`, `"ow":0,"oh":0`, 1))
		}, map[string]any{"rejects": 1.0, "solves": 1.0, "solves_in": 1.0, "out": "solve", "grain": "all", "resc": "input", "gpu": "software", "in": "some"}},
		{"unsolicited withhold", "US", func(r *outcomeRig, ip, host string) {
			postVerify(r.t, r.base, ip, host, linuxChromeUA, fallbackFailing)
		}, map[string]any{"rejects": 1.0, "solves": 0.0, "out": "reject", "grain": "unsolicited", "src": "-", "in": "none"}},
		{"fallback ask, then the click", "GR", func(r *outcomeRig, ip, host string) {
			r.wafChallenged(ip)
			post := verifyPoster(r.t, r.base, ip, host, linuxChromeUA, time.Now().UTC())
			tok := post(fallbackFailing, nil).Header.Get(confirmHeader)
			post(fallbackFailing, map[string]string{confirmHeader: tok, clickHeader: "1"})
		}, map[string]any{"asks": 1.0, "solves": 1.0, "solves_in": 0.0, "clicks": 1.0, "out": "solve"}},
		{"would_ask ask, never clicked", "US", func(r *outcomeRig, ip, host string) {
			r.askByJoin(host)
			verifyPoster(r.t, r.base, ip, host, confirmUA, time.Now().UTC())(outcomeNoInput, nil)
		}, map[string]any{"asks": 1.0, "solves": 0.0, "out": "ask", "by": "would_ask", "in": "none"}},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, lines := withClientLedger(t)
			r := newOutcomeRig(t, c.cc, 64500)
			ip, host := fmt.Sprintf("198.51.100.%d", 200+i), fmt.Sprintf("chk%d.example.gr", i)
			ledgerVisit(l, ip, host)
			c.run(r, ip, host)
			line, chk := chkOf(t, l, lines, ip)
			if chk == nil {
				t.Fatalf("no chk: %v", line)
			}
			wantChk(t, chk, c.want)
			if ref, _ := chk["ref"].(string); len(ref) != refLen {
				t.Errorf("ref = %v, want the page's reference", chk["ref"])
			}
			if ms, _ := chk["ms"].(float64); ms <= 0 {
				t.Errorf("ms = %v", chk["ms"])
			}
			if line["n"] != 1.0 || line["chal"] != 1.0 {
				t.Errorf("a verify changed the visit's own counts: %v", line)
			}
		})
	}
}

// A visit with no outcome has no chk; an outcome with no visit opens none and
// is counted; a panel outcome and a switched-off ledger touch nothing.
func TestClientLedgerCheck_NoVisit(t *testing.T) {
	l, lines := withClientLedger(t)
	now := time.Now()
	ledgerVisit(l, "203.0.113.1", "a.gr")
	solve := func(ip, host, scope string) {
		l.noteOutcome(outcomeSolved, &ChallengeSolve{IP: ip, Host: host, Scope: scope}, nil, now)
	}
	solve("203.0.113.2", "a.gr", "web")
	solve("203.0.113.1", "b.gr", "web")
	solve("203.0.113.1", "a.gr", "panel:2083")
	ConfigureClientLedger(false)
	solve("203.0.113.1", "a.gr", "web")
	ConfigureClientLedger(true)
	if _, chk := chkOf(t, l, lines, "203.0.113.1"); chk != nil {
		t.Errorf("chk on a visit with no web outcome: %v", chk)
	}
	if len(*lines) != 2 || !strings.Contains((*lines)[1], `"verifies_no_visit":2}`) {
		t.Errorf("lines: %q", *lines)
	}
	if n := l.open.Load(); n != 0 {
		t.Errorf("%d visits open", n)
	}
	*lines = nil
	l.flush(now.Add(2*time.Hour), nil)
	if len(*lines) != 0 {
		t.Errorf("the count was written twice: %q", *lines)
	}
}

// The host is matched as the visits are kept: without its port, lower-cased.
func TestClientLedgerCheck_HostForm(t *testing.T) {
	l, lines := withClientLedger(t)
	ledgerVisit(l, "203.0.113.9", "shop.gr")
	l.noteOutcome(outcomeRejected, &ChallengeSolve{IP: "203.0.113.9", Host: "Shop.GR:443", Scope: "web"}, nil, time.Now())
	_, chk := chkOf(t, l, lines, "203.0.113.9")
	wantChk(t, chk, map[string]any{"rejects": 1.0, "out": "reject", "hs": nil, "nopl": nil, "in": nil, "src": nil, "ms": nil})
}

// The last outcome's readings replace the earlier ones whole: a line never
// mixes two verifies.
func TestClientLedgerCheck_LastReadingWhole(t *testing.T) {
	l, lines := withClientLedger(t)
	ledgerVisit(l, "203.0.113.9", "shop.gr")
	t0 := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	l.noteOutcome(outcomeRejected, &ChallengeSolve{IP: "203.0.113.9", Host: "shop.gr", Scope: "web", TZ: "Asia/Shanghai",
		HumanityScored: true, HumanityScore: 100, HumanityTells: "os_lie", Src: []string{strings.Repeat("x", 500)}, SrcResolved: true}, nil, t0)
	l.noteOutcome(outcomeSolved, &ChallengeSolve{IP: "203.0.113.9", Host: "shop.gr", Scope: "web",
		HumanityScored: true, V2Rescued: "input"}, nil, t0.Add(time.Minute))
	_, chk := chkOf(t, l, lines, "203.0.113.9")
	wantChk(t, chk, map[string]any{"at": "2026-12-26T10:00:00Z", "last": "2026-12-26T10:01:00Z", "tz": nil, "tells": nil, "hs": 0.0,
		"src": nil, "resc": nil, "rejects": 1.0, "solves": 1.0})

	ledgerVisit(l, "203.0.113.9", "shop.gr")
	l.noteOutcome(outcomeRejected, &ChallengeSolve{IP: "203.0.113.9", Host: "shop.gr", Scope: "web",
		Src: []string{strings.Repeat("x", 500)}, SrcResolved: true}, nil, t0)
	_, chk = chkOf(t, l, lines, "203.0.113.9")
	if s, _ := chk["src"].(string); len(s) != clientLedgerSrcMax {
		t.Errorf("src is %d bytes, want %d", len(s), clientLedgerSrcMax)
	}
}

func TestGPUClass(t *testing.T) {
	for glr, want := range map[string]string{
		"ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)":  "nvidia",
		"ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)": "intel",
		"ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)":     "amd",
		"Apple GPU":            "apple",
		"Adreno (TM) 650":      "adreno",
		"Mali-G78":             "mali",
		"PowerVR Rogue GE8320": "powervr",
		"ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)": "software",
		"Generic Renderer\n\"x": "other",
	} {
		if got := gpuClass(glr); got != want {
			t.Errorf("%s = %s, want %s", glr, got, want)
		}
	}
	if a, b := gpuHash("Mali-G78"), gpuHash("Mali-G77"); len(a) != 8 || a == b {
		t.Errorf("hashes %s %s", a, b)
	}
}

// The flush hands the visit's chk to the writer outside the shard lock: no
// outcome may still reach it (run with -race).
func TestClientLedgerCheck_FlushRace(t *testing.T) {
	l, _ := withClientLedger(t)
	var mu sync.Mutex
	clientLedgerLine = func(string) { mu.Lock(); defer mu.Unlock() }
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				ip := fmt.Sprintf("203.0.113.%d", i%8)
				ledgerVisit(l, ip, "a.gr")
				l.noteOutcome(outcomeSolved, &ChallengeSolve{IP: ip, Host: "a.gr", Scope: "web"}, nil, time.Now())
				if i%20 == 0 {
					l.flush(time.Now().Add(time.Hour), nil)
				}
			}
		}()
	}
	wg.Wait()
}

// The ledger is on only with ABUSE_SHADOW: without it no request reaches it,
// and every outcome would count as one with no visit.
func TestClientLedger_NeedsAbuseShadow(t *testing.T) {
	src, err := os.ReadFile("../detectors/webdetector_register.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `ConfigureClientLedger(kvBool(kv, "CLIENT_LEDGER", true) && kvBool(kv, "ABUSE_SHADOW", true))`) {
		t.Error("CLIENT_LEDGER no longer follows ABUSE_SHADOW")
	}
}
