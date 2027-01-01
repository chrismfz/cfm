package dnat

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"cfm/internal/firewall"
)

type doorAnswer struct {
	st  int
	loc string
	err error
}

// door answers by "<program|browser> <target>".
func door(t *testing.T, answers map[string]doorAnswer) (frontDoorAsk, *[]string) {
	var asked []string
	return func(_ context.Context, _ int, ua, target string) (int, string, error) {
		who := "program"
		if strings.Contains(ua, "Mozilla") {
			who = "browser"
		}
		asked = append(asked, who+" "+target)
		a, ok := answers[who+" "+target]
		if !ok {
			t.Errorf("asked %s %s", who, target)
		}
		return a.st, a.loc, a.err
	}, &asked
}

func TestCheckFrontDoor(t *testing.T) {
	const page = "/__cfm_challenge?next=%2F"
	down := doorAnswer{err: errors.New("connection refused")}
	well := map[string]doorAnswer{"program /": {st: 200}, "browser /": {st: 307, loc: page}, "browser " + page: {st: 200}}
	with := func(k string, a doorAnswer) map[string]doorAnswer {
		out := map[string]doorAnswer{k: a}
		for n, v := range well {
			if n != k {
				out[n] = v
			}
		}
		return out
	}
	cpanel := map[string]doorAnswer{"program /": {st: 200}}
	none := map[string]doorAnswer{}
	for _, tc := range []struct {
		name        string
		edge, panel map[string]doorAnswer
		want        string // "": all well
	}{
		{"well", well, none, ""},
		{"an absolute address", with("browser /", doorAnswer{st: 307, loc: "https://x.example:2083" + page}), none, ""},
		{"cPanel wants a login first", with("program /", doorAnswer{st: 401}), none, ""},
		{"the login without a challenge (no daemon)", with("browser /", doorAnswer{st: 200}), none, ""},
		{"cPanel's own redirect", with("browser /", doorAnswer{st: 301, loc: "https://x.example:2083/"}), none, ""},
		{"the Lua does not load", with("browser /", doorAnswer{st: 500}), cpanel, "a browser: status 500; cPanel itself answers"},
		{"programs are refused", with("program /", doorAnswer{st: 403}), cpanel, "status 403; cPanel itself answers"},
		{"the edge hangs", with("browser /", down), cpanel, "no answer"},
		{"cPanel restarts", with("program /", doorAnswer{st: 502}), map[string]doorAnswer{"program /": down}, ""},
		{"cPanel is broken itself", with("program /", doorAnswer{st: 502}), map[string]doorAnswer{"program /": {st: 503}}, ""},
		{"the login, and cPanel restarts", with("browser /", doorAnswer{st: 502}), map[string]doorAnswer{"program /": down}, ""},
		{"the challenge page does not come", with("browser "+page, doorAnswer{st: 502}), cpanel, "a browser's challenge page: status 502"},
		{"nobody serves it", with("browser "+page, doorAnswer{st: 307, loc: "/"}), cpanel, "nobody serves it"},
		{"it is a redirect, as for a solved one", with("browser "+page, doorAnswer{st: 303, loc: "/"}), cpanel, "a browser's challenge page: status 303"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edge, _ := door(t, tc.edge)
			panel, direct := door(t, tc.panel)
			got := checkFrontDoor(context.Background(), firewall.PanelDNATMapping{From: 2083, To: 12083}, true, edge, panel)
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Fatalf("%q, want %q", got, tc.want)
			}
			if len(tc.panel) == 0 && len(*direct) != 0 {
				t.Fatal("cPanel was asked directly although the edge answered")
			}
		})
	}
}

// As a program only the port whose turn it is, and all of them while something is wrong.
func TestFrontDoorRound_Turns(t *testing.T) {
	maps := firewall.PanelDNATMappings()
	for turn, want := range map[int]int{-1: len(maps), 0: 1, 3: 1, 2*len(maps) + 1: 1} {
		var mu sync.Mutex
		asked := map[string]map[int]bool{firewall.PanelFrontDoorUA: {}, firewall.PanelFrontDoorBrowserUA: {}}
		edge := func(_ context.Context, port int, ua, _ string) (int, string, error) {
			mu.Lock()
			defer mu.Unlock()
			asked[ua][port] = true
			return 200, "", nil
		}
		if bad := frontDoorRound(context.Background(), maps, turn, edge, nil); len(bad) != 0 {
			t.Fatalf("turn %d: %v", turn, bad)
		}
		p := asked[firewall.PanelFrontDoorUA]
		if len(asked[firewall.PanelFrontDoorBrowserUA]) != len(maps) || len(p) != want || turn >= 0 && !p[maps[turn%len(maps)].To] {
			t.Fatalf("turn %d: %v", turn, asked)
		}
	}
}

// Three in a row are counted once, until a round is well again; nothing is switched.
func TestNoteFrontDoor(t *testing.T) {
	reset := func() { frontDoorMu.Lock(); frontDoor = PanelFrontDoor{}; frontDoorMu.Unlock() }
	reset()
	t.Cleanup(reset)
	bad := map[string]string{"2083": "status 500"}
	now := time.Unix(1_800_000_000, 0)
	for i, want := range []int{0, 0, 1, 1, 1} {
		noteFrontDoor(now, 6, bad)
		if s := GetPanelFrontDoor(); s.WouldOff != want || s.Rounds != i+1 || s.Bad["2083"] == "" {
			t.Fatalf("round %d: %+v", i+1, s)
		}
	}
	noteFrontDoor(now, 6, nil)
	if s := GetPanelFrontDoor(); s.Rounds != 0 || len(s.Bad) != 0 || s.WouldOff != 1 {
		t.Fatalf("well again: %+v", s)
	}
	noteFrontDoor(now, 6, bad)
	noteFrontDoor(now, 6, nil)
	for range 3 {
		noteFrontDoor(now, 6, bad)
	}
	s := GetPanelFrontDoor()
	if s.WouldOff != 2 || !strings.Contains(s.WouldLast, "2083 status 500") {
		t.Fatalf("a second time: %+v", s)
	}
	s.Bad["x"] = "y"
	if _, ok := GetPanelFrontDoor().Bad["x"]; ok {
		t.Fatal("the state can be changed from outside")
	}
	unknownFrontDoor(errors.New("nft: timeout"))
	if s := GetPanelFrontDoor(); s.Error == "" || s.WouldOff != 2 {
		t.Fatalf("not readable: %+v", s)
	}
	forgetFrontDoor()
	if s := GetPanelFrontDoor(); !s.At.IsZero() || s.Rounds != 0 || s.WouldOff != 2 || s.Error != "" {
		t.Fatalf("the DNAT is off: %+v", s)
	}
}

// A real answer over TLS with a certificate for nobody here: no redirect is followed.
func TestAskPanelPort(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != firewall.PanelFrontDoorUA || r.URL.Path != "/a" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		http.Redirect(w, r, "/b", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	st, loc, err := askPanelPort(func(int) bool { return false })(context.Background(), port, firewall.PanelFrontDoorUA, "/a")
	if err != nil || st != 307 || loc != "/b" {
		t.Fatalf("%d %q %v", st, loc, err)
	}
	if _, _, err := askPanelPort(func(int) bool { return false })(context.Background(), 1, firewall.PanelFrontDoorUA, "/a"); err == nil {
		t.Fatal("a closed port answered")
	}
}
