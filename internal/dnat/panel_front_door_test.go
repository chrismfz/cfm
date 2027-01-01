package dnat

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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
		note        string
	}{
		{"well", well, none, "", ""},
		{"an absolute address", with("browser /", doorAnswer{st: 307, loc: "https://x.example:2083" + page}), none, "", ""},
		{"cPanel wants a login first", with("program /", doorAnswer{st: 401}), none, "", ""},
		{"the login without a challenge", with("browser /", doorAnswer{st: 200}), none, "", PanelNoteNoChallenge},
		{"cPanel's own redirect", with("browser /", doorAnswer{st: 301, loc: "https://x.example:2083/"}), none, "", PanelNoteNoChallenge},
		{"an edge without the site", with("browser /", doorAnswer{st: 404}), cpanel, "a browser: status 404; cPanel itself answers", ""},
		{"the Lua does not load", with("browser /", doorAnswer{st: 500}), cpanel, "a browser: status 500; cPanel itself answers", ""},
		{"programs are refused", with("program /", doorAnswer{st: 403}), cpanel, "status 403; cPanel itself answers", ""},
		{"the edge hangs", with("browser /", down), cpanel, "no answer", ""},
		{"cPanel restarts", with("program /", doorAnswer{st: 502}), map[string]doorAnswer{"program /": down}, "", PanelNoteCPanelDown},
		{"cPanel is broken itself", with("program /", doorAnswer{st: 502}), map[string]doorAnswer{"program /": {st: 503}}, "", PanelNoteCPanelDown},
		{"the login, and cPanel restarts", with("browser /", doorAnswer{st: 502}), map[string]doorAnswer{"program /": down}, "", PanelNoteCPanelDown},
		{"the challenge page does not come", with("browser "+page, doorAnswer{st: 502}), cpanel, "a browser's challenge page: status 502", ""},
		{"nobody serves it", with("browser "+page, doorAnswer{st: 307, loc: "/"}), none, "", PanelNoteNoChallenge},
		{"it is a redirect, as for a solved one", with("browser "+page, doorAnswer{st: 303, loc: "/"}), cpanel, "a browser's challenge page: status 303", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edge, _ := door(t, tc.edge)
			panel, direct := door(t, tc.panel)
			got, note := checkFrontDoor(context.Background(), firewall.PanelDNATMapping{From: 2083, To: 12083}, true, edge, panel)
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Fatalf("%q, want %q", got, tc.want)
			}
			if note != tc.note {
				t.Fatalf("said %q, want %q", note, tc.note)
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
		if bad, notes := frontDoorRound(context.Background(), maps, turn, edge, nil); len(bad) != 0 || len(notes) != len(maps) {
			t.Fatalf("turn %d: %v %v", turn, bad, notes)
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
		noteFrontDoor(now, 6, bad, nil)
		if s := GetPanelFrontDoor(); s.WouldOff != want || s.Rounds != i+1 || s.Bad["2083"] == "" {
			t.Fatalf("round %d: %+v", i+1, s)
		}
	}
	noteFrontDoor(now, 6, nil, map[string]string{"2083": PanelNoteNoChallenge})
	if s := GetPanelFrontDoor(); s.Notes["2083"] == "" || s.Rounds != 0 || len(s.Bad) != 0 || s.WouldOff != 1 {
		t.Fatalf("well again: %+v", s)
	}
	noteFrontDoor(now, 6, bad, nil)
	noteFrontDoor(now, 6, nil, nil)
	for range 3 {
		noteFrontDoor(now, 6, bad, nil)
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
	if s := GetPanelFrontDoor(); !s.At.IsZero() || !s.Off || s.Rounds != 0 || s.WouldOff != 2 || s.WouldLast == "" || s.Error != "" {
		t.Fatalf("the DNAT is off: %+v", s)
	}
}

// The whole turn: nft cannot be read, the DNAT is off, a round that fails and is asked again soon on every port, a well one.
func TestFrontDoorTurn(t *testing.T) {
	frontDoorMu.Lock()
	frontDoor = PanelFrontDoor{}
	frontDoorMu.Unlock()
	t.Cleanup(func() { frontDoorMu.Lock(); frontDoor = PanelFrontDoor{}; frontDoorMu.Unlock() })
	dir := t.TempDir()
	t.Cleanup(firewall.SetPanelRootsForTest(dir, filepath.Join(dir, "none")))
	const page = "/__cfm_challenge?next=%2F"
	var mu sync.Mutex
	programs, refuse, away := 0, false, false
	edge := func(_ context.Context, _ int, ua, target string) (int, string, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case ua == firewall.PanelFrontDoorUA:
			programs++
		case refuse:
			return 500, "", nil
		case away: // the login, without the challenge
			return 200, "", nil
		case target == "/":
			return 307, page, nil
		}
		return 200, "", nil
	}
	panel := func(context.Context, int, string, string) (int, string, error) { return 200, "", nil }
	b := &panelPortsBackend{ports: []int{2083}, failFirst: 1}
	turn := func() time.Duration {
		mu.Lock()
		programs = 0
		mu.Unlock()
		return frontDoorTurn(context.Background(), b, 0, edge, panel)
	}
	if d := turn(); d != frontDoorEvery || !strings.Contains(GetPanelFrontDoor().Error, "timeout") || !GetPanelFrontDoor().At.IsZero() {
		t.Fatalf("nft cannot be read: %v %+v", d, GetPanelFrontDoor())
	}
	if d := turn(); d != frontDoorEvery || programs != 1 || GetPanelFrontDoor().Error != "" || GetPanelFrontDoor().At.IsZero() {
		t.Fatalf("well: %v, %d as a program, %+v", d, programs, GetPanelFrontDoor())
	}
	refuse = true
	if d := turn(); d != frontDoorAgain || GetPanelFrontDoor().Rounds != 1 {
		t.Fatalf("it fails: %v %+v", d, GetPanelFrontDoor())
	}
	refuse = false
	all := len(firewall.ServedPanelDNATMappings())
	if d := turn(); d != frontDoorEvery || programs != all || GetPanelFrontDoor().Rounds != 0 {
		t.Fatalf("after one that failed: %v, %d of %d as a program, %+v", d, programs, all, GetPanelFrontDoor())
	}
	b.off = true
	if d := turn(); d != frontDoorEvery || programs != 0 || !GetPanelFrontDoor().Off {
		t.Fatalf("the DNAT is off: %v %+v", d, GetPanelFrontDoor())
	}
	b.off = false
	away = true
	if d := turn(); d != frontDoorEvery || GetPanelFrontDoor().Off || len(GetPanelFrontDoor().Notes) != all || GetPanelFrontDoor().Rounds != 0 {
		t.Fatalf("on again, and no challenge: %v %+v", d, GetPanelFrontDoor())
	}
	away = false
	if turn(); programs != all || len(GetPanelFrontDoor().Notes) != 0 {
		t.Fatalf("after a note: %d of %d as a program, %+v", programs, all, GetPanelFrontDoor())
	}

	// the daemon stops in the middle: nothing was found
	was := GetPanelFrontDoor()
	refuse = true
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if frontDoorTurn(ctx, b, 0, edge, panel); GetPanelFrontDoor().At != was.At || GetPanelFrontDoor().Rounds != 0 {
		t.Fatalf("a round that the daemon's stop cut off was booked: %+v", GetPanelFrontDoor())
	}
	refuse = false

	// a node with DirectAdmin alone: nobody is behind cPanel's ports, and that is no news
	b.off = false
	firewall.SetPanelRootsForTest(filepath.Join(dir, "none"), dir)
	if turn(); GetPanelFrontDoor().Ports != 1 || len(GetPanelFrontDoor().Notes) != 0 {
		t.Fatalf("DirectAdmin alone: %+v", GetPanelFrontDoor())
	}
	firewall.SetPanelRootsForTest(filepath.Join(dir, "none"), filepath.Join(dir, "none"))
	if turn(); GetPanelFrontDoor().Error == "" {
		t.Fatalf("no panel: %+v", GetPanelFrontDoor())
	}
}

// The edge's config and its Lua know the question again by its words, which stand here.
func TestPanelFrontDoorUA_ConfigAndLua(t *testing.T) {
	conf, err := os.ReadFile("../../configs/cfm-edge.conf")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\$cfm_front_door_question \{.*?"~(\^1\S.*?\$)" 1;`).FindSubmatch(conf)
	if m == nil {
		t.Fatal("cfm-edge.conf has no $cfm_front_door_question")
	}
	re := regexp.MustCompile(string(m[1]))
	for line, want := range map[string]bool{
		"1|127.0.0.1|GET|/|" + firewall.PanelFrontDoorUA:                                true,
		"1|127.0.0.1|GET|/|" + firewall.PanelFrontDoorBrowserUA:                         true,
		"1|127.0.0.1|GET|/__cfm_challenge?next=%2F|" + firewall.PanelFrontDoorBrowserUA: true,
		"1|127.0.0.1|GET|/login/../|" + firewall.PanelFrontDoorUA:                       false, // as it was sent
		"1|127.0.0.1|GET|/?user=a|" + firewall.PanelFrontDoorUA:                         false,
		"0|127.0.0.1|GET|/|" + firewall.PanelFrontDoorUA:                                false, // the web's ports
		"1|127.0.0.1|POST|/|" + firewall.PanelFrontDoorUA:                               false,
		"1|127.0.0.1|GET|/login/|" + firewall.PanelFrontDoorUA:                          false,
		"1|203.0.113.7|GET|/|" + firewall.PanelFrontDoorUA:                              false,
		"1|127.0.0.1|GET|/|x" + firewall.PanelFrontDoorUA:                               false,
	} {
		if re.MatchString(line) != want {
			t.Errorf("%s: left out of the logs %v, want %v", line, !want, want)
		}
	}
	lua, err := os.ReadFile("../../configs/lua/cfm_panel.lua")
	if err != nil {
		t.Fatal(err)
	}
	name, _, _ := strings.Cut(firewall.PanelFrontDoorUA, "/")
	if !strings.Contains(string(lua), `ua:find("`+name+`/", 1, true)`) {
		t.Error("cfm_panel.lua does not know " + name)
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
