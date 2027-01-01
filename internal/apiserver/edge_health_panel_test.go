package apiserver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"cfm/internal/dnat"
	"cfm/internal/firewall"
)

func panelLine(at int64, client, uri, status, up, ua string) string {
	return fmt.Sprintf(`ts="x" msec=%d.001 client=%s peer=%s cf="-" host=h method=GET uri=%s proto="HTTP/1.1" status=%s rt=0 up=%s pass= dst=192.0.2.1:12083 ua="%s" bytes=1`,
		at, client, client, uri, status, up, ua)
}

func TestPanelFrontDoorFinding(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	hour, before := now.Unix()-60, now.Unix()-7200
	well := dnat.PanelFrontDoor{At: now, Ports: 6}
	many := func(n, clients int, at int64, uri, status, up string) (out []string) {
		for i := range n {
			out = append(out, panelLine(at, fmt.Sprintf("203.0.113.%d", i%clients), uri, status, up, "Mozilla/5.0"))
		}
		return
	}
	join := func(ls ...[]string) (out []string) {
		for _, l := range ls {
			out = append(out, l...)
		}
		return
	}
	calm := many(300, 5, before, "/cpsess1/x", "200", "cfm_panel_origin")
	served := many(100, 5, hour, "/cpsess1/frontend/x", "200", "cfm_panel_origin")
	for _, tc := range []struct {
		name  string
		door  dnat.PanelFrontDoor
		lines []string
		err   error
		sev   string
		says  string
	}{
		{"not asked yet", dnat.PanelFrontDoor{}, nil, nil, "unknown", "has not asked the panel ports yet"},
		{"the login comes without the challenge", dnat.PanelFrontDoor{At: now, Ports: 6, Notes: map[string]string{"2083": dnat.PanelNoteNoChallenge}}, served, nil, "warn", "nobody is kept out by the edge, but: 2083 (browsers get the login without the challenge)"},
		{"no panel DNAT", dnat.PanelFrontDoor{Off: true}, nil, nil, "ok", "do not go through the edge"},
		{"well", well, served, nil, "ok", "sessions: 0 of 100 in the last hour"},
		{"a round failed", dnat.PanelFrontDoor{At: now, Ports: 6, Rounds: 1, Bad: map[string]string{"2083": "status 500"}}, served, nil, "warn", "2083 (status 500)"},
		{"three did", dnat.PanelFrontDoor{At: now, Ports: 6, Rounds: 3, Bad: map[string]string{"2083": "status 500"}}, served, nil, "critical", "nobody gets into cPanel"},
		{"it would have switched off", dnat.PanelFrontDoor{At: now, Ports: 6, WouldOff: 2, WouldLast: "then 2083"}, served, nil, "ok", "2 times (last: then 2083)"},
		{"sessions are refused", well, join(calm, served, many(30, 5, hour, "/cpsess1/x", "403", "cfm_panel_2083")), nil, "warn", "(sessions)"},
		{"the Lua fails at the front door", well, many(30, 5, hour, "/login/?x=1", "500", "cfm_panel_2083"), nil, "warn", "(front door)"},
		{"the challenge page is a 502", well, many(30, 5, hour, "/__cfm_challenge?next=%2F", "502", "cfm_panel_2087"), nil, "warn", "(front door)"},
		{"as the day before", well, join(many(30, 5, hour, "/", "403", "cfm_panel_2083"), many(300, 5, before, "/", "403", "cfm_panel_2083")), nil, "ok", ""},
		{"one scanner", well, many(300, 1, hour, "/", "403", "cfm_panel_2083"), nil, "ok", ""},
		{"a few", well, many(19, 5, hour, "/cpsess1/x", "403", "cfm_panel_2083"), nil, "ok", ""},
		{"a small share", well, join(served, served, served, many(30, 5, hour, "/cpsess1/x", "403", "cfm_panel_2083")), nil, "ok", ""},
		{"cPanel's own refusals and restarts", well, join(many(30, 5, hour, "/cpsess1/x", "403", "cfm_panel_origin"), many(30, 5, hour, "/cpsess1/x", "502", "cfm_panel_origin")), nil, "ok", "sessions: 0 of 60"},
		{"long ago", well, many(300, 5, now.Unix()-90000, "/cpsess1/x", "403", "cfm_panel_2083"), nil, "ok", "0 of 0 in the day before"},
		{"scanned paths are no front door", well, many(300, 5, hour, "/.env", "403", "cfm_panel_2083"), nil, "ok", ""},
		{"the daemon's own question", well, []string{panelLine(hour, "127.0.0.1", "/", "500", "cfm_panel_2083", firewall.PanelFrontDoorUA)}, nil, "ok", "front door: 0 of 0"},
		{"a client writes fields", well, []string{strings.Replace(panelLine(hour, "203.0.113.1", "/x", "200", "cfm_panel_origin", "-"), `cf="-"`, `cf="- uri=/cpsess1/ status=403 up=cfm_panel_2083 "`, 1)}, nil, "ok", "sessions: 0 of 0"},
		{"a day to hold it against that is too short", well, join(served, many(30, 5, hour, "/cpsess1/x", "403", "cfm_panel_2083")), nil, "ok", ""},
		{"an armed policy", well, join(calm, many(60, 5, hour, "/cpsess1/x", "403", "cfm_block_policy")), nil, "ok", "sessions: 0 of 60"},
		{"the DNAT's state cannot be read", dnat.PanelFrontDoor{At: now, Ports: 6, Error: "nft: timeout"}, served, nil, "unknown", "nft: timeout"},
		{"off, and then it cannot be read", dnat.PanelFrontDoor{Off: true, Error: "nft: timeout"}, served, nil, "unknown", "nft: timeout"},
		{"it has not asked for long", dnat.PanelFrontDoor{At: now.Add(-time.Hour), Ports: 6}, served, nil, "unknown", "its last question is of"},
		{"the log cannot be read", well, nil, errors.New("no log"), "unknown", "no log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, s := edgeHealthPanelDoor, edgeHealthPanelScan
			t.Cleanup(func() { edgeHealthPanelDoor, edgeHealthPanelScan = d, s })
			edgeHealthPanelDoor = func() dnat.PanelFrontDoor { return tc.door }
			edgeHealthPanelScan = func(_ context.Context, _ int, fn func(string)) (string, int, error) {
				for _, l := range tc.lines {
					fn(l)
				}
				return "log", len(tc.lines), tc.err
			}
			var sev severityTracker
			f := panelFrontDoorFinding(context.Background(), now, &sev)
			if f["severity"] != tc.sev || !strings.Contains(f["summary"].(string), tc.says) {
				t.Fatalf("%v: %v\nwant %s, %q", f["severity"], f["summary"], tc.sev, tc.says)
			}
		})
	}
}
