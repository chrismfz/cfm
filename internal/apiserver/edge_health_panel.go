package apiserver

// Check AA: does cPanel answer through the edge (`panel-front-door`)? Two looks at the panel ports
// (cfm-edge's NATIVE-PANEL.md, P0), both of which only report:
//
//   - the daemon's own question, once a minute, as a program and as a browser (internal/dnat/panel_front_door.go);
//   - what real visitors got, from the edge's panel log: that question comes from the node itself, which
//     the WAF and the policies leave alone, so an edge that refuses everybody else shows only here.

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"cfm/internal/dnat"
	"cfm/internal/edgelog"
	"cfm/internal/firewall"
)

const (
	edgeHealthPanelTail   = 200_000
	edgeHealthPanelFresh  = 3600      // the hour that is judged
	edgeHealthPanelBefore = 24 * 3600 // and the day before it, which it is held against

	// All four have to be met. The edge refuses scanners all day, one address at a time.
	edgeHealthPanelMinBad     = 20
	edgeHealthPanelMinClients = 3
	edgeHealthPanelMinShare   = 0.10
	edgeHealthPanelTimes      = 3.0
	// With fewer than this to hold it against (the log is new after each night's rotation) only half of all is many.
	edgeHealthPanelBase     = 200
	edgeHealthPanelAlone    = 0.50
	edgeHealthPanelStaleSec = 300
)

var (
	edgeHealthPanelDoor = dnat.GetPanelFrontDoor
	edgeHealthPanelScan = edgelog.ScanPanelAccess

	panelURIRe    = regexp.MustCompile(` uri=(\S*)`)
	panelStatusRe = regexp.MustCompile(` status=(\d+)`)
	panelUpRe     = regexp.MustCompile(` up=(\S*)`)
	panelClientRe = regexp.MustCompile(` client=(\S+)`)
	// what $cfm_upstream says when cfm_panel.lua ended the request itself, or nobody set it
	// (not cfm_block_policy: an operator armed that)
	panelEdgesOwnRe = regexp.MustCompile(`^(cfm_panel_\d+|-|)$`)
)

// panelSeen is one kind of request in one span of time.
type panelSeen struct {
	all, bad int
	clients  map[string]bool // that got a bad answer
}

func (s *panelSeen) share() float64 {
	if s.all == 0 {
		return 0
	}
	return float64(s.bad) / float64(s.all)
}

// panelKind: a page in a session, the front door with its challenge, or neither.
func panelKind(uri string) string {
	path, _, _ := strings.Cut(uri, "?")
	switch path {
	case "/", "/login", "/login/", "/cpanel", "/cpanel/", "/whm", "/whm/", "/webmail", "/webmail/":
		return "front door"
	}
	switch {
	case strings.HasPrefix(path, "/cpsess"):
		return "sessions"
	case strings.HasPrefix(path, "/__cfm_challenge"):
		return "front door"
	}
	return ""
}

func panelFrontDoorFinding(ctx context.Context, now time.Time, sev *severityTracker) map[string]any {
	const check = "panel-front-door"
	door := edgeHealthPanelDoor()
	if door.Error != "" || (!door.At.IsZero() && now.Sub(door.At) > edgeHealthPanelStaleSec*time.Second) {
		return sev.add(check, "unknown", "the daemon cannot ask the panel ports: "+cmp.Or(door.Error, "its last question is of "+door.At.Format(time.RFC3339)),
			map[string]any{"measured": false, "asked": door}, "")
	}
	if door.Off {
		return sev.add(check, "ok", "the panel ports do not go through the edge here",
			map[string]any{"measured": false, "would_off": door.WouldOff}, "")
	}
	if door.At.IsZero() {
		return sev.add(check, "unknown", "the daemon has not asked the panel ports yet (it does so half a minute after its start)",
			map[string]any{"measured": false}, "run this again in a minute")
	}
	// [kind][0: the last hour, 1: the day before]
	seen := map[string]*[2]panelSeen{"sessions": {}, "front door": {}}
	directAdmin := slices.ContainsFunc(firewall.ServedPanelDNATMappings(), func(m firewall.PanelDNATMapping) bool { return m.From == 2222 })
	_, scanned, err := edgeHealthPanelScan(ctx, edgeHealthPanelTail, func(line string) {
		// DirectAdmin's port on a node without it (an older CFM: strangers only), and the daemon's own question
		if !directAdmin && strings.Contains(line, ":12222 ") || strings.Contains(line, firewall.PanelFrontDoorUA) {
			return
		}
		line = stripQuoted(line) // what a client wrote cannot pass for a field of ours
		m := panelURIRe.FindStringSubmatch(line)
		if m == nil {
			return
		}
		k := seen[panelKind(m[1])]
		if k == nil {
			return
		}
		at := parseMsecUnix(line)
		i := 0
		switch {
		case at != 0 && at < now.Unix()-edgeHealthPanelFresh-edgeHealthPanelBefore:
			return
		case at != 0 && at < now.Unix()-edgeHealthPanelFresh:
			i = 1
		}
		s := &k[i]
		s.all++
		st, up := panelStatusRe.FindStringSubmatch(line), panelUpRe.FindStringSubmatch(line)
		if st == nil || up == nil || !panelEdgesOwnRe.MatchString(up[1]) || (st[1] != "403" && st[1][0] != '5') {
			return
		}
		s.bad++
		if c := panelClientRe.FindStringSubmatch(line); c != nil {
			if s.clients == nil {
				s.clients = map[string]bool{}
			}
			s.clients[c[1]] = true
		}
	})
	ev := map[string]any{"measured": true, "asked": door, "log_lines": scanned}
	if err != nil {
		ev["log_error"] = err.Error()
	}
	var worse, line []string
	for _, kind := range []string{"sessions", "front door"} {
		h, d := &seen[kind][0], &seen[kind][1]
		ev[strings.ReplaceAll(kind, " ", "_")] = map[string]any{
			"hour": map[string]any{"requests": h.all, "refused": h.bad, "clients": len(h.clients)},
			"day":  map[string]any{"requests": d.all, "refused": d.bad},
		}
		line = append(line, fmt.Sprintf("%s: %d of %d in the last hour, %d of %d in the day before", kind, h.bad, h.all, d.bad, d.all))
		if h.bad >= edgeHealthPanelMinBad && len(h.clients) >= edgeHealthPanelMinClients &&
			(d.all >= edgeHealthPanelBase && h.share() >= edgeHealthPanelMinShare && h.share() >= edgeHealthPanelTimes*d.share() ||
				d.all < edgeHealthPanelBase && h.share() >= edgeHealthPanelAlone) {
			worse = append(worse, kind)
		}
	}
	visitors := "what the edge itself refused or could not serve, " + strings.Join(line, "; ")
	if door.WouldOff > 0 {
		visitors += fmt.Sprintf(". Since the daemon's start the question failed three times in a row %d times (last: %s)", door.WouldOff, door.WouldLast)
	}
	const next = "`cfm dnat cpanel off` lets everybody reach cPanel directly at once; then the edge's error log ([cfm_panel…]) and /var/log/cfm-edge/access-panel.log say why"
	switch {
	case len(door.Bad) > 0 && door.Rounds >= 3:
		return sev.add(check, "critical", "nobody gets into cPanel through the edge on "+panelBadPorts(door.Bad)+"; "+visitors, ev, next)
	case len(door.Bad) > 0:
		return sev.add(check, "warn", "the last question failed on "+panelBadPorts(door.Bad)+"; "+visitors, ev, "it is asked again within 10 s; run this again")
	case len(door.Notes) > 0:
		return sev.add(check, "warn", "nobody is kept out by the edge, but: "+panelBadPorts(door.Notes)+"; "+visitors, ev,
			"without the challenge: does the daemon's page answer (127.0.0.1:9098), does /var/log/cfm-edge/error.log have [cfm_panel] lines. The panel itself: `systemctl status cpanel` (or directadmin)")
	case len(worse) > 0:
		return sev.add(check, "warn", "the edge turns away many more visitors than the day before ("+strings.Join(worse, ", ")+"); "+visitors, ev, next)
	case err != nil:
		return sev.add(check, "unknown", "cPanel answers through the edge, but the edge's panel log cannot be read: "+err.Error(), ev, "")
	}
	return sev.add(check, "ok", fmt.Sprintf("cPanel answers through the edge on %d ports; ", door.Ports)+visitors, ev, "")
}

func panelBadPorts(bad map[string]string) string {
	out := make([]string, 0, len(bad))
	for p, why := range bad {
		out = append(out, p+" ("+why+")")
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}
