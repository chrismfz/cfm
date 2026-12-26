package apiserver

// Check O: does the edge's own match of the armed country / ASN / ip denies
// answer as the daemon's (`client-deny`; configs/lua/cfm_client_deny.lua,
// [webdetector] EDGE_CLIENT_DENY)? In log mode the daemon decides and the
// edge counts; no deny armed is nothing measured, never "agrees".

import (
	"context"
	"fmt"
	"time"
)

const (
	clientDenyStale     = time.Minute    // the edge refreshes every 5 s
	clientDenyDifferFor = 24 * time.Hour // the counts stand until the edge restarts
)

func clientDenyFinding(ctx context.Context, engine string, sev *severityTracker) map[string]any {
	const check = "client-deny"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge how it matches the client denies: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	d := st.ClientDeny
	if d == nil {
		return sev.add(check, "ok", "the edge's Lua does not report a match of its own: the daemon decides the client denies", map[string]any{"measured": false}, "")
	}
	compared := d.AgreeDeny + d.AgreeNone + d.EdgeOnly + d.DaemonOnly
	ev := map[string]any{"edge": d, "measured": compared > 0}
	line := fmt.Sprintf("%d both deny / %d neither / %d only the edge / %d only the daemon / %d not known at the edge", d.AgreeDeny, d.AgreeNone, d.EdgeOnly, d.DaemonOnly, d.Unsure)
	now := time.Now()
	differ := d.EdgeOnly+d.DaemonOnly > 0
	ago := now.Sub(time.Unix(d.DifferAt, 0)).Round(time.Second)
	if differ && ago < clientDenyDifferFor {
		return sev.add(check, "warn", "the edge and the daemon differ on who an armed client deny covers: "+line, ev,
			"kind=client_deny in the edge's error log; [webdetector] EDGE_CLIENT_DENY = log lets the daemon decide")
	}
	confirmed := "never"
	if d.OKAt > 0 {
		confirmed = now.Sub(time.Unix(int64(d.OKAt), 0)).Round(time.Second).String() + " ago"
	}
	if stale := now.Sub(time.Unix(int64(d.OKAt), 0)) > clientDenyStale; stale && d.Entries > 0 {
		why := "nothing refreshed it since"
		if d.Waiting {
			why = "the daemon has not read the policies since its start"
		} else if d.Failed {
			why = "the daemon does not answer"
		}
		return sev.add(check, "warn", fmt.Sprintf("the edge's list of the armed client denies was last confirmed %s: %s. It is used for 10 min without an answer", confirmed, why), ev,
			"[cfm_client_deny] in the edge's error log")
	} else if stale && d.Failed {
		return sev.add(check, "unknown", "the edge has no list of the armed client denies: its last question to the daemon failed (last confirmed "+confirmed+")", ev,
			"[cfm_client_deny] in the edge's error log")
	}
	note := ""
	if st.Decides == nil || st.Decides.By != "native" {
		// neither is known at the edge without the table
		what := ""
		switch {
		case d.CCEntries && d.ASNEntries:
			what = "country or ASN"
		case d.CCEntries:
			what = "country"
		case d.ASNEntries:
			what = "ASN"
		}
		if what != "" {
			note = fmt.Sprintf("; a deny by %s is the daemon's alone here: the edge does not know it (cfm edge geo native on)", what)
		}
	}
	switch {
	case d.Waiting && d.Entries == 0:
		return sev.add(check, "ok", "the daemon decides the client denies; it has not read any policy from cfm-web since its start", ev, "")
	case d.Mode == "enforce" && d.Entries == 0:
		return sev.add(check, "ok", "the edge would refuse the clients of an armed deny itself: none is armed", ev, "")
	case d.Mode == "enforce":
		return sev.add(check, "ok", fmt.Sprintf("the edge refuses the clients of the armed denies it is sure of: %d refused, %d asked of the daemon in doubt, %d armed%s", d.Denied, d.Unsure, d.Entries, note), ev, "")
	case d.Mode != "log":
		return sev.add(check, "ok", "the daemon decides the client denies; the edge has no list (EDGE_CLIENT_DENY = off, or not asked yet)", ev, "")
	case compared == 0:
		return sev.add(check, "ok", fmt.Sprintf("the daemon decides the client denies, nothing compared yet (%d armed, %d not known at the edge)%s", d.Entries, d.Unsure, note), ev, "")
	case differ:
		return sev.add(check, "ok", fmt.Sprintf("the daemon decides the client denies; the edge's answer differed, the last time %s ago: %s%s", ago, line, note), ev, "")
	case d.AgreeDeny == 0:
		return sev.add(check, "ok", "the daemon decides the client denies; no covered client was compared yet: "+line+note, ev, "")
	}
	return sev.add(check, "ok", "the daemon decides the client denies, and the edge's own answer agrees: "+line+note, ev, "")
}
