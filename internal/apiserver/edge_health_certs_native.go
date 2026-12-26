package apiserver

// Check L: does cfm-edge's certificate store hold the version the daemon
// wrote, and can it serve (`certs-native-fresh`)?
//
// The store (`cfm_certs_shadow … own=on` in CFM's cfm-edge.conf) loads the
// daemon's snapshot (dump.json, and its blob) on its own, every 10 s, and
// answers every handshake; nothing stands behind it. A store left behind goes
// on serving what it holds, so new sites and renewals are missing until
// somebody acts: `critical`. A daemon that does not write its index's version
// for edgeHealthCertBehind is a `warn` (the store cannot hold it). A breaker
// open, an empty or a damaged store (`native_own=`), which also make
// /__ssl_debug say 503, and a pair set aside (`native_aside=`) are `critical`.
//
// Three versions: the daemon's index, the snapshot on disk, and the native
// store's (the edge's /__ssl_debug, `native_version=`, cfm-edge's
// cfm_certs_lookup_v1). The store can only hold what was written:
//   - snapshot == index, native == it: ok;
//   - snapshot == index, native another one for edgeHealthCertBehind after
//     the index changed: critical (the store's loads fail or are refused:
//     `edge_error_tail cfm_certs_shadow` says which);
//   - snapshot held (a "held-" version): the daemon's shrink guard keeps
//     the names a large loss would drop for a while, next to the index's own
//     (sslcollector's snapshot_hold.go), so the version is the file's own:
//     warn, since a scan that lost that many names is a lost mount or a
//     bulk removal, and critical as behind when the store does not hold it
//     edgeHealthCertBehind after it was written;
//   - snapshot != index: the daemon has not written the index's version (a
//     write failed, or is on its way): not the store's to hold; a warn once
//     it has lasted edgeHealthCertBehind.
// A store that answers nothing (no symbol, not configured, not on) is
// `unknown` or a warn, never `ok` on a comparison that did not happen.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cfm/internal/edgecerts"
	"cfm/internal/sslcollector"
)

// edgeNativeCertState is what /__ssl_debug says of the native store.
type edgeNativeCertState struct {
	// state: ok, none (no lookup symbol in this cfm-edge), notconf (no
	// cfm_certs_shadow in the running workers), empty, busy, bad, short,
	// args, error, or "" (an edge Lua too old to say)
	state      string
	version    string
	generation uint64
	// own: on, breaker, empty or damaged, or "" (own= is not on, or not
	// reported)
	own string
	// aside is how many pairs the store set aside because two workers died on
	// them
	aside int
}

var (
	// edgeHealthEdgeNativeCert reads the native store's state (tests stub it).
	edgeHealthEdgeNativeCert = readEdgeNativeCertState
	// edgeHealthSnapshotVersion reads the on-disk snapshot's header.
	edgeHealthSnapshotVersion = sslcollector.SnapshotVersion
	edgeHealthSnapshotWritten = sslcollector.SnapshotWritten
	// edgeHealthSnapshotReplaced is when it got its version.
	edgeHealthSnapshotReplaced = sslcollector.SnapshotReplaced
)

func readEdgeNativeCertState(ctx context.Context, httpPort int) (edgeNativeCertState, error) {
	var st edgeNativeCertState
	cctx, cancel := context.WithTimeout(ctx, edgeHealthCertTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/__ssl_debug", httpPort), nil)
	if err != nil {
		return st, err
	}
	// as readEdgeCertVersion: no keep-alive, no redirect
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if !sslDebugAnswered(resp.StatusCode, body) {
		return st, fmt.Errorf("/__ssl_debug answered %s", resp.Status)
	}
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "native":
			st.state = safeToken(v, 32)
		case "native_version":
			st.version = safeToken(v, 128)
		case "native_own":
			st.own = safeToken(v, 32)
		case "native_aside":
			st.aside, _ = strconv.Atoi(v)
		case "native_gen":
			st.generation, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	return st, nil
}

func nativeCertFreshFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "certs-native-fresh"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here: no certificate store",
			map[string]any{"measured": false}, "")
	}
	ev := map[string]any{"behind_after_sec": int(edgeHealthCertBehind / time.Second)}
	if edgeHealthCertIndex == nil {
		return sev.add(check, "unknown", "this process holds no certificate index to compare with (the sslcollector is not running in it)", ev, "")
	}
	idx, ok := edgeHealthCertIndex()
	if !ok {
		return sev.add(check, "unknown", "the daemon's certificate index is not built yet or kept changing while it was read", ev, "run it again in a minute")
	}
	ts := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	ev["index_version"], ev["index_version_since"] = idx.Version, ts(idx.Since)
	httpPort, _ := edgeHealthCertPorts()
	nat, err := edgeHealthEdgeNativeCert(ctx, httpPort)
	if err != nil {
		ev["error"] = err.Error()
		return sev.add(check, "unknown", "cannot read the native store's state from the edge's /__ssl_debug", ev,
			"check that the edge answers on 127.0.0.1:"+itoa(httpPort))
	}
	ev["native"], ev["native_version"], ev["native_generation"] = nat.state, nat.version, nat.generation
	if nat.own != "" {
		ev["native_own"], ev["native_aside"] = nat.own, nat.aside
	}
	const (
		down     = ": every name gets the self-signed certificate, /__ssl_debug answers 503 and the DNAT failsafe takes the edge out of the path (the origin serves, without WAF and challenge) until it serves again"
		refusals = "edge_error_tail with `cfm_certs_shadow` shows the refusals (`refused`, `not published`, `check FAILED`)"
		wayBack  = edgecerts.WayBack
	)
	switch nat.own {
	case "breaker":
		// the breaker is in the store's shared memory, which a reload keeps
		return sev.add(check, "critical", "the certificate callback is OFF on this node: workers died in it within 10 minutes, on more than one pair"+down, ev,
			"edge_error_tail with `cfm_certs_callback` and `exited on signal` shows the deaths; the breaker stays open until the edge is restarted (out of the path: `cfm edge off`, `systemctl restart cfm-edge`, `cfm edge on`); "+wayBack)
	case "empty", "damaged":
		return sev.add(check, "critical", "the certificate store cannot serve this node ("+nat.own+")"+down, ev,
			"edge_error_tail with `cfm_certs_shadow` shows why the file is not taken; "+wayBack)
	case "":
		// what the store said instead, below
	default:
		if nat.aside > 0 {
			return sev.add(check, "critical", itoa(nat.aside)+" certificate pair(s) set aside: two workers died while answering with the same pair, so its names get the self-signed certificate; every other name is served", ev,
				"edge_error_tail with `cfm_certs_callback` names them (`a pair two workers died on is asked for`, sni=); a new certificate for the name serves it again; "+wayBack)
		}
	}
	switch nat.state {
	case "ok":
		if nat.own == "" {
			return sev.add(check, "warn", "the certificate store is loaded in the running edge but does not say that it answers handshakes (own=on): the running configuration is not CFM's current one", ev, edgecerts.Deploy)
		}
	case "":
		return sev.add(check, "unknown", "the edge's /__ssl_debug does not report the certificate store: cfm_certs.lua did not load, or the running configuration predates it", ev,
			"edge_error_tail shows why; `cfm-edge -t` and a reload")
	case "none":
		return sev.add(check, "unknown", "the running cfm-edge has no native lookup (cfm_certs_lookup_v1): nothing to compare", ev, "upgrade cfm-edge")
	case "notconf":
		return sev.add(check, "warn", "the running edge's workers have no certificate store: they run an older configuration (a reload pending or refused)", ev,
			"`cfm-edge -t` then reload the edge; `cfm edge check` shows certs-serve")
	case "busy":
		return sev.add(check, "warn", "the certificate store does not answer in the worker that was asked (busy): a worker without a reader slot serves the self-signed certificate, and tries again for a slot every minute", ev,
			"run it again: each run asks one worker; edge_error_tail with `cfm_certs_shadow` shows a worker without a slot")
	case "empty":
		return sev.add(check, "warn", "the certificate store holds nothing yet and no other stands behind it: every name gets the self-signed certificate until it has loaded, and after 5 s /__ssl_debug answers 503", ev,
			"run it again in a few seconds; edge_error_tail with `cfm_certs_shadow` shows why the file is not taken")
	case "bad":
		return sev.add(check, "warn", "the certificate store's current blob failed its checks in the worker that answered: it is rebuilt from the file on the next load", ev,
			"if it stays so, edge_error_tail with `cfm_certs_shadow` (check FAILED lines)")
	default:
		return sev.add(check, "unknown", "the certificate store did not answer ("+nat.state+")", ev, "run it again in a minute")
	}
	snapVer, snapComplete, snapOK := edgeHealthSnapshotVersion()
	ev["snapshot_version"], ev["snapshot_complete"], ev["snapshot_readable"] = snapVer, snapComplete, snapOK
	switch {
	case nat.version == idx.Version:
		return sev.add(check, "ok", "the native store holds the daemon's version ("+idx.Version+")", ev, "")
	case !snapOK:
		return sev.add(check, "unknown", "the daemon's snapshot (dump.json) cannot be read: the native store loads nothing new until it can", ev,
			"cfm_log_tail with `snapshot` shows the daemon's last write")
	case sslcollector.IsHeldVersion(snapVer):
		ev["snapshot_held"] = true
		if nat.version == snapVer {
			return sev.add(check, "warn", "the last certificate scan lost many names: the daemon's snapshot ("+snapVer+") keeps their previous certificates for about an hour or two, next to everything the scan found, and the native store holds it", ev, "if those sites were not removed on purpose, look for a lost mount; cfm_log_tail with `shrink guard` says how many names")
		}
		if w := edgeHealthSnapshotWritten(); w.IsZero() || now.Sub(w) >= edgeHealthCertBehind {
			ev["native_behind"] = true
			return sev.add(check, "critical", "the native certificate store holds version "+nat.version+" while the daemon's snapshot has been "+snapVer+" for over "+edgeHealthCertBehind.String()+" (the last scan lost many names, whose previous certificates it keeps): the store's loads are failing or refused", ev, refusals)
		}
		ev["measured"] = false
		return sev.add(check, "warn", "the last scan lost many names, the daemon's snapshot ("+snapVer+") keeps their previous certificates for a while, and the native store still holds "+nat.version+" (it loads a new snapshot within seconds)", ev, "run it again in a minute; edge_error_tail with `cfm_certs_shadow` if it stays so")
	case snapVer != idx.Version:
		ev["measured"] = false
		level := "ok"
		if now.Sub(idx.Since) >= edgeHealthCertBehind {
			level = "warn"
		}
		text := "not compared: the daemon has not written its index's version " + idx.Version + " to its snapshot (which holds " + snapVer + "; a write is on its way, or failed), so the native store cannot hold it"
		if nat.version != snapVer {
			text += "; the store holds " + nat.version
		}
		if level == "warn" {
			text += ". The store reads nothing else: new sites and renewals since then are not served until it is written"
		}
		return sev.add(check, level, text, ev, "cfm_log_tail with `snapshot` says which")
	}
	// From the file, when it came after the index: the shrink guard's hold has
	// ended, or a write that kept failing went through.
	since := idx.Since
	if r := edgeHealthSnapshotReplaced(); r.After(since) {
		since = r
	}
	age := now.Sub(since)
	if age < edgeHealthCertBehind {
		ev["measured"] = false
		return sev.add(check, "ok", "not compared yet: the daemon wrote it "+age.Truncate(time.Second).String()+" ago and the native store loads every 10 s (a finding after "+edgeHealthCertBehind.String()+")", ev, "")
	}
	ev["native_behind"] = true
	return sev.add(check, "critical",
		"the native certificate store holds version "+nat.version+" while the daemon wrote "+idx.Version+" "+age.Truncate(time.Minute).String()+" ago: its loads are failing or refused, so new sites and renewals since then are not served (there is no other store)",
		ev, refusals+"; "+wayBack)
}
