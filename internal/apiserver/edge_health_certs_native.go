package apiserver

// Check L: does cfm-edge's native certificate store hold the version the
// daemon wrote (`certs-native-fresh`)?
//
// The native store (cfm-edge's cfm_certs_shadow, the drop-in
// /etc/cfm-edge/cfm-certs.conf) loads the daemon's snapshot (dump.json, and
// its blob) on its own, every 10 s. Phase 3b serves from it only when its
// version is the Lua's (sslcollector.lua), and phase 4a (`callback=on`: the
// native store answers a handshake first) passes everything to the Lua once
// the store has been behind for 5 minutes, so a store left behind costs its
// certificates at most that long. In phase 4b (`alone=on`) the Lua's store
// sleeps: a store left behind goes on serving what it holds, so new sites and
// renewals are missing until somebody acts, and that is `critical`. A daemon
// that does not write its index's version for edgeHealthCertBehind is a
// `warn` then (the store cannot hold it, and no Lua reads the socket). A Lua store that had to wake
// (`lua_store=woken:<why>`) is a warn.
//
// In phase 4c (`own=on`) no Lua can wake: a breaker open, an empty or a
// damaged store (`native_own=`), which also make /__ssl_debug say 503, and a
// pair set aside (`native_aside=`) are `critical`.
//
// It also reports the native callback of the worker that answered
// (`native_callback=`): `open` is its breaker (two workers died in it, the
// Lua serves everything on this node until it is turned off and on again), a
// warn whatever the versions say.
//
// Three versions: the daemon's index, the snapshot on disk, and the native
// store's (the edge's /__ssl_debug, `native_version=`, cfm-edge's
// cfm_certs_lookup_v1). The store can only hold what was written:
//   - snapshot == index, native == it: ok;
//   - snapshot == index, native another one for edgeHealthCertBehind after
//     the index changed: warn (the store's loads fail or are refused:
//     `edge_error_tail cfm_certs_shadow` says which);
//   - snapshot held (a "held-" version): the daemon's shrink guard keeps
//     the names a large loss would drop for a while, next to the index's own
//     (sslcollector's snapshot_hold.go), so the version is the file's own:
//     warn, since a scan that lost that many names is a lost mount or a
//     bulk removal, and warn as behind when the store does not hold it
//     edgeHealthCertBehind after it was written;
//   - snapshot != index: the daemon has not written the index's version (a
//     write failed, or is on its way): not the store's to hold, reported,
//     not judged.
// A store that answers nothing (no symbol, not configured, empty, busy) is
// `unknown` or explained, never `ok` on a comparison that did not happen.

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
	// callback: on, off, open (its breaker), or "" (a cfm-edge without
	// callback=, or an edge Lua too old to say)
	callback string
	// luaStore (phase 4b, alone=on): asleep, woken:<why>, or "" (the Lua's
	// store is loaded as ever)
	luaStore string
	// own (phase 4c, own=on): on, breaker, empty or damaged (cfm-edge's own
	// callback, no Lua behind it), or "" (own= off, or not reported)
	own string
	// aside is how many pairs the store set aside because two workers died on
	// them (own=on)
	aside int
	// probe503: the running config's /__ssl_debug can answer 503
	probe503 bool
}

var (
	// edgeHealthEdgeNativeCert reads the native store's state (tests stub it).
	edgeHealthEdgeNativeCert = readEdgeNativeCertState
	// edgeHealthSnapshotVersion reads the on-disk snapshot's header.
	edgeHealthSnapshotVersion = sslcollector.SnapshotVersion
	edgeHealthSnapshotWritten = sslcollector.SnapshotWritten
	// edgeHealthSnapshotReplaced is when it got its version.
	edgeHealthSnapshotReplaced = sslcollector.SnapshotReplaced
	// edgeHealthCertsDropIn says whether the native store's drop-in exists.
	edgeHealthCertsDropIn = func() bool {
		var s edgecerts.State
		s.ReadFile()
		return s.Exists
	}
	// edgeHealthCertsShipped says whether CFM's live configuration holds the
	// store's directive itself (phase 4c step B: no Lua to go back to).
	edgeHealthCertsShipped = func() bool {
		var s edgecerts.State
		s.ReadFile()
		return s.Shipped
	}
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
		case "native_callback":
			st.callback = safeToken(v, 32)
		case "lua_store":
			st.luaStore = safeToken(v, 32)
		case "native_own":
			st.own = safeToken(v, 32)
		case "native_aside":
			st.aside, _ = strconv.Atoi(v)
		case "probe_503":
			st.probe503 = v == "1"
		case "native_gen":
			st.generation, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	return st, nil
}

func nativeCertFreshFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "certs-native-fresh"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here: no native certificate store",
			map[string]any{"measured": false}, "")
	}
	if !edgeHealthCertsDropIn() {
		return sev.add(check, "ok", "the native certificate store is off ("+edgecerts.DropIn+" absent): the Lua's store serves alone",
			map[string]any{"measured": false, "drop_in": edgecerts.DropIn}, "")
	}
	ev := map[string]any{"drop_in": edgecerts.DropIn, "behind_after_sec": int(edgeHealthCertBehind / time.Second)}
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
	if nat.callback != "" {
		ev["native_callback"] = nat.callback
	}
	// shipped: CFM's own configuration, so no switch and no Lua store
	shipped := edgeHealthCertsShipped()
	ownOff := "`cfm edge certs own off` brings the Lua back"
	notLoaded := edgecerts.DropIn + " exists but the running edge's workers have no native store: the drop-in is not loaded (a reload pending, or CFM's config does not include it)"
	noLookup := "upgrade cfm-edge, or remove " + edgecerts.DropIn
	if shipped {
		ev["shipped"], ev["drop_in"] = true, edgecerts.MainConf
		notLoaded = edgecerts.MainConf + " has the certificate store, but the running edge's workers do not: it runs an older configuration (a reload pending or refused)"
		noLookup = "upgrade cfm-edge"
		ownOff = edgecerts.ShippedWayBack
	}
	// alone: the Lua's store does not stand behind the native one
	alone := nat.luaStore != "" || nat.own != ""
	if nat.luaStore != "" {
		ev["lua_store"] = nat.luaStore
	}
	ev["probe_503"] = nat.probe503
	if nat.own != "" {
		ev["native_own"], ev["native_aside"] = nat.own, nat.aside
	}
	// own=on: nothing stands behind the native store (its breaker included,
	// so this comes before the callback's)
	const ownDown = ": every name gets the self-signed certificate, /__ssl_debug answers 503 and the DNAT failsafe takes the edge out of the path (the origin serves, without WAF and challenge) until it serves again"
	// the breaker is in the store's shared memory, which a reload keeps
	breakerOut := "the breaker stays open until `native off` and `native on`"
	if shipped {
		breakerOut = "the breaker stays open until the edge is restarted (out of the path: `cfm edge off`, `systemctl restart cfm-edge`, `cfm edge on`)"
	}
	switch nat.own {
	case "breaker":
		return sev.add(check, "critical", "the native certificate callback is OFF on this node (own=on): workers died in it within 10 minutes, on more than one pair"+ownDown, ev,
			"edge_error_tail with `cfm_certs_callback` and `exited on signal` shows the deaths; "+breakerOut+"; "+ownOff)
	case "empty", "damaged":
		return sev.add(check, "critical", "the native certificate store cannot serve this node (own=on, "+nat.own+")"+ownDown, ev,
			"edge_error_tail with `cfm_certs_shadow` shows why the file is not taken; "+ownOff)
	}
	if nat.own != "" && nat.aside > 0 {
		return sev.add(check, "critical", itoa(nat.aside)+" certificate pair(s) set aside (own=on): two workers died while answering with the same pair, so its names get the self-signed certificate; every other name is served", ev,
			"edge_error_tail with `cfm_certs_callback` names them (`a pair two workers died on is asked for`, sni=); a new certificate for the name serves it again; "+ownOff)
	}
	if nat.own != "" && nat.state == "busy" {
		return sev.add(check, "warn", "the native store does not answer in the worker that was asked (busy, own=on): a worker without a reader slot serves the self-signed certificate, and tries again for a slot every minute", ev,
			"run it again: each run asks one worker; edge_error_tail with `cfm_certs_shadow` shows a worker without a slot")
	}
	if nat.callback == "open" {
		return sev.add(check, "warn", "the native certificate callback is OFF on this node: two workers died in it within 10 minutes, and its breaker passes every handshake to the Lua (which serves as before phase 4a)", ev,
			"edge_error_tail with `cfm_certs_callback` and `exited on signal` shows the deaths; `cfm edge certs native off` until it is understood (off, then on, closes the breaker)")
	}
	if nat.state == "busy" && strings.HasPrefix(nat.luaStore, "woken") {
		// a worker with no reader slot never answers anything else
		return sev.add(check, "warn", "the native store does not answer in the worker that was asked (busy), and the Lua's store had to wake there ("+nat.luaStore+", alone=on): that worker serves from the Lua until the next reload", ev,
			"edge_error_tail with `alone=on` and `cfm_certs_shadow` shows when and why; once that is understood, a reload puts it back to sleep")
	}
	switch nat.state {
	case "ok":
	case "":
		if shipped, serr := edgecerts.Shipped(); serr == nil && shipped {
			return sev.add(check, "unknown", "the edge's /__ssl_debug does not report the native store, although its configuration does: cfm_certs.lua did not load", ev,
				"edge_error_tail shows why; `cfm-edge -t` and a reload")
		}
		return sev.add(check, "unknown", "the edge's /__ssl_debug does not report the native store (its config predates the report): nothing to compare", ev,
			"deploy CFM's edge config (the package's deploy) and reload the edge")
	case "none":
		return sev.add(check, "unknown", "the running cfm-edge has no native lookup (cfm_certs_lookup_v1): nothing to compare", ev,
			noLookup)
	case "notconf":
		return sev.add(check, "warn", notLoaded, ev,
			"`cfm-edge -t` then reload the edge; `cfm edge check` shows certs-serve")
	case "empty":
		if nat.own != "" {
			return sev.add(check, "warn", "the native store holds nothing yet and no other store stands behind it (own=on): every name gets the self-signed certificate until it has loaded, and after 5 s /__ssl_debug answers 503", ev,
				"run it again in a few seconds; edge_error_tail with `cfm_certs_shadow` shows why the file is not taken")
		}
		if alone {
			return sev.add(check, "warn", "the native store holds nothing and the Lua's store sleeps behind it (alone=on; "+nat.luaStore+"): it wakes by itself, and until it has loaded the worker serves the self-signed certificate", ev,
				"edge_error_tail with `cfm_certs_shadow` shows why the file is not taken; `cfm edge certs alone off` keeps the Lua's store loaded")
		}
		return sev.add(check, "unknown", "the native store holds nothing yet: the edge has just started, or every load was refused", ev,
			"run it again in a minute; if it stays so, edge_error_tail with `cfm_certs_shadow` shows why")
	case "bad":
		return sev.add(check, "warn", "the native store's current blob failed its checks in the worker that answered: it is rebuilt from the file on the next load", ev,
			"if it stays so, edge_error_tail with `cfm_certs_shadow` (check FAILED lines)")
	default:
		return sev.add(check, "unknown", "the native store did not answer ("+nat.state+")", ev, "run it again in a minute")
	}
	snapVer, snapComplete, snapOK := edgeHealthSnapshotVersion()
	ev["snapshot_version"], ev["snapshot_complete"], ev["snapshot_readable"] = snapVer, snapComplete, snapOK
	switch {
	case nat.version == idx.Version && strings.HasPrefix(nat.luaStore, "woken"):
		return sev.add(check, "warn", "the native store holds the daemon's version ("+idx.Version+"), but the Lua's store had to wake in the worker that answered ("+nat.luaStore+", alone=on) and stays loaded until the next reload", ev,
			"edge_error_tail with `alone=on` shows when and why; once that is understood, a reload puts it back to sleep")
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
			behindSev := "warn"
			if alone {
				behindSev = "critical"
			}
			return sev.add(check, behindSev, "the native certificate store holds version "+nat.version+" while the daemon's snapshot has been "+snapVer+" for over "+edgeHealthCertBehind.String()+" (the last scan lost many names, whose previous certificates it keeps): the store's loads are failing or refused", ev, "edge_error_tail with `cfm_certs_shadow` shows the refusals (`refused`, `not published`, `check FAILED`)")
		}
		ev["measured"] = false
		return sev.add(check, "warn", "the last scan lost many names, the daemon's snapshot ("+snapVer+") keeps their previous certificates for a while, and the native store still holds "+nat.version+" (it loads a new snapshot within seconds)", ev, "run it again in a minute; edge_error_tail with `cfm_certs_shadow` if it stays so")
	case snapVer != idx.Version:
		ev["measured"] = false
		level := "ok"
		if alone && now.Sub(idx.Since) >= edgeHealthCertBehind {
			// 4a's Lua reads the daemon's socket; asleep, only the file counts
			level = "warn"
		}
		text := "not compared: the daemon has not written its index's version " + idx.Version + " to its snapshot (which holds " + snapVer + "; a write is on its way, or failed), so the native store cannot hold it"
		if nat.version != snapVer {
			text += "; the store holds " + nat.version
		}
		if level == "warn" {
			text += ". No Lua store reads the daemon's socket instead: new sites and renewals since then are not served until it is written"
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
	const refusals = "edge_error_tail with `cfm_certs_shadow` shows the refusals (`refused`, `not published`, `check FAILED`)"
	if shipped {
		return sev.add(check, "critical",
			"the native certificate store holds version "+nat.version+" while the daemon wrote "+idx.Version+" "+age.Truncate(time.Minute).String()+" ago: its loads are failing or refused, so new sites and renewals since then are not served (there is no other store)",
			ev, refusals+"; "+ownOff)
	}
	if alone {
		return sev.add(check, "critical",
			"the native certificate store holds version "+nat.version+" while the daemon wrote "+idx.Version+" "+age.Truncate(time.Minute).String()+" ago: its loads are failing or refused. The Lua's store sleeps ("+nat.luaStore+", alone=on), so new sites and renewals since then are not served",
			ev, "`cfm edge certs "+map[bool]string{true: "own", false: "alone"}[nat.own != ""]+" off` brings the Lua's store back (RELOADS the edge); edge_error_tail with `cfm_certs_shadow` shows the refusals (`refused`, `not published`, `check FAILED`)")
	}
	return sev.add(check, "warn",
		"the native certificate store holds version "+nat.version+" while the daemon wrote "+idx.Version+" "+age.Truncate(time.Minute).String()+" ago: its loads are failing or refused. The Lua serves those handshakes (3b serves natively only the Lua's own version, and callback=on passes everything to it after 30 load intervals behind, 5 minutes by default)",
		ev, "edge_error_tail with `cfm_certs_shadow` shows the refusals (`refused`, `not published`, `check FAILED`)")
}
