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
// certificates at most that long. In phase 4b there is no Lua store to fall
// back to. This is 3b's freshness gate kept as an alert.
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
}

var (
	// edgeHealthEdgeNativeCert reads the native store's state (tests stub it).
	edgeHealthEdgeNativeCert = readEdgeNativeCertState
	// edgeHealthSnapshotVersion reads the on-disk snapshot's header.
	edgeHealthSnapshotVersion = sslcollector.SnapshotVersion
	edgeHealthSnapshotWritten = sslcollector.SnapshotWritten
	// edgeHealthCertsDropIn says whether the native store's drop-in exists.
	edgeHealthCertsDropIn = func() bool {
		var s edgecerts.State
		s.ReadFile()
		return s.Exists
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
	if resp.StatusCode != http.StatusOK {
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
	if nat.callback == "open" {
		return sev.add(check, "warn", "the native certificate callback is OFF on this node: two workers died in it within 10 minutes, and its breaker passes every handshake to the Lua (which serves as before phase 4a)", ev,
			"edge_error_tail with `cfm_certs_callback` and `exited on signal` shows the deaths; `cfm edge certs native off` until it is understood (off, then on, closes the breaker)")
	}
	switch nat.state {
	case "ok":
	case "":
		return sev.add(check, "unknown", "the edge's /__ssl_debug does not report the native store (its config predates the report): nothing to compare", ev,
			"deploy CFM's edge config (the package's deploy) and reload the edge")
	case "none":
		return sev.add(check, "unknown", "the running cfm-edge has no native lookup (cfm_certs_lookup_v1): nothing to compare", ev,
			"upgrade cfm-edge, or remove "+edgecerts.DropIn)
	case "notconf":
		return sev.add(check, "warn", edgecerts.DropIn+" exists but the running edge's workers have no native store: the drop-in is not loaded (a reload pending, or CFM's config does not include it)", ev,
			"`cfm-edge -t` then reload the edge; `cfm edge check` shows certs-serve")
	case "empty":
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
			return sev.add(check, "warn", "the native certificate store holds version "+nat.version+" while the daemon's snapshot has been "+snapVer+" for over "+edgeHealthCertBehind.String()+" (the last scan lost many names, whose previous certificates it keeps): the store's loads are failing or refused", ev, "edge_error_tail with `cfm_certs_shadow` shows the refusals (`refused`, `not published`, `check FAILED`)")
		}
		ev["measured"] = false
		return sev.add(check, "warn", "the last scan lost many names, the daemon's snapshot ("+snapVer+") keeps their previous certificates for a while, and the native store still holds "+nat.version+" (it loads a new snapshot within seconds)", ev, "run it again in a minute; edge_error_tail with `cfm_certs_shadow` if it stays so")
	case snapVer != idx.Version:
		ev["measured"] = false
		text := "not compared: the daemon has not written its index's version " + idx.Version + " to its snapshot (which holds " + snapVer + "; a write is on its way, or failed), so the native store cannot hold it"
		if nat.version != snapVer {
			text += "; the store holds " + nat.version
		}
		return sev.add(check, "ok", text, ev, "cfm_log_tail with `snapshot` says which")
	}
	age := now.Sub(idx.Since)
	if age < edgeHealthCertBehind {
		ev["measured"] = false
		return sev.add(check, "ok", "not compared yet: the index changed "+age.Truncate(time.Second).String()+" ago and the native store loads every 10 s (a finding after "+edgeHealthCertBehind.String()+")", ev, "")
	}
	ev["native_behind"] = true
	return sev.add(check, "warn",
		"the native certificate store holds version "+nat.version+" while the daemon wrote "+idx.Version+" "+age.Truncate(time.Minute).String()+" ago: its loads are failing or refused. The Lua serves those handshakes (3b serves natively only the Lua's own version, and callback=on passes everything to it after 30 load intervals behind, 5 minutes by default)",
		ev, "edge_error_tail with `cfm_certs_shadow` shows the refusals (`refused`, `not published`, `check FAILED`)")
}
