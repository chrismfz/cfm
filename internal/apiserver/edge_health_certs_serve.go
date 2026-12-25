package apiserver

// Check K: can the edge's binaries read the native certificate store's
// `serve=` (`certs-serve`)?
//
// `cfm edge certs serve on` adds serve=on to the cfm_certs_shadow line of
// /etc/cfm-edge/cfm-certs.conf (docs/ssl-collector.md "Phase 3b"). Only a
// cfm-edge exporting cfm_certs_serve_v1 (cfm-edge #75) knows that parameter;
// an older one refuses the whole config. So a drop-in with serve= next to:
//   - an installed binary without the symbol (a downgrade): the next config
//     test, start or package deploy fails (the edge's prestart guard,
//     scripts/cfm-edge-certs-guard.sh, removes serve= before a start; this
//     says it is pending);
//   - a running master without it (the package upgraded the file but the
//     edge still runs the old binary): the next reload fails.
// Since phase 4c's step B the directive is a line of CFM's own configuration
// (edgecerts.State.Shipped): judged the same way, but the way out is an
// up-to-date cfm-edge, never a switch.
//
// Either warns. A binary that cannot be read is `unknown`, never `ok`.
//
// Evidence only for a drop-in with serve=: without it nothing reads the
// parameter, and the store (shadow, or none) is reported as such.
//
// `blob=` (`cfm edge certs blob on`, phase 3c step 3: the store loads the
// daemon's dump.blob in place of parsing dump.json), `parse=` (`cfm edge
// certs parse on`: every pair parsed with OpenSSL at load), `callback=`
// (`cfm edge certs native on`, phase 4a: the native store answers a handshake
// before the Lua), `alone=` (`cfm edge certs alone on`, phase 4b: the Lua's
// store sleeps) and `own=` (`cfm edge certs own on`, phase 4c: the callback
// is cfm-edge's own, no Lua behind it) are judged the same way, each on its own symbol
// (cfm_certs_blob_v1, cfm_certs_parse_v1, cfm_certs_callback_v1,
// cfm_certs_alone_v1, cfm_certs_own_v1).

import (
	"context"
	"strings"

	"cfm/internal/edgecerts"
	"cfm/internal/edgeengine"
)

// edgeHealthCertsServe reads the drop-in and the binaries (a seam: tests
// stub it).
var edgeHealthCertsServe = probeCertsServe

func probeCertsServe(ctx context.Context, engine string) edgecerts.State {
	var s edgecerts.State
	s.ReadFile()
	if !s.Exists || len(s.Present()) == 0 {
		return s
	}
	unit := "cfm-edge.service"
	if prof, ok := edgeengine.Lookup(engine); ok && prof.Unit() != "" {
		unit = prof.Unit()
	}
	pid, err := edgeHealthMainPID(ctx, unit)
	if err != nil {
		s.MasterErr = err
		pid = 0
	}
	s.ReadBinaries(pid)
	return s
}

// certsServeFinding turns the probe into Check K's finding.
func certsServeFinding(engine string, s edgecerts.State, sev *severityTracker) map[string]any {
	const check = "certs-serve"
	ev := map[string]any{"drop_in": s.File()}
	const upToDate = "upgrade cfm-edge, or restart the edge into the installed binary out of the path (`cfm edge off`, `systemctl restart cfm-edge`, `cfm edge on`)"
	if s.Shipped {
		ev["shipped"] = true
	}
	if engine != "cfm-edge" {
		// No active edge: a serve= the installed binary cannot read is
		// exactly what keeps cfm-edge from starting (the prestart guard
		// could not remove it), so that one still warns.
		for _, c := range s.Uses() {
			if s.Exists && c.Has && s.BinErr == nil && !c.Bin {
				ev["installed_binary"], ev["installed_has_symbol"] = edgecerts.EdgeBin, false
				ev["param"] = c.Param
				hint := "run `" + edgecerts.OffCommand(c.Param) + "` (removes " + c.Param + "=), then `cfm-edge -t` and start the edge"
				if s.Shipped {
					hint = "upgrade cfm-edge, then `cfm-edge -t` and start the edge; " + edgecerts.ShippedWayBack
				}
				return sev.add(check, "warn",
					"no edge is active here, and "+s.File()+" has "+c.Param+"= while the installed "+edgecerts.EdgeBin+" lacks "+edgecerts.SymbolOf(c.Param)+": cfm-edge's config test fails on it, so cfm-edge cannot start",
					ev, hint)
			}
		}
		ev["measured"] = false
		return sev.add(check, "ok", "no cfm-edge is active here: no native certificate store to read", ev, "")
	}
	if !s.Exists {
		ev["store"] = "off"
		return sev.add(check, "ok", "no native certificate store (no "+edgecerts.DropIn+")", ev, "")
	}
	present := s.Present()
	anyParam := len(present) > 0
	if s.FileErr != nil && !anyParam {
		ev["error"] = s.FileErr.Error()
		return sev.add(check, "unknown", "cannot read the native certificate store's drop-in: "+s.FileErr.Error(), ev,
			"look at "+s.File()+": `cfm edge certs` reads one `cfm_certs_shadow <path> [params];` line")
	}
	if s.FileErr != nil {
		ev["error"] = s.FileErr.Error()
	}
	ev["serve"] = s.Parsed.Serve
	ev["blob"] = s.Parsed.Blob
	ev["parse"] = s.Parsed.ParseOpt
	ev["callback"] = s.Parsed.Callback
	ev["alone"] = s.Parsed.Alone
	ev["own"] = s.Parsed.Own
	if !anyParam {
		ev["store"] = "shadow"
		return sev.add(check, "ok", "the native certificate store runs in shadow (no serve=, blob=, parse=, callback=, alone= or own=): nothing reads a parameter an older binary could refuse", ev, "")
	}
	var st []string
	for _, p := range present {
		st = append(st, p+"="+s.Parsed.Value(p))
	}
	ev["store"] = strings.Join(st, " ")
	if s.FileErr != nil {
		ev["store"] = "serve=/blob=/parse=/callback=/alone=/own= (a drop-in of another shape)"
	}
	ev["installed_binary"] = edgecerts.EdgeBin
	if s.BinErr != nil {
		ev["installed_error"] = s.BinErr.Error()
	} else {
		ev["installed_has_symbol"] = s.BinServe
		ev["installed_has_blob_symbol"] = s.BinBlob
		ev["installed_has_parse_symbol"] = s.BinParse
		ev["installed_has_callback_symbol"] = s.BinCallback
		ev["installed_has_alone_symbol"] = s.BinAlone
		ev["installed_has_own_symbol"] = s.BinOwn
	}
	if s.MasterErr != nil {
		ev["master_error"] = s.MasterErr.Error()
	}
	if s.MasterPID > 0 {
		ev["master_pid"], ev["master_exe"] = s.MasterPID, s.MasterExe
		if s.MasterExErr != nil {
			ev["master_exe_error"] = s.MasterExErr.Error()
		} else {
			ev["master_has_symbol"] = s.MasterServe
			ev["master_has_blob_symbol"] = s.MasterBlob
			ev["master_has_parse_symbol"] = s.MasterParse
			ev["master_has_callback_symbol"] = s.MasterCallback
			ev["master_has_alone_symbol"] = s.MasterAlone
			ev["master_has_own_symbol"] = s.MasterOwn
		}
	}
	if m := s.Mismatch(); m != "" {
		p := s.MismatchParam()
		hint := "run `" + s.WayOut() + "` (removes it, tests, reloads); or bring the binary up to date: " + upToDate
		if s.Shipped {
			hint = upToDate
		}
		return sev.add(check, "warn",
			s.File()+" has "+p+"=, but "+m+": a cfm-edge without "+edgecerts.SymbolOf(p)+" refuses the parameter and with it the whole config",
			ev, hint)
	}
	if s.FileErr != nil {
		// a shape `cfm edge certs` does not edit: its serve= value is not
		// read, so do not claim it serves
		return sev.add(check, "unknown", "serve=/blob=/parse=/callback=/alone=/own= in a drop-in of a shape `cfm edge certs` does not edit ("+s.FileErr.Error()+"); the binaries read them", ev,
			"look at "+s.File()+": one `cfm_certs_shadow <path> [params];` line")
	}
	if s.BinErr != nil || s.MasterErr != nil || (s.MasterPID > 0 && s.MasterExErr != nil) {
		return sev.add(check, "unknown", "serve=/blob=/parse=/callback=/alone=/own= in "+s.File()+", and a binary that loads it could not be read", ev, "")
	}
	// the downgrade guard edits the drop-in: nothing of it for CFM's own line
	if !s.PkgGuard && !s.Shipped {
		ev["package_guard"] = false
		return sev.add(check, "warn",
			"serve=/blob=/parse=/callback=/alone=/own= in "+edgecerts.DropIn+", and the installed cfm-edge carries no downgrade guard ("+edgecerts.PackageGuardGlob+"): a downgrade from it would leave the parameter next to a binary that refuses it (every reload failing; only CFM's guard before a start is left)",
			ev, "upgrade cfm-edge to a build that carries it, or "+offFor(s))
	}
	ev["package_guard"] = s.PkgGuard
	what := "runs in shadow"
	if s.Parsed.CallbackOn() {
		what = "answers handshakes first, the Lua what it passes (callback=on; each worker's cfm_certs_callback line says how many)"
	}
	if s.Parsed.OwnOn() {
		what = "answers every handshake with cfm-edge's own callback, no Lua behind it (own=on)"
	}
	switch s.Parsed.Serve {
	case "on":
		serving := "serves the native store's certificates (serve=on, only the pair each worker's own store would serve)"
		if s.Parsed.OwnOn() {
			what += "; serve=on does nothing with it"
		} else if s.Parsed.CallbackOn() {
			what += "; the Lua, for those, " + serving
		} else {
			what = serving
		}
	case "off":
		if s.Parsed.CallbackOn() {
			what += "; serve=off"
		} else {
			what = "says serve=off"
		}
	}
	if s.BlobParam {
		if s.Parsed.Blob == "on" {
			what += "; blob=on (asked: a load for a new dump.json takes the daemon's dump.blob; the edge's loaded line says whether it did)"
		} else {
			what += "; blob=" + s.Parsed.Blob
		}
	}
	if s.ParseParam {
		if s.Parsed.ParseOpt == "on" {
			what += "; parse=on (every pair parsed with OpenSSL at load; the edge's loaded line says parse_ms=)"
		} else {
			what += "; parse=" + s.Parsed.ParseOpt
		}
	}
	if s.CallbackParam && !s.Parsed.CallbackOn() && !s.Parsed.OwnOn() {
		what += "; callback=" + s.Parsed.Callback
	}
	if s.OwnParam && !s.Parsed.OwnOn() {
		what += "; own=" + s.Parsed.Own
	}
	if s.AloneParam && !s.Parsed.OwnOn() {
		switch {
		case s.Parsed.Alone != "on":
			what += "; alone=" + s.Parsed.Alone
		case s.Parsed.CallbackOn():
			what += "; alone=on (the Lua's own store sleeps until it is needed)"
		default:
			what += "; alone=on, which does nothing without callback=on"
		}
	}
	reads := present[0] + "="
	if n := len(present); n > 1 {
		reads = strings.Join(present[:n-1], "=, ") + "= and " + present[n-1] + "="
	}
	return sev.add(check, "ok", "the native certificate store "+what+", and the installed and running binaries both read "+reads, ev, "")
}

// offFor is the way out for every parameter the drop-in holds:
// `cfm edge certs <param> off`, joined by " / ".
func offFor(s edgecerts.State) string {
	var w []string
	for _, p := range s.Present() {
		w = append(w, "`"+edgecerts.OffCommand(p)+"`")
	}
	return strings.Join(w, " / ")
}
