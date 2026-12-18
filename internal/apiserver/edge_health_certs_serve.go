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
// Either warns. A binary that cannot be read is `unknown`, never `ok`.
//
// Evidence only for a drop-in with serve=: without it nothing reads the
// parameter, and the store (shadow, or none) is reported as such.

import (
	"context"

	"cfm/internal/edgecerts"
	"cfm/internal/edgeengine"
)

// edgeHealthCertsServe reads the drop-in and the binaries (a seam: tests
// stub it).
var edgeHealthCertsServe = probeCertsServe

func probeCertsServe(ctx context.Context, engine string) edgecerts.State {
	var s edgecerts.State
	s.ReadFile()
	if !s.Exists || !s.ServeParam {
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
	ev := map[string]any{"drop_in": edgecerts.DropIn}
	if engine != "cfm-edge" {
		// No active edge: a serve= the installed binary cannot read is
		// exactly what keeps cfm-edge from starting (the prestart guard
		// could not remove it), so that one still warns.
		if s.Exists && s.ServeParam && s.BinErr == nil && !s.BinServe {
			ev["installed_binary"], ev["installed_has_symbol"] = edgecerts.EdgeBin, false
			return sev.add(check, "warn",
				"no edge is active here, and "+edgecerts.DropIn+" has serve= while the installed "+edgecerts.EdgeBin+" lacks "+edgecerts.ServeSymbol+": cfm-edge's config test fails on it, so cfm-edge cannot start",
				ev, "run `cfm edge certs serve off` (removes serve=), then `cfm-edge -t` and start the edge")
		}
		ev["measured"] = false
		return sev.add(check, "ok", "no cfm-edge is active here: no native certificate store to read", ev, "")
	}
	if !s.Exists {
		ev["store"] = "off"
		return sev.add(check, "ok", "no native certificate store (no "+edgecerts.DropIn+")", ev, "")
	}
	if s.FileErr != nil && !s.ServeParam {
		ev["error"] = s.FileErr.Error()
		return sev.add(check, "unknown", "cannot read the native certificate store's drop-in: "+s.FileErr.Error(), ev,
			"look at "+edgecerts.DropIn+": `cfm edge certs` reads one `cfm_certs_shadow <path> [params];` line")
	}
	if s.FileErr != nil {
		ev["error"] = s.FileErr.Error()
	}
	ev["serve"] = s.Parsed.Serve
	if !s.ServeParam {
		ev["store"] = "shadow"
		return sev.add(check, "ok", "the native certificate store runs in shadow (no serve=): nothing reads a parameter an older binary could refuse", ev, "")
	}
	ev["store"] = "serve=" + s.Parsed.Serve
	if s.FileErr != nil {
		ev["store"] = "serve= (a drop-in of another shape)"
	}
	ev["installed_binary"] = edgecerts.EdgeBin
	if s.BinErr != nil {
		ev["installed_error"] = s.BinErr.Error()
	} else {
		ev["installed_has_symbol"] = s.BinServe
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
		}
	}
	if m := s.Mismatch(); m != "" {
		return sev.add(check, "warn",
			edgecerts.DropIn+" has serve=, but "+m+": a cfm-edge without "+edgecerts.ServeSymbol+" refuses the parameter and with it the whole config",
			ev, "run `cfm edge certs serve off` (removes serve=, tests, reloads); or bring the binary up to date: upgrade cfm-edge, or restart the edge into the installed binary out of the path (`cfm edge off`, `systemctl restart cfm-edge`, `cfm edge on`)")
	}
	if s.FileErr != nil {
		// a shape `cfm edge certs` does not edit: its serve= value is not
		// read, so do not claim it serves
		return sev.add(check, "unknown", "serve= in a drop-in of a shape `cfm edge certs` does not edit ("+s.FileErr.Error()+"); the binaries read serve=", ev,
			"look at "+edgecerts.DropIn+": one `cfm_certs_shadow <path> [params];` line")
	}
	if s.BinErr != nil || s.MasterErr != nil || (s.MasterPID > 0 && s.MasterExErr != nil) {
		return sev.add(check, "unknown", "serve= in "+edgecerts.DropIn+", and a binary that loads it could not be read", ev, "")
	}
	if !s.PkgGuard {
		ev["package_guard"] = false
		return sev.add(check, "warn",
			"serve= in "+edgecerts.DropIn+", and the installed cfm-edge carries no downgrade guard ("+edgecerts.PackageGuardGlob+"): a downgrade from it would leave serve= next to a binary that refuses it (every reload failing; only CFM's guard before a start is left)",
			ev, "upgrade cfm-edge to a build that carries it, or `cfm edge certs serve off`")
	}
	ev["package_guard"] = true
	what := "serves the native store's certificates (serve=on, only the pair each worker's own store would serve)"
	if s.Parsed.Serve == "off" {
		what = "says serve=off"
	}
	return sev.add(check, "ok", "the native certificate store "+what+", and the installed and running binaries both read serve=", ev, "")
}
