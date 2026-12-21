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
//
// `blob=` (`cfm edge certs blob on`, phase 3c step 3: the store loads the
// daemon's dump.blob in place of parsing dump.json) and `parse=` (`cfm edge
// certs parse on`: every pair parsed with OpenSSL at load) are judged the
// same way, each on its own symbol (cfm_certs_blob_v1, cfm_certs_parse_v1).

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
	if !s.Exists || (!s.ServeParam && !s.BlobParam && !s.ParseParam) {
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
		for _, c := range []struct {
			param    string
			has, bin bool
		}{{edgecerts.ParamServe, s.ServeParam, s.BinServe}, {edgecerts.ParamBlob, s.BlobParam, s.BinBlob}, {edgecerts.ParamParse, s.ParseParam, s.BinParse}} {
			if s.Exists && c.has && s.BinErr == nil && !c.bin {
				ev["installed_binary"], ev["installed_has_symbol"] = edgecerts.EdgeBin, false
				ev["param"] = c.param
				return sev.add(check, "warn",
					"no edge is active here, and "+edgecerts.DropIn+" has "+c.param+"= while the installed "+edgecerts.EdgeBin+" lacks "+edgecerts.SymbolOf(c.param)+": cfm-edge's config test fails on it, so cfm-edge cannot start",
					ev, "run `cfm edge certs "+c.param+" off` (removes "+c.param+"=), then `cfm-edge -t` and start the edge")
			}
		}
		ev["measured"] = false
		return sev.add(check, "ok", "no cfm-edge is active here: no native certificate store to read", ev, "")
	}
	if !s.Exists {
		ev["store"] = "off"
		return sev.add(check, "ok", "no native certificate store (no "+edgecerts.DropIn+")", ev, "")
	}
	anyParam := s.ServeParam || s.BlobParam || s.ParseParam
	if s.FileErr != nil && !anyParam {
		ev["error"] = s.FileErr.Error()
		return sev.add(check, "unknown", "cannot read the native certificate store's drop-in: "+s.FileErr.Error(), ev,
			"look at "+edgecerts.DropIn+": `cfm edge certs` reads one `cfm_certs_shadow <path> [params];` line")
	}
	if s.FileErr != nil {
		ev["error"] = s.FileErr.Error()
	}
	ev["serve"] = s.Parsed.Serve
	ev["blob"] = s.Parsed.Blob
	ev["parse"] = s.Parsed.ParseOpt
	if !anyParam {
		ev["store"] = "shadow"
		return sev.add(check, "ok", "the native certificate store runs in shadow (no serve=, blob= or parse=): nothing reads a parameter an older binary could refuse", ev, "")
	}
	var st []string
	if s.ServeParam {
		st = append(st, "serve="+s.Parsed.Serve)
	}
	if s.BlobParam {
		st = append(st, "blob="+s.Parsed.Blob)
	}
	if s.ParseParam {
		st = append(st, "parse="+s.Parsed.ParseOpt)
	}
	ev["store"] = strings.Join(st, " ")
	if s.FileErr != nil {
		ev["store"] = "serve=/blob=/parse= (a drop-in of another shape)"
	}
	ev["installed_binary"] = edgecerts.EdgeBin
	if s.BinErr != nil {
		ev["installed_error"] = s.BinErr.Error()
	} else {
		ev["installed_has_symbol"] = s.BinServe
		ev["installed_has_blob_symbol"] = s.BinBlob
		ev["installed_has_parse_symbol"] = s.BinParse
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
		}
	}
	if m := s.Mismatch(); m != "" {
		p := s.MismatchParam()
		return sev.add(check, "warn",
			edgecerts.DropIn+" has "+p+"=, but "+m+": a cfm-edge without "+edgecerts.SymbolOf(p)+" refuses the parameter and with it the whole config",
			ev, "run `"+s.WayOut()+"` (removes it, tests, reloads); or bring the binary up to date: upgrade cfm-edge, or restart the edge into the installed binary out of the path (`cfm edge off`, `systemctl restart cfm-edge`, `cfm edge on`)")
	}
	if s.FileErr != nil {
		// a shape `cfm edge certs` does not edit: its serve= value is not
		// read, so do not claim it serves
		return sev.add(check, "unknown", "serve=/blob=/parse= in a drop-in of a shape `cfm edge certs` does not edit ("+s.FileErr.Error()+"); the binaries read them", ev,
			"look at "+edgecerts.DropIn+": one `cfm_certs_shadow <path> [params];` line")
	}
	if s.BinErr != nil || s.MasterErr != nil || (s.MasterPID > 0 && s.MasterExErr != nil) {
		return sev.add(check, "unknown", "serve=/blob=/parse= in "+edgecerts.DropIn+", and a binary that loads it could not be read", ev, "")
	}
	if !s.PkgGuard {
		ev["package_guard"] = false
		return sev.add(check, "warn",
			"serve=/blob=/parse= in "+edgecerts.DropIn+", and the installed cfm-edge carries no downgrade guard ("+edgecerts.PackageGuardGlob+"): a downgrade from it would leave the parameter next to a binary that refuses it (every reload failing; only CFM's guard before a start is left)",
			ev, "upgrade cfm-edge to a build that carries it, or "+offFor(s))
	}
	ev["package_guard"] = true
	what := "runs in shadow"
	switch s.Parsed.Serve {
	case "on":
		what = "serves the native store's certificates (serve=on, only the pair each worker's own store would serve)"
	case "off":
		what = "says serve=off"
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
	var present []string
	for _, c := range []struct {
		name string
		has  bool
	}{{"serve=", s.ServeParam}, {"blob=", s.BlobParam}, {"parse=", s.ParseParam}} {
		if c.has {
			present = append(present, c.name)
		}
	}
	reads := present[0]
	if n := len(present); n > 1 {
		reads = strings.Join(present[:n-1], ", ") + " and " + present[n-1]
	}
	return sev.add(check, "ok", "the native certificate store "+what+", and the installed and running binaries both read "+reads, ev, "")
}

// offFor is the way out for every parameter the drop-in holds:
// `cfm edge certs <param> off`, joined by " / ".
func offFor(s edgecerts.State) string {
	var w []string
	for _, c := range []struct {
		name string
		has  bool
	}{{edgecerts.ParamServe, s.ServeParam}, {edgecerts.ParamBlob, s.BlobParam}, {edgecerts.ParamParse, s.ParseParam}} {
		if c.has {
			w = append(w, "`cfm edge certs "+c.name+" off`")
		}
	}
	return strings.Join(w, " / ")
}
