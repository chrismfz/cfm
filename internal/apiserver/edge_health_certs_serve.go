package apiserver

// Check K: does the edge's live configuration have cfm-edge's certificate
// store answering, and can the edge's binaries read that line
// (`certs-serve`)?
//
// The line is CFM's own (`cfm_certs_shadow … blob=on own=on;` in
// cfm-edge.conf, docs/ssl-collector.md) and nothing stands behind the store.
// So this warns when:
//   - the live configuration has no such line (one older than CFM's, whose
//     replacement was refused): what answers is the node's old drop-in, or
//     nothing (served-cert, check J, asks the edge);
//   - the installed cfm-edge does not know a parameter of it (a downgrade):
//     the next config test, start or package deploy fails;
//   - the running master does not (the package replaced the file, the edge
//     still runs the old binary): the next reload fails.
// A binary or a configuration that cannot be read is `unknown`, never `ok`.

import (
	"context"

	"cfm/internal/edgecerts"
	"cfm/internal/edgeengine"
)

// edgeHealthCertsServe reads the configuration and the binaries (a seam:
// tests stub it).
var edgeHealthCertsServe = probeCertsServe

func probeCertsServe(ctx context.Context, engine string) edgecerts.State {
	var s edgecerts.State
	s.ReadConf()
	if s.Line == "" {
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
	ev := map[string]any{"config": edgecerts.MainConf}
	if engine != "cfm-edge" {
		// No active edge: a parameter the installed binary cannot read is
		// what keeps cfm-edge from starting, so that one still warns.
		if s.BinErr == nil && len(s.BinMissing) > 0 {
			ev["installed_binary"], ev["installed_lacks"] = edgecerts.EdgeBin, s.BinMissing
			return sev.add(check, "warn",
				"no edge is active here, and cfm-edge cannot start: "+s.Mismatch(), ev,
				"upgrade cfm-edge, then `cfm-edge -t` and start the edge")
		}
		ev["measured"] = false
		return sev.add(check, "ok", "no cfm-edge is active here: no certificate store to read", ev, "")
	}
	switch {
	case s.ConfErr != nil:
		ev["error"] = s.ConfErr.Error()
		return sev.add(check, "unknown", "cannot read the edge's configuration: "+s.ConfErr.Error(), ev, "")
	case !s.Own:
		ev["store"] = s.Line
		return sev.add(check, "warn",
			"the edge's live configuration has no certificate store line of its own (`"+edgecerts.Directive+" … own=on`), so it is an older one than this CFM's: a node's old drop-in may still answer the handshakes, but CFM ships nothing for it any more", ev, edgecerts.Deploy)
	}
	ev["store"], ev["installed_binary"] = s.Line, edgecerts.EdgeBin
	if s.BinErr != nil {
		ev["installed_error"] = s.BinErr.Error()
	} else if len(s.BinMissing) > 0 {
		ev["installed_lacks"] = s.BinMissing
	}
	if s.MasterErr != nil {
		ev["master_error"] = s.MasterErr.Error()
	}
	if s.MasterPID > 0 {
		ev["master_pid"], ev["master_exe"] = s.MasterPID, s.MasterExe
		if s.MasterExErr != nil {
			ev["master_exe_error"] = s.MasterExErr.Error()
		} else if len(s.MasterMissing) > 0 {
			ev["master_lacks"] = s.MasterMissing
		}
	}
	if m := s.Mismatch(); m != "" {
		return sev.add(check, "warn", "cfm-edge cannot read the certificate store's line in "+edgecerts.MainConf+": "+m, ev, edgecerts.UpToDate)
	}
	if u := s.Unknown(); u != "" {
		return sev.add(check, "unknown", "the certificate store is in the edge's configuration, but "+u, ev, "")
	}
	return sev.add(check, "ok", "cfm-edge's own certificate store answers every handshake (own=on), and the installed and running binaries both read its line", ev, "")
}
