package detectors

// source_status.go — the "is this section's source there?" answer behind
// detectors_status (source_probe_ok / source_probe_message) and the cfm-admin
// Detectors list's dot.
//
// It used to be one stat of LOG_PATH, or MODE=journal/docker taken on its
// word. Every section without either read "log path not configured", and the
// page showed it amber ("waiting") although it ran fine: the sections that
// read no log at all (in-process events, queue commands, host checks) and the
// ones that find their own source (exim's mainlog, ftpd, mysql, the srcresolve
// planners). Now:
//
//   - a section type that reads no log answers ok, with what it reads instead
//     (sourcelessTypes);
//   - a register that resolved a source records it at build time
//     (noteResolvedSource) and the answer is THAT source: a file is opened on
//     every poll, as before, so a log that disappears still shows (a
//     provisional default file too, unless a container may still come up);
//     a provisional journal unit, nothing found, or a self-disabled section
//     (queue sections included) answers not ok with the register's own words;
//   - anything else keeps the old LOG_PATH / MODE check.
//
// It runs on every manager poll (2.5 s), so it must stay cheap: a map read and
// at most one open.

import (
	"os"
	"strings"
	"sync"
)

// sourcelessTypes are the section types that tail no log. The value is what
// the section reads instead, shown as the status message.
var sourcelessTypes = map[string]string{
	cfmEndpointsType:           "no log source: in-process control-plane security events",
	cfmEndpointsLegacyType:     "no log source: in-process control-plane security events",
	loginBruteforceType:        "no log source: in-process login failures (web detector)",
	"challenge_cookie_discard": "no log source: in-process challenge events (web detector)",
	"challenge_solver_farm":    "no log source: in-process challenge events (web detector)",
	"waf_security":             "no log source: in-process WAF hit events",
	accountTakeoverType:        "no log source of its own: ssh, FTP and mail logins from their readers, and cPanel's access_log where there is one",
	"health":                   "no log source: host checks (services, ports, disks, backups)",
	wafType:                    "no log source: settings of the edge's WAF",
	"mysql_governor":           "no log source: config-only section (the governor runs on its own)",
	"exim_queues":              "no log source: queue commands (exim -bpc / exim -bp)",
	"postfix_queues":           "no log source: queue commands (mailq)",
}

// Resolved-source kinds a register records.
const (
	srcKindFile     = "file"
	srcKindDir      = "dir"
	srcKindJournal  = "journal"
	srcKindDocker   = "docker"
	srcKindNone     = "none"     // nothing found; the detector runs without a source
	srcKindDisabled = "disabled" // the section self-disabled on this host
)

type resolvedSource struct {
	Kind        string
	Target      string // path, unit or container
	Provisional bool   // a blind default, not a confirmed source
	BootRace    bool   // provisional while a container may still come up
	Note        string // the register's own words, shown when not ok
}

var resolvedSources = struct {
	mu sync.Mutex
	m  map[string]resolvedSource
}{m: map[string]resolvedSource{}}

// noteResolvedSource records which source a register wired for a section.
// Each build overwrites the section's record.
func noteResolvedSource(section string, rs resolvedSource) {
	resolvedSources.mu.Lock()
	resolvedSources.m[section] = rs
	resolvedSources.mu.Unlock()
}

func lookupResolvedSource(section string) (resolvedSource, bool) {
	resolvedSources.mu.Lock()
	defer resolvedSources.mu.Unlock()
	rs, ok := resolvedSources.m[section]
	return rs, ok
}

// noteSourcePlan records a srcresolve planner's outcome as wired.
func noteSourcePlan(section string, plan sourcePlan) {
	rs := resolvedSource{Provisional: plan.provisional, BootRace: plan.bootRace, Note: plan.note}
	switch {
	case plan.disable:
		rs.Kind = srcKindDisabled
	case plan.passthrough && !plan.provisional:
		// Explicit config used verbatim (or a package-internal default the
		// planner vouches for): the register's own source keys decide; the
		// old LOG_PATH / MODE check answers for it.
		forgetResolvedSource(section)
		return
	default:
		switch plan.res.Kind {
		case "journal":
			rs.Kind, rs.Target = srcKindJournal, plan.res.Unit
		case "docker":
			rs.Kind, rs.Target = srcKindDocker, plan.res.Container
		case "file":
			rs.Kind, rs.Target = srcKindFile, plan.res.Path
		default:
			rs.Kind = srcKindNone
		}
	}
	if rs.Note == "" {
		rs.Note = plan.res.Reason
	}
	noteResolvedSource(section, rs)
}

// resetResolvedSources drops every record; the manager calls it before a
// build, which records each section's source again.
func resetResolvedSources() {
	resolvedSources.mu.Lock()
	resolvedSources.m = map[string]resolvedSource{}
	resolvedSources.mu.Unlock()
}

func forgetResolvedSource(section string) {
	resolvedSources.mu.Lock()
	delete(resolvedSources.m, section)
	resolvedSources.mu.Unlock()
}

// sectionSourceStatus answers source_probe_ok / source_probe_message for one
// configured section.
func sectionSourceStatus(section, typ string, kv KV) (bool, string) {
	rs, recorded := lookupResolvedSource(section)
	if recorded && rs.Kind == srcKindDisabled {
		// A queue section that self-disabled (no MTA here) says so too.
		return rs.status()
	}
	if why, ok := sourcelessTypes[typ]; ok {
		return true, why
	}
	if recorded {
		return rs.status()
	}
	return probeSourceStatus(kv)
}

func (rs resolvedSource) status() (bool, string) {
	note := strings.TrimSpace(rs.Note)
	switch rs.Kind {
	case srcKindDisabled:
		return false, "self-disabled on this host: " + orDefault(note, "its service is not present")
	case srcKindNone:
		return false, "no log source found: " + orDefault(note, "set LOG_PATH / JOURNAL_UNIT")
	}
	if rs.Provisional && (rs.BootRace || rs.Kind != srcKindFile) {
		// Waiting on a container, or a journal unit nothing confirmed: the
		// detector may be reading nothing.
		return false, "provisional source " + rs.Kind + " " + rs.Target + ": " + orDefault(note, "nothing confirmed yet")
	}
	switch rs.Kind {
	case srcKindFile:
		f, err := os.Open(rs.Target) // #nosec G304 -- the path the register itself resolved and tails.
		if err != nil {
			return false, "log file unreadable: " + err.Error()
		}
		_ = f.Close()
		if rs.Provisional {
			// A fallback file with nothing else to wait for (dovecot's mail
			// log on a host without docker) IS the source: it opens, so ok.
			return true, "log file readable (default, not confirmed by a probe): " + rs.Target
		}
		return true, "log file readable: " + rs.Target
	case srcKindDir:
		st, err := os.Stat(rs.Target)
		if err != nil {
			return false, "log dir unreadable: " + err.Error()
		}
		if !st.IsDir() {
			return false, "log dir is not a directory: " + rs.Target
		}
		return true, "log dir readable: " + rs.Target
	case srcKindJournal:
		return true, "journal unit " + rs.Target
	case srcKindDocker:
		return true, "docker container " + rs.Target
	}
	return false, "unknown source kind " + rs.Kind
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// probeSourceStatus is the check for a section no register recorded: an
// explicit MODE=journal/docker, or an LOG_PATH that opens.
func probeSourceStatus(kv KV) (bool, string) {
	mode := strings.ToLower(strings.TrimSpace(kvStrClean(kv, "MODE", "")))
	logPath := strings.TrimSpace(kvStrClean(kv, "LOG_PATH", ""))
	switch mode {
	case "journal":
		return true, "journal source configured"
	case "docker":
		return true, "docker source configured"
	}
	if logPath == "" {
		return false, "log path not configured"
	}
	f, err := os.Open(logPath) // #nosec G304 -- detector LOG_PATH is explicitly configured by admin.
	if err != nil {
		return false, "log file unreadable: " + err.Error()
	}
	_ = f.Close()
	return true, "log file readable"
}
