package detectors

// source_report.go — the per-detector source PLANNERS plus the dry-run
// "source resolution report" built on them.
//
// The planners are the single source of truth for how each srcresolve-adopted
// detector picks its log source (resolution + self-disable + provisional
// policy). The registers call them to wire real tailers; SourceReport calls
// the SAME functions to answer "which source would each section use on THIS
// host, and why?" without starting anything — the preview surface behind
// GET /api/v1/detectors/source-resolution, `cfm detectors-srcresolve`, the
// cfm-admin card and the detectors_srcresolve MCP tool. One logic, two
// consumers: the report can never drift from what the registers actually do
// (CLAUDE.md §5).

import (
	"path/filepath"
	"sort"
	"strings"
	"time"

	"cfm/internal/apiserver"
	"cfm/internal/detectors/exim"
	"cfm/internal/detectors/srcresolve"
)

// sourcePlan is one section's resolution outcome, shared by register wiring
// and the dry-run report.
type sourcePlan struct {
	res         srcresolve.Result
	passthrough bool // keep configured keys / package-internal resolution as-is
	disable     bool // section self-disables (register returns nil, nil)
	provisional bool // blind default in use; self-heals when the source appears
	// bootRace marks the SPECIFIC provisional case that warrants a forced
	// re-resolution retry: docker is present but the expected mail CONTAINER
	// was not found yet (mailcow mid-boot). It is deliberately NARROWER than
	// provisional — a host that has postfix installed but not logging where
	// expected, or any non-docker blind default, is provisional but NOT a
	// boot race (no container is coming, so retrying is pure churn).
	bootRace bool
	note     string
}

// Presence probes as swappable vars so planner tests never exec
// systemctl/docker on CI.
var (
	eximPresentFn      = eximPresent
	postfixPresentFn   = postfixPresent
	dockerCLIPresentFn = dockerCLIPresent
)

// hostEximActive reports whether exim is RUNNING on the host (an active
// exim.service / exim4.service). It narrows the boot-race retry: a host whose
// own exim is up is not waiting for a mailcow container, and on qualityweb
// (2026-10-27: cPanel, exim, the docker CLI installed with no container) the
// retry rebuilt every detector once a minute for five minutes after each
// restart, each rebuild a new webdetector Engine (the uniqIP windows emptied;
// the bridge and ingest sockets, since 2026-12-21, stay: their listeners
// outlive the Engine, webdetector bridge_listener.go and ingest_listener.go).
// It asks for the running unit, not the binary: Debian installs exim4 by
// default and a mailcow host keeps the binary with the service stopped
// (mailcow takes port 25). An exim not up yet at boot
// leaves the retry armed, and the next rebuild that sees it running clears it.
func hostEximActive(p srcresolve.Probes) bool {
	if p.UnitActive == nil {
		return false
	}
	return p.UnitActive("exim.service") || p.UnitActive("exim4.service")
}

// ── per-detector planners ─────────────────────────────────────────────────────

func planSSHSource(section string, kv KV, p srcresolve.Probes) sourcePlan {
	mode := strings.ToLower(kvStrClean(kv, "MODE", "auto"))
	res := srcresolve.Resolve(srcresolve.Spec{
		Service:           section,
		Mode:              mode,
		JournalUnit:       kvStrClean(kv, "JOURNAL_UNIT", ""),
		LogPath:           kvStrClean(kv, "LOG_PATH", ""),
		JournalCandidates: sshJournalUnits,
		FileCandidates:    sshLogFiles,
	}, p)
	if res.Kind != srcresolve.KindNone {
		return sourcePlan{res: res}
	}
	// Blind historical default: an explicit MODE=file keeps its old default
	// (/var/log/secure); everything else falls back to the journal default.
	why := res.Reason
	pl := sourcePlan{provisional: true, note: "nothing confirmed (" + why + "); tailing the historical default provisionally"}
	if mode == "file" {
		pl.res = srcresolve.Result{Kind: srcresolve.KindFile, Path: sshLogFiles[0], Reason: "provisional default (nothing confirmed)"}
	} else {
		pl.res = srcresolve.Result{Kind: srcresolve.KindJournal, Unit: sshJournalUnits[0], Reason: "provisional default (nothing confirmed)"}
	}
	return pl
}

func planDovecotSource(section string, kv KV, p srcresolve.Probes) sourcePlan {
	mode := strings.ToLower(kvStrClean(kv, "MODE", "auto"))
	res := srcresolve.Resolve(srcresolve.Spec{
		Service:           section,
		Mode:              mode,
		JournalUnit:       kvStrClean(kv, "JOURNAL_UNIT", ""),
		LogPath:           kvStrClean(kv, "LOG_PATH", ""),
		DockerContainer:   kvStrClean(kv, "DOCKER_CONTAINER", ""),
		JournalCandidates: dovecotJournalUnits,
		FileCandidates:    dovecotLogFiles,
		DockerPatterns:    dovecotDockerPatterns,
	}, p)
	if res.Kind != srcresolve.KindNone {
		return sourcePlan{res: res}
	}
	// Unlike postfix, dovecot deliberately falls back to the FILE default even
	// under an explicit MODE=journal that resolved nothing: dovecot logs to
	// syslog, so /var/log/maillog actually carries its lines (an empty journal
	// would not). It also has no package-internal autodetect/passthrough path,
	// so it must resolve to a concrete kind. This intentional cross-to-file is
	// safe here precisely because the file has the data — do not "align" it
	// with postfix's strict never-cross rule.
	pl := sourcePlan{
		res:         srcresolve.Result{Kind: srcresolve.KindFile, Path: dovecotLogFiles[0], Reason: "provisional default (nothing confirmed)"},
		provisional: true,
		note:        "nothing confirmed (" + res.Reason + "); tailing the historical default mail log provisionally",
	}
	// Boot-race retry ONLY when docker is present and no dovecot container was
	// found: a mailcow dovecot container may still be coming up (and can start
	// slightly after postfix, so dovecot must keep the retry alive on its own).
	// Without docker, or with the host's own exim running (hostEximActive),
	// there is nothing to wait for — provisional-on-file is the final answer,
	// so it is not flagged.
	if dockerCLIPresentFn() && !hostEximActive(p) {
		pl.bootRace = true
		pl.res.Reason = "provisional default (docker present, dovecot container not found yet)"
	}
	return pl
}

// planEximLogSource: file-only (docs/detectors-config-unification.md §3a —
// exim never syslogs its mainlog, so journald is not a candidate).
func planEximLogSource(section string, kv KV, p srcresolve.Probes) sourcePlan {
	res := srcresolve.Resolve(srcresolve.Spec{
		Service:        section,
		Mode:           "auto",
		LogPath:        kvStrClean(kv, "LOG_PATH", ""),
		FileCandidates: exim.MainlogCandidates,
	}, p)
	if res.Kind == srcresolve.KindFile {
		return sourcePlan{res: res}
	}
	if !eximPresentFn() {
		return sourcePlan{res: res, disable: true,
			note: "exim not present (no binary/unit) and no mainlog found; detector disabled (auto)"}
	}
	return sourcePlan{res: res, passthrough: true, provisional: true,
		note: "no mainlog confirmed at the standard locations; deferring to the detector's internal autodetect (provisional)"}
}

func planEximQueues(section string, kv KV) sourcePlan {
	if kvStrClean(kv, "TOTAL_CMD", "") == "" && kvStrClean(kv, "LIST_CMD", "") == "" && !eximPresentFn() {
		return sourcePlan{
			res:     srcresolve.Result{Kind: srcresolve.KindNone, Reason: "exim not present (no binary/unit)"},
			disable: true, note: "exim not present (no binary/unit); detector disabled (auto)",
		}
	}
	return sourcePlan{
		res:         srcresolve.Result{Kind: srcresolve.KindNone, Reason: "command-based section (exim -bpc / exim -bp)"},
		passthrough: true, note: "queue commands run on the host",
	}
}

func planPostfixLogSource(section string, kv KV, p srcresolve.Probes) sourcePlan {
	unit := kvStrClean(kv, "JOURNAL_UNIT", "")
	container := kvStrClean(kv, "DOCKER_CONTAINER", "")
	path := kvStrClean(kv, "LOG_PATH", "")
	mode := strings.ToLower(kvStrClean(kv, "MODE", "auto"))

	// JOURNAL_MATCHES is a raw journalctl match expression the resolver has no
	// notion of — explicit journal config, passed through verbatim.
	if kvStrClean(kv, "JOURNAL_MATCHES", "") != "" {
		return sourcePlan{
			res:         srcresolve.Result{Kind: srcresolve.KindNone, Reason: "explicit JOURNAL_MATCHES"},
			passthrough: true, note: "explicit JOURNAL_MATCHES; journald config used verbatim",
		}
	}
	// More than one explicit source key: the package's historical precedence
	// (journald > docker > file) decides, exactly as before the resolver —
	// never silently reorder an existing config's source choice.
	if explicitSourceKeys(unit, container, path) > 1 {
		return sourcePlan{
			res:         srcresolve.Result{Kind: srcresolve.KindNone, Reason: "multiple explicit source keys"},
			passthrough: true, note: "multiple explicit source keys set; used as-is (journald > docker > file)",
		}
	}

	res := srcresolve.Resolve(srcresolve.Spec{
		Service:           section,
		Mode:              mode,
		JournalUnit:       unit,
		LogPath:           path,
		DockerContainer:   container,
		JournalCandidates: postfixJournalUnits,
		JournalSignature:  postfixJournalSignature,
		FileCandidates:    postfixLogFiles,
		DockerPatterns:    postfixDockerPatterns,
	}, p)
	if res.Kind != srcresolve.KindNone {
		return sourcePlan{res: res}
	}
	if mode != "auto" && mode != "" {
		// Explicit mode that resolved nothing: never cross modes and never
		// self-disable — keep the operator's config exactly as written.
		return sourcePlan{res: res, passthrough: true,
			note: res.Reason + "; keeping explicit config as-is"}
	}
	if !postfixPresentFn() {
		if dockerCLIPresentFn() && !hostEximActive(p) {
			// Docker exists but no postfix container was discovered — the
			// daemon or container may simply not be up yet (boot ordering).
			// Inconclusive: stay alive on the blind default. A host whose own
			// exim is running expects no container (hostEximActive): postfix
			// is simply absent there.
			return sourcePlan{
				res:         srcresolve.Result{Kind: srcresolve.KindFile, Path: postfixLogFiles[1], Reason: "provisional default (docker present, container not found yet)"},
				provisional: true,
				bootRace:    true, // docker present, no postfix container yet → retry
				note:        "no postfix found but docker is present (container may not be up yet); auto re-resolves once it appears (" + res.Reason + ")",
			}
		}
		return sourcePlan{res: res, disable: true,
			note: "postfix not present (no binary/unit/container/log); detector disabled (auto)"}
	}
	return sourcePlan{
		res:         srcresolve.Result{Kind: srcresolve.KindFile, Path: postfixLogFiles[1], Reason: "provisional default (nothing confirmed)"},
		provisional: true,
		note:        "no log source confirmed (" + res.Reason + "); tailing the default provisionally",
	}
}

// planPostfixQueues also returns the effective queue commands ("" = let
// postfix.NewQueues fill its exact header-count defaults).
func planPostfixQueues(section string, kv KV, p srcresolve.Probes) (pl sourcePlan, totalCmd, listCmd string) {
	totalCmd = kvStrClean(kv, "TOTAL_CMD", "")
	listCmd = kvStrClean(kv, "LIST_CMD", "")
	if totalCmd != "" || listCmd != "" {
		return sourcePlan{
			res:         srcresolve.Result{Kind: srcresolve.KindNone, Reason: "explicit queue commands"},
			passthrough: true, note: "explicit TOTAL_CMD/LIST_CMD used verbatim",
		}, totalCmd, listCmd
	}
	if postfixPresentFn() {
		return sourcePlan{
			res:         srcresolve.Result{Kind: srcresolve.KindNone, Reason: "host postfix; stock mailq commands"},
			passthrough: true, note: "host postfix; stock mailq commands",
		}, "", ""
	}
	name, ok, why := srcresolve.DiscoverContainer(postfixDockerPatterns, p)
	switch {
	case ok:
		t, l := dockerizePostfixQueueCmds(name)
		return sourcePlan{
			res:  srcresolve.Result{Kind: srcresolve.KindDocker, Container: name, Reason: why},
			note: "queue commands wrapped in docker exec",
		}, t, l
	case dockerCLIPresentFn() && !hostEximActive(p):
		return sourcePlan{
			res:         srcresolve.Result{Kind: srcresolve.KindNone, Reason: why},
			passthrough: true, provisional: true, bootRace: true, // docker present, no postfix container yet → retry
			note: "no postfix found but docker is present (container may not be up yet); keeping host defaults — auto re-resolves once it appears",
		}, "", ""
	default:
		return sourcePlan{
			res:     srcresolve.Result{Kind: srcresolve.KindNone, Reason: "postfix not present (no binary/unit; " + why + ")"},
			disable: true, note: "postfix not present (no binary/unit); detector disabled (auto)",
		}, "", ""
	}
}

// planSection runs the source planner of a type that has one (the same call
// its register makes); ok is false for every other type.
func planSection(name, typ string, kv KV, probes srcresolve.Probes) (plan sourcePlan, ok bool) {
	switch typ {
	case "ssh_auth":
		return planSSHSource(name, kv, probes), true
	case "dovecot_auth":
		return planDovecotSource(name, kv, probes), true
	case "exim_security", "exim_relays":
		return planEximLogSource(name, kv, probes), true
	case "exim_queues":
		return planEximQueues(name, kv), true
	case "postfix_security", "postfix_relays":
		return planPostfixLogSource(name, kv, probes), true
	case "postfix_queues":
		plan, total, _ := planPostfixQueues(name, kv, probes)
		if total != "" {
			plan.note = strings.TrimSpace(plan.note + " · total_cmd: " + total)
		}
		return plan, true
	}
	return sourcePlan{}, false
}

// ── the dry-run report ────────────────────────────────────────────────────────

// sourceConfiguredKeys are the source-relevant keys echoed into report rows.
var sourceConfiguredKeys = []string{
	"MODE", "LOG_PATH", "REJECT_LOG_PATH", "JOURNAL_UNIT", "JOURNAL_MATCHES",
	"DOCKER_CONTAINER", "TOTAL_CMD", "LIST_CMD",
}

// legacyAutoTypes still carry their own pre-srcresolve autodetect. These ARE
// log-source-based detectors that srcresolve has not (yet) adopted — listing
// them here keeps the preview honest (they tail a file/journal), rather than
// mislabelling them "n/a — command/API/collector-based".
var legacyAutoTypes = map[string]string{
	"ftpd":           "own autodetect (journal probe + file scoring); resolution in its startup log",
	"mysql":          "own autodetect (LOG_PATH=auto error-log discovery); resolution in its startup log",
	"webdetector":    "edge log configured/derived (MODE=file|folder); see its startup log",
	"custom":         "own MODE/LOG_PATH/JOURNAL_UNIT resolution (per-section); see its startup log",
	"proxmox_auth":   "own journal/file tailer; resolution in its startup log",
	"cpanel":         "tails LOG_PATH (default /usr/local/cpanel/logs/login_log)",
	"ngm_auth":       "tails LOG_PATH (default /var/log/ngm/auth.log)",
	"panel_takeover": "tails ACCESS_LOG (default /usr/local/cpanel/logs/access_log), SESSION_LOG and BODY_FACTS_LOG",
}

// SourceReport answers "which log source would every section in cfgPath use
// on THIS host right now, and why?" by running the SAME planners the
// registers use — probes run (journalctl/systemctl/docker/stat), nothing is
// started or changed. Sections with ENABLED=0 are still planned so the
// operator previews what enabling would do.
func SourceReport(cfgPath string) ([]apiserver.DetectorSourceRow, error) {
	// Layered read — the report must preview the same merged view the manager
	// runs on, overlays included.
	secs, err := ReadLayeredFile(cfgPath)
	if err != nil {
		return nil, err
	}
	// One memoized probe set for the whole report: sections share host-global
	// questions (docker ps, the same journal units), and re-exec'ing them per
	// section would multiply probe timeouts on a wedged docker/systemd.
	probes := srcresolve.MemoProbes(srcresolve.DefaultProbes())

	names := make([]string, 0, len(secs.ByName))
	for name := range secs.ByName {
		if name == "global" || strings.HasSuffix(name, ".leniency") {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	rows := make([]apiserver.DetectorSourceRow, 0, len(names))
	for _, name := range names {
		kv := secs.ByName[name]
		typ, _ := SplitTypeInstance(name)
		row := apiserver.DetectorSourceRow{
			Section: name,
			Type:    typ,
			Enabled: kvBool(kv, "ENABLED", true),
		}
		for _, k := range sourceConfiguredKeys {
			if v := kvStrClean(kv, k, ""); v != "" {
				if row.Configured == nil {
					row.Configured = map[string]string{}
				}
				row.Configured[k] = v
			}
		}

		plan, planned := planSection(name, typ, kv, probes)
		switch {
		case planned:
		case typ == "modsec":
			// Not srcresolve, but its resolution is a pure function of
			// MODE/LOG_PATH and the files here: report the real target.
			mode := strings.ToLower(kvStrClean(kv, "MODE", "auto"))
			row.Engine = "legacy-auto"
			if mode != "file" && mode != "auto" {
				row.Kind, row.Note = "none", "unknown MODE "+mode+"; use MODE=file or MODE=auto"
				rows = append(rows, row)
				continue
			}
			res := resolveModsecLogPath(mode, kvStrClean(kv, "LOG_PATH", "auto"), modsecStat, scoreFile)
			row.Reason, row.Note = res.Reason, res.Warn
			if res.Path == "" {
				row.Kind = "none"
			} else {
				row.Kind, row.Target = "file", res.Path
			}
			rows = append(rows, row)
			continue
		default:
			if note, ok := legacyAutoTypes[typ]; ok {
				row.Engine, row.Kind, row.Note = "legacy-auto", "unreported", note
			} else if why, ok := sourcelessTypes[typ]; ok {
				row.Engine, row.Kind, row.Note = "n/a", "none", why
			} else {
				row.Engine, row.Kind, row.Note = "n/a", "none", "no log-source resolution reported for this type"
			}
			rows = append(rows, row)
			continue
		}

		row.Engine = "srcresolve"
		row.Reason = plan.res.Reason
		row.Provisional = plan.provisional
		row.WouldDisable = plan.disable
		row.Note = plan.note
		switch {
		case plan.disable:
			row.Kind = "disabled"
		case plan.passthrough:
			row.Kind = "as-configured"
		default:
			row.Kind = string(plan.res.Kind)
		}
		switch plan.res.Kind {
		case srcresolve.KindJournal:
			row.Target = plan.res.Unit
		case srcresolve.KindFile:
			row.Target = plan.res.Path
		case srcresolve.KindDocker:
			row.Target = plan.res.Container
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func init() {
	// The config-drift page asks whether a stock section missing from the live
	// file would self-disable here (its service is not on this host): the
	// planner's own decision, so exim4, a docker MTA or a mailcow dovecot
	// count as present exactly as they do for the detector.
	apiserver.SetDetectorWouldDisable(func(sections []string, kvs []map[string]string) []apiserver.DetectorPlanVerdict {
		probes := srcresolve.MemoProbes(srcresolve.DefaultProbes())
		out := make([]apiserver.DetectorPlanVerdict, len(sections))
		for i, sec := range sections {
			typ, _ := SplitTypeInstance(sec)
			if plan, ok := planSection(sec, typ, kvs[i], probes); ok {
				out[i] = apiserver.DetectorPlanVerdict{Planned: true, Disable: plan.disable, Why: plan.note}
			}
		}
		return out
	})
	apiserver.SetDetectorSourceReport(func(cfgDir string) ([]apiserver.DetectorSourceRow, time.Time, error) {
		rows, err := SourceReport(filepath.Join(cfgDir, "detectors.conf"))
		return rows, time.Now(), err
	})
}
