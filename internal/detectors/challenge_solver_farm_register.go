package detectors

import (
	"strings"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/detectors/meta"
	"cfm/internal/detectors/solverfarm"
	"cfm/internal/logging"
	"cfm/internal/webdetector"
)

// challenge_solver_farm turns the challenge-solve event stream into a per-vhost
// "distributed solver farm" finding.
//
// The thresholds were first calibrated against 23h of production edge traffic
// containing a live farm, at 60s / 40 (the figures are in the solverfarm
// package doc). That calibration was ONE server over ONE day. Since 2026-10-27
// the defaults are 180s / 30 / 15 (solverfarm.DefaultWindow and friends),
// re-measured on the fleet: at 15 subnets a Greek shop's ad traffic read as a
// farm. A very
// large vhost with a genuinely global mobile audience could still spread
// wider, which is why the threshold is a config knob and the detector ships
// alert-only.
//
// Alert-only is structural, not a burn-in default: the detector stamps
// ip_scope=host and enforcement=observe on every alert: the first stops the sink
// resolving a source IP for a finding whose Key is a vhost (its fallback would
// otherwise scrape one out of the User-Agents the alert quotes), the second stops
// it short of any block if a BLOCK policy is configured. At ~1 solve per IP a
// per-IP ban cannot work — the address never returns — and the pool is
// residential, so banning it risks a real customer. Deciding what to DO about a
// flagged vhost (raise difficulty, rate-limit issuance, block a cluster) is a
// separate deliberate change.
//
// Leave BLOCK unset on this section: it would not block (enforcement=observe
// wins) but it WOULD move the alert onto the observe path, which logs without
// notifying.
func init() {
	meta.Register(meta.DetectorMeta{
		TypeKey:     "challenge_solver_farm",
		Title:       "Challenge solver farm",
		Description: "Detects distributed challenge-solving botnets by the spread of solver subnets per vhost. Alert-only.",
		DefaultsTemplate: map[string]string{
			"ENABLED":          "1",
			"EVERY":            "30s",
			"WINDOW":           "180s",
			"MIN_SUBNETS":      "30",
			"MIN_SOLVES":       "15",
			"COOLDOWN":         "30m",
			"ACTION":           "observe",
			"PREFIX_V4":        "24",
			"PREFIX_V6":        "48",
			"FP_TRACK":         "1",
			"MIN_FP_SUBNETS":   "8",
			"MIN_FP_COUNTRIES": "6",
			"NOTIFY_COOLDOWN":  "6h",
			// Cross-host fingerprint-concentration track (Phase 2). Default-on,
			// log-only through its own burn-in. Share is the primary guard;
			// solves_per_ip is NOT a gate (burn-in showed it does not separate).
			"XH_TRACK":              "1",
			"XH_WINDOW":             "30m",
			"MIN_XH_HOST_SHARE_PCT": "50",
			"MIN_XH_HOSTS":          "4",
			"MIN_XH_COUNTRIES":      "12",
			"MIN_XH_SUBNETS":        "30",
			// The JA4N shadow (solverfarm/shadow.go): log-only.
			"JA4N_SHADOW": "1",
		},
		LeniencySupported:   false,
		LeniencyRecommended: false,
	})

	Register("challenge_solver_farm", func(section string, kv KV, global KV) (core.PeriodicDetector, error) {
		cfg := solverFarmConfig(section, kv, global)
		// Setting BLOCK here does not block — enforcement=observe wins — but it
		// moves the alert onto a path that logs without notifying. "BLOCK = dryrun
		// while tuning" is what every other section teaches, so the most likely
		// operator action on a new alert-only detector is exactly the one that
		// makes it go quiet. Say so rather than let them discover it by silence.
		if raw := strings.TrimSpace(kvStrClean(kv, "BLOCK", "")); raw != "" {
			logging.Logf("[%s] BLOCK=%q is set but this detector never blocks; it only suppresses the alert's notification. Remove BLOCK and use ACTION in [%s] instead.",
				section, raw, section)
		}

		d := solverfarm.New(cfg)
		d.SetName(section)

		// Feed the "farmed right now" mark the WebUI badges from. Fires on every
		// over-threshold evaluation rather than on the alert, because the alert
		// is suppressed for COOLDOWN (30m) while the farm keeps running — a badge
		// driven by alerts would blink off mid-attack.
		d.SetFarmHook(webdetector.MarkSolverFarm)
		// Same, but keyed by the convicting fingerprint — the fingerprint-anchored
		// spine the per-IP challenge score reads (docs/challenge.md §11).
		d.SetFarmFPHook(webdetector.MarkSolverFarmFingerprint)

		// The JA4N shadow (solverfarm/shadow.go, docs/challenge.md §11): a
		// twin with the same tracks, keyed on the solve's JA4N instead of its
		// coarse TLS id, run at the end of every pass. Log-only: no alert, no
		// mark, no finding to the fleet store. JA4N_SHADOW = 0 turns it off.
		var twin *solverfarm.Detector
		if kvBool(kv, "JA4N_SHADOW", true) {
			twin = newJA4NTwin(d, cfg, section, func(line string) { logging.LogfABUSESHADOW("%s", line) })
		}
		feedTwin := ja4nTwinFeed(d, twin)

		webdetector.SubscribeChallengeSolveEvents(func(s webdetector.ChallengeSolve) {
			ev := s.InputEvent()
			d.Enqueue(ev)
			feedTwin(ev, s.JA4N)
		})
		// The withheld solves too (v2=unsolicited, failed Rung 1, no cookie;
		// since 2026-12-03 also a would_ask ask, CHALLENGE_V2_CONFIRM_ASK):
		// a farm pre-solving the page on fresh IPs is exactly the cluster this
		// detector convicts. Until 2026-11-18 those solves reached it as plain
		// unarmed solves; withholding their cookie must not hide them from it.
		webdetector.SubscribeChallengeWithheldEvents(func(s webdetector.ChallengeSolve) {
			d.Enqueue(s.WithheldInputEvent())
			feedTwin(s.WithheldInputEvent(), s.JA4N)
		})
		return d, nil
	})
}

// solverFarmConfig builds the detector's Config from its section. A key the
// section omits takes the solverfarm.Default* value (a node whose
// detectors.conf predates a key), which TestSolverFarmDefaultsAgree pins.
func solverFarmConfig(section string, kv KV, global KV) solverfarm.Config {
	defEvery := kvDur(global, "DEFAULT_EVERY", 30*time.Second)

	// ACTION decides what a flagged vhost gets. Absent = observe, so a config
	// predating the key is unchanged. A value we cannot honour falls back to
	// observe and says so loudly — an operator must never be left believing
	// enforcement is on when it is not.
	action, note := solverfarm.ParseAction(kvStrClean(kv, "ACTION", ""))
	if note != "" {
		logging.Logf("[%s] %s", section, note)
	}

	return solverfarm.Config{
		Every:             kvDur(kv, "EVERY", defEvery),
		Action:            action,
		Window:            kvDur(kv, "WINDOW", solverfarm.DefaultWindow),
		MinSubnets:        kvInt(kv, "MIN_SUBNETS", solverfarm.DefaultMinSubnets),
		MinSolves:         kvInt(kv, "MIN_SOLVES", solverfarm.DefaultMinSolves),
		PrefixV4:          kvInt(kv, "PREFIX_V4", 24),
		PrefixV6:          kvInt(kv, "PREFIX_V6", 48),
		Cooldown:          kvDur(kv, "COOLDOWN", 30*time.Minute),
		MaxTrackedPerHost: kvInt(kv, "MAX_TRACKED_PER_HOST", 20000),
		MaxQueue:          kvInt(kv, "MAX_QUEUE", 20000),
		SampleLimit:       kvInt(kv, "SAMPLE_LIMIT", 10),
		AllowHosts:        csvKV(kv, "ALLOW_HOSTS"),
		AllowIPs:          csvKV(kv, "ALLOW_IPS"),
		AllowNets:         csvKV(kv, "ALLOW_NETS"),
		AllowUAContains:   csvKV(kv, "ALLOW_UA_CONTAINS"),
		FPTrack:           kvBool(kv, "FP_TRACK", true),
		MinFPSubnets:      kvInt(kv, "MIN_FP_SUBNETS", 8),
		MinFPCountries:    kvInt(kv, "MIN_FP_COUNTRIES", 6),
		AllowFPs:          csvKV(kv, "ALLOW_FPS"),
		NotifyCooldown:    kvDur(kv, "NOTIFY_COOLDOWN", 6*time.Hour),
		// Cross-host track. Share is read as an integer percent (idiomatic
		// integer knob) and converted to a fraction; solves_per_ip is not a
		// config gate (evidence only).
		XHTrack:        kvBool(kv, "XH_TRACK", true),
		XHWindow:       kvDur(kv, "XH_WINDOW", 30*time.Minute),
		MinXHHostShare: float64(kvInt(kv, "MIN_XH_HOST_SHARE_PCT", 50)) / 100.0,
		MinXHHosts:     kvInt(kv, "MIN_XH_HOSTS", 4),
		MinXHCountries: kvInt(kv, "MIN_XH_COUNTRIES", 12),
		MinXHSubnets:   kvInt(kv, "MIN_XH_SUBNETS", 30),
	}
}

// newJA4NTwin builds the JA4N shadow twin of d and attaches it: the same
// config, log-only, without ALLOW_FPS (tls_fp ids name no JA4N), each finding
// written through logLine.
func newJA4NTwin(d *solverfarm.Detector, cfg solverfarm.Config, section string, logLine func(string)) *solverfarm.Detector {
	tcfg := cfg
	tcfg.Action = solverfarm.ActionLogonly
	tcfg.AllowFPs = nil
	twin := solverfarm.New(tcfg)
	twin.SetName(section + "/ja4n_shadow")
	twin.SetShadow(func(sf solverfarm.ShadowFinding) { logLine(twin.ShadowLine(sf)) })
	d.SetTwin(twin)
	return twin
}

// ja4nTwinFeed returns what feeds one solve or withheld solve to the twin
// (a no-op without one). Only what the primary would count: its filters,
// and not a tls_fp the operator exempted (ALLOW_FPS; the twin has no list of
// its own), so both keys read the same solves. A solve with no JA4N is
// counted for coverage (apart when it has no tls_fp either: a trusted
// proxy's or plain HTTP) and goes no further.
func ja4nTwinFeed(d, twin *solverfarm.Detector) func(core.InputEvent, string) {
	return func(ev core.InputEvent, ja4n string) {
		if twin == nil {
			return
		}
		if !d.Accepts(ev) || d.FPAllowed(ev.Fingerprint) {
			return
		}
		ja4n = strings.ToLower(strings.TrimSpace(ja4n))
		twin.CountCoverage(ja4n != "", strings.TrimSpace(ev.Fingerprint) != "")
		if ja4n == "" {
			return
		}
		ev.Fingerprint = ja4n
		twin.Enqueue(ev)
	}
}
