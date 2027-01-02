package dnat

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"cfm/internal/edgeengine"
	"cfm/internal/firewall"
	"cfm/internal/systemdunit"
)

var panelMap = panelMappingMap()
var panelTargetPorts = panelMappingTargetPorts()

var challengeHTTPPortRe = regexp.MustCompile(`(?:^|\s)port=(\d+)`)
var panelChallengeModeLineRe = regexp.MustCompile(`set \$cfm_panel_challenge_mode "[^"]*";`)

type panelPortAccessStats struct {
	HitsRecent           map[int]int
	LastSeenByPort       map[int]time.Time
	XferRedirect2083Seen bool
}

func readPanelPortAccessStats(path string, now time.Time, recentWindow time.Duration) panelPortAccessStats {
	stats := panelPortAccessStats{HitsRecent: map[int]int{}, LastSeenByPort: map[int]time.Time{}}
	b, err := os.ReadFile(path)
	if err != nil {
		return stats
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "[challenge_http]") {
			continue
		}
		if strings.Contains(line, "uri=/xfercpanel") || strings.Contains(line, "uri=/xfercpsess") {
			if strings.Contains(line, "host=") && strings.Contains(line, ":2083") {
				stats.XferRedirect2083Seen = true
			}
		}
		m := challengeHTTPPortRe.FindStringSubmatch(line)
		if len(m) != 2 {
			continue
		}
		port, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		if !isPanelTargetPort(port) {
			continue
		}
		ts, ok := parseChallengeHTTPLineTime(line)
		if !ok {
			continue
		}
		if ts.After(stats.LastSeenByPort[port]) {
			stats.LastSeenByPort[port] = ts
		}
		if now.Sub(ts) <= recentWindow {
			stats.HitsRecent[port]++
		}
	}
	return stats
}

func parseChallengeHTTPLineTime(line string) (time.Time, bool) {
	if len(line) < len("2006-01-02 15:04:05") {
		return time.Time{}, false
	}
	ts, err := time.ParseInLocation("2006-01-02 15:04:05", line[:19], time.UTC)
	if err != nil {
		return time.Time{}, false
	}
	return ts, true
}

func isPanelTargetPort(port int) bool {
	for _, p := range panelTargetPorts {
		if p == port {
			return true
		}
	}
	return false
}

type panelOpts struct {
	mode      string
	priority  int
	challenge string
}

const panelChallengeEnabledMode = "forced"
const panelChallengeDisabledMode = "off"
const defaultPanelChallengeMode = panelChallengeEnabledMode

var panelChallengeEnabledStatePath = "/var/lib/cfm/panel_challenge_enabled"
var panelChallengeModeStatePath = panelChallengeEnabledStatePath

func setPanelChallengeModeInConfig(content, mode string) string {
	repl := fmt.Sprintf(`set $cfm_panel_challenge_mode %q;`, mode)
	return panelChallengeModeLineRe.ReplaceAllStringFunc(content, func(string) string { return repl })
}

func applyPanelChallengeModeToPaths(mode string, paths []string) error {
	enabled := mode != panelChallengeDisabledMode
	mode = panelChallengeMode(enabled)
	replaced := false
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		updated := setPanelChallengeModeInConfig(string(b), mode)
		if updated == string(b) {
			continue
		}
		replaced = true
		if err := os.WriteFile(path, []byte(updated), 0o644); err != nil {
			return fmt.Errorf("update %s: %w", path, err)
		}
	}
	if !replaced {
		return nil
	}
	return nil
}

func persistPanelChallengeEnabled(enabled bool) error {
	if err := os.MkdirAll(filepath.Dir(panelChallengeModeStatePath), cfmStateDirMode); err != nil {
		return err
	}
	v := "0\n"
	if enabled {
		v = "1\n"
	}
	return os.WriteFile(panelChallengeModeStatePath, []byte(v), 0o644)
}

func loadPersistedPanelChallengeEnabled() bool {
	b, err := os.ReadFile(panelChallengeModeStatePath)
	if err != nil {
		return false
	}
	v := strings.TrimSpace(strings.ToLower(string(b)))
	return v == "1" || v == "true" || v == "on" || v == panelChallengeEnabledMode
}

func panelChallengeMode(enabled bool) string {
	if enabled {
		return panelChallengeEnabledMode
	}
	return panelChallengeDisabledMode
}

func panelChallengeModeChoices() string {
	return strings.Join([]string{panelChallengeDisabledMode, panelChallengeEnabledMode}, "|")
}

func persistPanelChallengeMode(mode string) error {
	return persistPanelChallengeEnabled(mode != panelChallengeDisabledMode)
}

func loadPersistedPanelChallengeMode() string {
	return panelChallengeMode(loadPersistedPanelChallengeEnabled())
}

func runOut(name string, args ...string) string {
	c := exec.Command(name, args...)
	var b bytes.Buffer
	c.Stdout = &b
	c.Stderr = &b
	_ = c.Run()
	return b.String()
}

func panelStatus() (bool, string, error) { return panelStatusWithBackend(defaultPanelBackend()) }

func panelStatusWithBackend(backend firewall.Backend) (bool, string, error) {
	if backend == nil {
		return false, "", fmt.Errorf("backend does not support panel DNAT")
	}
	return backend.PanelDNATStatus()
}

func panelOn(priority int) error { return panelOnWithBackend(defaultPanelBackend(), priority) }

func panelOnWithBackend(backend firewall.Backend, priority int) error {
	if backend == nil {
		return fmt.Errorf("backend does not support panel DNAT")
	}
	return backend.PanelDNATOn(priority)
}

func panelListenerState(port int) string {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
	if err != nil {
		return "down"
	}
	_ = conn.Close()
	return "listening"
}

func detectedImunifyMappings() []string {
	rules := runOut("nft", "-a", "list", "ruleset") + "\n" + runOut("iptables-save", "-t", "nat") + "\n" + runOut("ip6tables-save", "-t", "nat")
	pairs := map[string]string{"2087": "52227", "2083": "52229", "2096": "52231", "2082": "52230", "2086": "52228", "2095": "52232", "443": "52223", "80": "52224"}
	var got []string
	for s, d := range pairs {
		if strings.Contains(rules, s) && strings.Contains(rules, d) {
			got = append(got, fmt.Sprintf("%s->%s", s, d))
		}
	}
	sort.Strings(got)
	return got
}

// panelGuard is what stands at the panel ports, by the listeners' configuration.
type panelGuard struct {
	Mode  string // $cfm_panel_challenge_mode; "unknown": there is no such configuration
	Path  string
	Ports []string // the panel's own ports that cfm-edge decides at (`cfm_flow panel <port>`)
	Off   []string // of these, the ones that /etc/cfm-edge/cfm-panel.conf takes out of its way: straight to the panel
	Lua   bool     // the listeners of a CFM from before 2027-01-03, which name cfm_panel.lua: the new ones were not put in place
}

var (
	panelFlowRe    = regexp.MustCompile(`(?m)^[ \t]*cfm_flow[ \t]+panel[ \t]+(\d+)[ \t]`)
	panelPortOffRe = regexp.MustCompile(`(?m)^[ \t]*1(\d{4})[ \t]+"?off"?[ \t]*;`)
)

func panelGuardFromPaths(paths []string) panelGuard {
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		s := string(b)
		g := panelGuard{Mode: panelChallengeDisabledMode, Path: p, Lua: strings.Contains(s, "cfm_panel.lua;")}
		if i := strings.Index(s, "set $cfm_panel_challenge_mode "); i >= 0 {
			line, _, _ := strings.Cut(s[i:], "\n")
			if q := strings.Split(line, "\""); len(q) >= 2 {
				g.Mode = q[1]
			}
		}
		for _, m := range panelFlowRe.FindAllStringSubmatch(s, -1) {
			g.Ports = append(g.Ports, m[1])
		}
		g.Off = panelPortsOff(filepath.Join(filepath.Dir(p), "cfm-panel.conf"))
		return g
	}
	return panelGuard{Mode: "unknown"}
}

// lines is what `cfm dnat cpanel status` says of it.
func (g panelGuard) lines() []string {
	var out []string
	if len(g.Ports) > 0 {
		out = append(out, "Decided by cfm-edge (cfm_flow panel): "+strings.Join(g.Ports, ", "))
	} else {
		out = append(out, "Decided by cfm-edge (cfm_flow panel): no port")
	}
	if len(g.Off) > 0 {
		out = append(out, fmt.Sprintf("WARNING: straight to the panel, without the WAF, a ban or the challenge: %s (`off` in %s)", strings.Join(g.Off, ", "), filepath.Join(filepath.Dir(g.Path), "cfm-panel.conf")))
	}
	if g.Lua {
		out = append(out, "WARNING: the listeners are those of an older CFM (they name cfm_panel.lua): run /usr/share/cfm/scripts/package-proxy-config-deploy.sh, which says why the new ones are not in place")
	}
	return out
}

func panelPortsOff(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var off []string
	for _, m := range panelPortOffRe.FindAllStringSubmatch(string(b), -1) {
		off = append(off, m[1])
	}
	return off
}

// PanelPortsOff is the panel's ports that the live edge's configuration takes out of cfm-edge's way: whoever comes there goes straight to the panel.
func PanelPortsOff() []string { return panelGuardFromPaths(orderedPanelListenerConfigPaths()).Off }

func reloadPanelListenerService() error {
	active := panelListenerServiceDetector()
	if active == panelListenerServiceAmbiguous {
		return fmt.Errorf("ambiguous active panel listener services: more than one of %s is active/enabled; exactly one edge service must be active and enabled", edgeengine.NameList())
	}
	if active == "" {
		return fmt.Errorf("no authoritative edge service (%s) detected; exactly one should be active+enabled (or uniquely enabled while stopped)", edgeengine.NameList())
	}
	// Every candidate reloads the active service itself (panelListenerService
	// Candidates), so any that works is the reload done. (It used to compare
	// c[2] with the service, which for `service <edge> reload` is "reload":
	// a working fallback read as another service's and was reported failed.)
	var lastErr error
	for _, c := range panelListenerServiceCandidates(active) {
		err := execCommand(c[0], c[1:]...).Run()
		if err == nil {
			return nil
		}
		lastErr = err
	}
	if lastErr == nil {
		return fmt.Errorf("no edge service (%s) command candidates", edgeengine.NameList())
	}
	// A stopped edge cannot reload (the detector accepts one that is only
	// enabled); nothing starts it here, see panelListenerServiceCandidates.
	if !panelListenerServiceIsConfirmedActive(active) {
		return fmt.Errorf("%s is not running, so it cannot reload: start it first (systemctl start %s); nothing was started or restarted: %w", active, active, lastErr)
	}
	return fmt.Errorf("reloading the listener service failed (the running edge is left as it is; nothing was restarted): %w", lastErr)
}

var panelListenerServiceDetector = detectActiveEdgeService
var panelListenerProcessDetector = detectEdgeService
var panelSystemdUnitProbe = systemdunit.Probe

const panelListenerServiceAmbiguous = "__ambiguous__"

func panelServiceUnit(service string) string {
	service = strings.TrimSpace(service)
	if strings.HasSuffix(service, ".service") {
		return service
	}
	return service + ".service"
}

func systemctlServiceIsActive(service string) bool {
	st, ok := panelSystemdUnitProbe(panelServiceUnit(service))
	return ok && st.Active
}

func panelListenerServiceIsConfirmedActive(service string) bool {
	if systemctlServiceIsActive(service) {
		return true
	}
	return panelListenerProcessDetector() == service
}

func panelListenerConfigPathsForService(service string, paths []string) []string {
	var servicePaths []string
	for _, path := range paths {
		if panelListenerConfigPathService(path) == service {
			servicePaths = append(servicePaths, path)
		}
	}
	return servicePaths
}

// panelListenerConfigPathService names the edge engine a config path belongs
// to: the first engine (detection order) whose PathMarker the path contains.
// Contains, not HasPrefix: tests root the same layout under a temp dir.
func panelListenerConfigPathService(path string) string {
	for _, p := range edgeengine.Profiles {
		if strings.Contains(path, p.PathMarker) {
			return p.Name
		}
	}
	return ""
}

// detectActiveEdgeService uses the same active/enabled systemd model surfaced
// by `cfm health`. A normal node may have both engines installed, but exactly
// one is expected to be active+enabled. If neither is active, a unique enabled
// service is the intended engine and may be restarted. If systemd is unavailable
// we fall back to the running-process detector; stale config files are never used
// to decide which engine is live. Both web DNAT and panel DNAT consume this resolver.
func detectActiveEdgeService() string {
	services := edgeengine.Names()
	states := make(map[string]systemdunit.Status, len(services))
	systemdAvailable := false
	for _, service := range services {
		st, ok := panelSystemdUnitProbe(panelServiceUnit(service))
		if !ok {
			continue
		}
		systemdAvailable = true
		states[service] = st
	}
	if systemdAvailable {
		var active []string
		var enabled []string
		for _, service := range services {
			st := states[service]
			if st.Enabled {
				enabled = append(enabled, service)
			}
			if st.Active {
				active = append(active, service)
			}
		}
		switch {
		case len(active) == 1:
			// Runtime activity wins over enable-state mismatches and stale
			// config files. A second active edge is always ambiguous.
			return active[0]
		case len(active) > 1:
			// > 1, not == 2: with three engines, three active ones fell
			// through to the enabled-count check below.
			return panelListenerServiceAmbiguous
		}
		if len(enabled) == 1 {
			return enabled[0]
		}
		return ""
	}

	if service := panelListenerProcessDetector(); edgeengine.IsEdge(service) {
		return service
	}
	return ""
}

// Kept as a compatibility/test seam for the existing panel-specific callers.
func detectActivePanelListenerService() string { return detectActiveEdgeService() }

func panelListenerServiceCandidates(active string) [][]string {
	if active == panelListenerServiceAmbiguous || active == "" {
		return nil
	}
	// Reload only, never restart. A reload fails when the edge refuses the
	// config (its -t), and a restart then stops the live edge and fails the
	// same -t on start: every site down while the web DNAT still points at
	// it. Even a restart that works refuses new connections while the old
	// edge drains (up to TimeoutStopSec). virgo, 2026-11-23: a failed reload
	// under `cfm edge panel off` fell through to `systemctl restart
	// cfm-edge`, which outlived the caller's 60 s timeout. A failed reload
	// leaves the running edge as it is and returns the error.
	serviceCommands := func(service string) [][]string {
		return [][]string{
			{"systemctl", "reload", service},
			{"service", service, "reload"},
		}
	}
	if edgeengine.IsEdge(active) {
		return serviceCommands(active)
	}
	return nil
}

// orderedPanelListenerConfigPaths is intentionally strict once the live edge
// engine is known: diagnostics may inspect only that engine's listener config.
// An installed-but-inactive peer must never become a fallback "active file".
// When no service is detectable we retain only service-neutral repo/test paths;
// an ambiguous dual-active state yields no authoritative config at all.
func orderedPanelListenerConfigPaths() []string {
	active := panelListenerServiceDetector()
	if edgeengine.IsEdge(active) {
		return panelListenerConfigPathsForService(active, panelListenerChallengeConfigPaths)
	}
	if active == panelListenerServiceAmbiguous {
		return nil
	}
	var neutral []string
	for _, p := range panelListenerChallengeConfigPaths {
		if panelListenerConfigPathService(p) == "" {
			neutral = append(neutral, p)
		}
	}
	return neutral
}
