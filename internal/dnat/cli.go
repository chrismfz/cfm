package dnat

import (
	"cfm/internal/clihelp"
	"cfm/internal/edgeengine"
	"cfm/internal/firewall"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type unixSockProbe struct {
	Exists          bool
	IsSocket        bool
	WritableByGroup bool
	Connectable     bool
	Err             string
}

var panelDecisionBackendLastErr string
var panelDecisionBackendLastErrAt time.Time

func probeUnixSocket(path string) unixSockProbe {
	out := unixSockProbe{}
	st, err := os.Stat(path)
	if err != nil {
		out.Err = err.Error()
		return out
	}
	out.Exists = true
	out.IsSocket = st.Mode()&os.ModeSocket != 0
	out.WritableByGroup = st.Mode().Perm()&0o020 != 0
	if !out.IsSocket {
		out.Err = "not a unix socket"
		return out
	}
	conn, err := net.DialTimeout("unix", path, 250*time.Millisecond)
	if err != nil {
		out.Err = err.Error()
		panelDecisionBackendLastErr = fmt.Sprintf("socket=%s error=%s", path, out.Err)
		panelDecisionBackendLastErrAt = time.Now().UTC()
		return out
	}
	out.Connectable = true
	_ = conn.Close()
	return out
}

type fileProbe struct {
	Path             string
	Exists           bool
	ReadableByRoot   bool
	ReadableByWorker string
	WorkerErr        string
}

type socketProbeDetailed struct {
	Path                string
	Exists              bool
	IsSocket            bool
	GroupWritable       bool
	ConnectableByRoot   bool
	ConnectableByWorker string
	WorkerErr           string
	Err                 string
}

func isRoot() bool { return os.Geteuid() == 0 }

func detectWorkerUser() string {
	for _, env := range []string{"EDGE_USER", "OPENRESTY_USER", "NGINX_WORKER_USER", "WORKER_USER"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v
		}
	}
	for _, p := range workerUserConfs() {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "user ") {
				fields := strings.Fields(strings.TrimSuffix(line, ";"))
				if len(fields) >= 2 {
					return fields[1]
				}
			}
		}
	}
	return "cfm"
}

func runAsUser(userName string, cmd ...string) (bool, string) {
	if len(cmd) == 0 {
		return false, "empty cmd"
	}
	if !isRoot() {
		return false, "not tested as worker user (need root)"
	}
	args := append([]string{"-u", userName, "--"}, cmd...)
	out, err := exec.Command("runuser", args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return false, msg
	}
	return true, ""
}

func probeReadable(path, worker string) fileProbe {
	fp := fileProbe{Path: path, ReadableByWorker: "not tested"}
	if st, err := os.Stat(path); err == nil && !st.IsDir() {
		fp.Exists = true
	} else {
		return fp
	}
	if f, err := os.Open(path); err == nil {
		fp.ReadableByRoot = true
		_ = f.Close()
	}
	ok, err := runAsUser(worker, "test", "-r", path)
	if strings.HasPrefix(err, "not tested") {
		fp.ReadableByWorker = err
		return fp
	}
	if ok {
		fp.ReadableByWorker = "true"
	} else {
		fp.ReadableByWorker = "false"
		fp.WorkerErr = err
	}
	return fp
}

func probeSocketDetailed(path, worker string) socketProbeDetailed {
	sp := socketProbeDetailed{Path: path, ConnectableByWorker: "not tested"}
	st, err := os.Stat(path)
	if err != nil {
		sp.Err = err.Error()
		return sp
	}
	sp.Exists = true
	sp.IsSocket = st.Mode()&os.ModeSocket != 0
	sp.GroupWritable = st.Mode().Perm()&0o020 != 0
	if !sp.IsSocket {
		sp.Err = "not a unix socket"
		return sp
	}
	conn, err := net.DialTimeout("unix", path, 250*time.Millisecond)
	if err == nil {
		sp.ConnectableByRoot = true
		_ = conn.Close()
	} else {
		sp.Err = err.Error()
	}
	ok, werr := runAsUser(worker, "sh", "-lc", "exec 3<>"+path)
	if strings.HasPrefix(werr, "not tested") {
		sp.ConnectableByWorker = werr
		return sp
	}
	if ok {
		sp.ConnectableByWorker = "true"
	} else {
		sp.ConnectableByWorker = "false"
		sp.WorkerErr = werr
	}
	return sp
}
func workerInCFMGroup() bool {
	u, err := user.Lookup("cfm")
	if err != nil {
		return false
	}
	ids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, gid := range ids {
		g, err := user.LookupGroupId(gid)
		if err == nil && g.Name == "cfm" {
			return true
		}
	}
	return false
}

// getenvInt reads a POSITIVE integer env var (ports, timeouts): a non-positive
// value falls back to def. Do NOT use it for signed values such as nft priorities
// (which are legitimately negative, e.g. -99/-101) — the n<=0 guard would clamp
// every negative priority to the default. Priorities resolve via
// ConfiguredWebDNATPriority / the backend's dnatPriority() instead.
func getenvInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

type webDNATProbeError struct {
	addr string
	err  error
}

func (e webDNATProbeError) Error() string {
	return e.err.Error()
}

func newWebDNATFailSafeTarget(backend firewall.Backend) (dnatFailSafeTarget, bool) {
	if backend == nil {
		return dnatFailSafeTarget{}, false
	}

	// keep these aligned with RunCLI defaults
	family := DefaultFamily
	table := DefaultTable

	interval := time.Duration(getenvInt("CFM_DNAT_FAILSAFE_INTERVAL_MS", 2000)) * time.Millisecond
	failNeed := getenvInt("CFM_DNAT_FAILSAFE_CONSECUTIVE_FAILS", 3)
	recoverOK := getenvInt("CFM_DNAT_FAILSAFE_RECOVER_OK", 5)

	probe := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ok, reason := probeEdgeHealthy(ctx, ScopeWeb, WebEdgePorts())
		if ok {
			return nil
		}
		return webDNATProbeError{addr: reason, err: errProbeFailed}
	}

	return dnatFailSafeTarget{
		Name:             "web",
		LogPrefix:        "[dnat:failsafe]",
		Interval:         interval,
		FailureThreshold: failNeed,
		StatusCheck: func() (bool, error) {
			return backend.DNATStatus(family, table)
		},
		HealthProbe: probe,
		Cleanup: func(_ int, probeErr error) {
			_ = backend.DNATOff(family, table)
			reason := ""
			if webErr, ok := probeErr.(webDNATProbeError); ok && webErr.addr != "" {
				reason = webErr.addr
			} else if probeErr != nil {
				reason = probeErr.Error()
			}
			LogTransition(ScopeWeb, "OFF", "failsafe-off", reason)
		},
		IntentCheck: func() bool {
			enabled, present := LoadIntent(ScopeWeb)
			return present && enabled
		},
		RecoverThreshold: recoverOK,
		Recover: func(_ int) {
			// Re-read ports so a runtime env change is honored on recover
			// instead of pinning to whatever was active at daemon start.
			hp := getenvInt("HTTP_PORT", 9080)
			hsp := getenvInt("HTTPS_PORT", 9043)
			if err := backend.DNATOn(family, table, hp, hsp); err != nil {
				LogTransition(ScopeWeb, "OFF", "failsafe-recover", fmt.Sprintf("enable failed: %v", err))
				return
			}
			LogTransition(ScopeWeb, "ON", "failsafe-recover", "")
		},
	}, true
}

var errProbeFailed = fmt.Errorf("probe failed")

func boolOnOff(b bool) string {
	if b {
		return "ON"
	}
	return "OFF"
}

// StartFailSafe runs a simple DNAT watchdog:
//   - If DNAT is ON and edge proxy ports are not listening for N consecutive checks,
//     it disables DNAT (fail-open) and logs the reason.
//   - DNAT stays OFF until manually re-enabled.
//
// No config needed: it watches the same ports used by DNAT (defaults: 9080/9043).
func StartFailSafe(ctx context.Context, backend firewall.Backend) {
	target, ok := newWebDNATFailSafeTarget(backend)
	if !ok {
		return
	}
	startDNATFailSafe(ctx, target)
}

// RunCLI implements:
//
//	cfm dnat        -> report (ON/OFF + rules if ON + explanation)
//	cfm dnat on     -> enable
//	cfm dnat off    -> disable
//
// Returns an exit code (0 ok, 1 error, 2 usage).
func RunCLI(args []string, backend firewall.Backend) int {
	if backend == nil {
		fmt.Fprintln(os.Stderr, "dnat: backend does not support DNAT")
		return 1
	}

	fs := flag.NewFlagSet("dnat", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	family := fs.String("family", DefaultFamily, "nftables family (default: "+DefaultFamily+")")
	table := fs.String("table", DefaultTable, "nftables table (default: "+DefaultTable+")")

	defHTTP := getenvInt("HTTP_PORT", 9080)
	defHTTPS := getenvInt("HTTPS_PORT", 9043)
	httpPort := fs.Int("http-port", defHTTP, "DNAT target port for tcp/80 (env HTTP_PORT)")
	httpsPort := fs.Int("https-port", defHTTPS, "DNAT target port for tcp+udp/443 (env HTTPS_PORT)")
	// Default the priority from cfm.conf's NFT_DNAT_PRIORITY (what the daemon
	// applies), NOT from the process environment: cfm.conf is a file and is never
	// exported to this CLI's env, so the old env read always fell through to -99
	// and silently ignored the operator's configured value. An explicit
	// --priority still overrides this.
	defPrio := ConfiguredWebDNATPriority()
	priority := fs.Int("priority", defPrio, "DNAT prerouting priority (default: cfm.conf NFT_DNAT_PRIORITY, else -99)")

	sub := "" // default = report
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	// The panel and bypass mini-CLIs parse their own flags: hand them their
	// arguments untouched. Parsed here first, a `--priority` before `on`
	// (`cfm dnat cpanel --priority -99 on`) was taken by the WEB flag set and
	// the panel went on at its default priority.
	switch sub {
	case "cpanel", "panel":
		return runPanelCLI(args, backend)
	case "bypass":
		return runBypassCLI(args, firewall.DNATBypassScopeWeb, backend)
	}
	if err := fs.Parse(args); err != nil {
		help()
		if errors.Is(err, flag.ErrHelp) { // -h / --help: usage, exit 0
			return 0
		}
		return 2
	}
	// A word left after the flags (`cfm dnat --priority -99 on`) was silently
	// dropped and the report printed instead: say where flags go. A word after
	// a known subcommand (`cfm dnat on extra`) is refused too; an unknown
	// subcommand gets its own error below.
	if clihelp.First(fs.Args()) { // `cfm dnat on help`: usage, as for --help
		help()
		return 0
	}
	if fs.NArg() > 0 && (sub == "" || sub == "on" || sub == "off") {
		if sub == "" {
			fmt.Fprintf(os.Stderr, "dnat: unexpected %q: flags go after the subcommand (cfm dnat on --priority -101)\n", fs.Arg(0))
		} else {
			fmt.Fprintf(os.Stderr, "dnat %s: unexpected argument %q\n", sub, fs.Arg(0))
		}
		return 2
	}

	// "panel" is the panel-neutral alias of "cpanel": the underlying chain
	// (inet cfm_panel_redirect), the Lua guard (cfm_panel.lua), the edge var
	// ($cfm_panel_challenge_mode) and the DNAT scope are already panel-agnostic,
	// and the shipped port map covers cPanel + DirectAdmin panel ports. NGM's
	// panel port is deliberately not mapped (decided 2026-09-09: NGM stays the
	// TLS front door; see docs/ROADMAP.md).
	if sub == "help" || sub == "-h" || sub == "--help" {
		help()
		return 0
	}
	switch sub {
	case "on":
		// Clamp to the backend's accepted range so the confirmation below reports
		// exactly what gets installed (the backend clamps too; an unclamped echo of
		// an out-of-range --priority would misreport the real chain priority).
		effPrio := clampNFTPriority(*priority)
		// nft refuses a nat chain at -200 or below: refuse before touching it
		// (the backends replace the table in one transaction, so it would
		// only fail and keep the old chain, but say why up front).
		if effPrio <= minNATChainPriority {
			fmt.Fprintf(os.Stderr, "dnat on failed: priority %d is not a valid nat priority (must be above %d); nothing changed\n", effPrio, minNATChainPriority)
			return 2
		}
		// Bad ports are input errors, refused before anything runs: past this
		// point a failure to other ports removes the old redirect
		// (dropRedirectToOtherPorts), and a typo must not do that.
		if !validListenerPort(*httpPort) || !validListenerPort(*httpsPort) {
			fmt.Fprintf(os.Stderr, "dnat on failed: invalid ports http=%d https=%d (must be 1-65535); nothing changed\n", *httpPort, *httpsPort)
			return 2
		}
		if err := os.Setenv("NFT_DNAT_PRIORITY", strconv.Itoa(effPrio)); err != nil {
			fmt.Fprintln(os.Stderr, "dnat on failed:", err)
			return 1
		}
		if why := waitEdgeStore(*httpPort); why != "" {
			// The intent is kept: the daemon's failsafe turns the redirect on
			// once the edge has answered well for a few seconds.
			if err := PersistIntent(ScopeWeb, true); err != nil {
				fmt.Fprintln(os.Stderr, "dnat on: warning: persist intent:", err)
			}
			state := "NOT YET"
			if on, err := backend.DNATStatus(*family, *table); err == nil && on {
				state = "nothing changed, the redirect in force stays until the failsafe takes it off"
			}
			fmt.Fprintf(os.Stderr, "dnat on: %s: the edge has no certificate to serve (%s status=503%s), so every site shows the self-signed one behind it. The cfm daemon turns the redirect on by itself once the edge can serve, with its own ports (HTTP_PORT, HTTPS_PORT) and cfm.conf's priority. Why it cannot: cfm edge check (certs-native-fresh)\n", state, edgeHealthPath, why)
			confPrio, confOK := configuredWebDNATPriority()
			if w := priorityOverrideWarning(effPrio, clampNFTPriority(confPrio), confOK); w != "" {
				fmt.Fprintln(os.Stderr, w)
			}
			return 1
		}
		if err := backend.DNATOn(*family, *table, *httpPort, *httpsPort); err != nil {
			fmt.Fprintln(os.Stderr, "dnat on failed:", err)
			dropRedirectToOtherPorts(backend, *family, *table, *httpPort, *httpsPort)
			return 1
		}
		if err := PersistIntent(ScopeWeb, true); err != nil {
			fmt.Fprintln(os.Stderr, "dnat on: warning: persist intent:", err)
		}
		LogTransition(ScopeWeb, "ON", "manual", "")
		fmt.Printf("DNAT: ON  (priority %d, tcp/80->:%d, tcp+udp/443->:%d)\n", effPrio, *httpPort, *httpsPort)
		confPrio, confOK := configuredWebDNATPriority()
		if w := priorityOverrideWarning(effPrio, clampNFTPriority(confPrio), confOK); w != "" {
			fmt.Fprintln(os.Stderr, w)
		}
		// DNATOn installs the scoped `ct status dnat` accepts internally; report
		// them the way `cfm dnat cpanel on` reports its scoped accepts so the
		// operator can confirm the listener ports were opened without needing
		// them in TCP_IN (and gets a loud warning if they were not).
		printWebDNATAcceptsOnEnable(backend, *httpPort, *httpsPort)
		return 0

	case "off":
		if err := backend.DNATOff(*family, *table); err != nil {
			fmt.Fprintln(os.Stderr, "dnat off failed:", err)
			return 1
		}
		if err := PersistIntent(ScopeWeb, false); err != nil {
			fmt.Fprintln(os.Stderr, "dnat off: warning: persist intent:", err)
		}
		LogTransition(ScopeWeb, "OFF", "manual", "")
		fmt.Println("DNAT: OFF")
		return 0

	case "":
		// report
	default:
		fmt.Fprintln(os.Stderr, "dnat: unknown subcommand:", sub)
		help()
		return 2
	}

	enabled, err := backend.DNATStatus(*family, *table)
	if err != nil {
		fmt.Fprintln(os.Stderr, "dnat status failed:", err)
		return 1
	}

	fmt.Printf("DNAT table: %s %s\n", *family, *table)
	edgeService := detectActivePanelListenerService()
	edgeTarget := dnatTargetLabel(edgeService)
	if edgeService == panelListenerServiceAmbiguous {
		fmt.Printf("WARNING: edge service is ambiguous: more than one of %s is active; exactly one should be active+enabled.\n", edgeengine.NameList())
	}
	if enabled {
		s, err := backend.DNATShow(*family, *table)
		if err != nil {
			fmt.Fprintln(os.Stderr, "dnat show failed:", err)
			return 1
		}
		// Report the ACTUAL priority parsed from the live rule (nft may render it
		// symbolically, e.g. "dstnat + 1" == -99), falling back to the configured
		// default. Reading the rule — not an env var — is what makes config/rule
		// drift visible instead of always printing -99.
		prio := defPrio
		if p, ok := parseDNATChainPriority(s); ok {
			prio = p
		}
		fmt.Printf("State: ON  (priority %d, tcp/80->:%d, tcp+udp/443->:%d)\n\n", prio, *httpPort, *httpsPort)
		fmt.Println("Current rules:")
		fmt.Print(s)
		if !strings.HasSuffix(s, "\n") {
			fmt.Println()
		}
		// Scoped input-chain accepts that make the DNAT redirect actually
		// reachable. `cfm dnat on` opens the listener ports here (not in
		// TCP_IN); surfacing their state lets an operator tell a missing CFM
		// rule apart from an upstream drop when the site is unreachable.
		// Resolve against the ports ACTUALLY installed in the redirect table
		// (`s`), not the CLI/env defaults — otherwise a box running DNAT on
		// custom listener ports would see false ABSENT warnings.
		accHTTP, accHTTPS := *httpPort, *httpsPort
		if h, hs, ok := firewall.ParseDNATListenerPorts(s); ok {
			accHTTP, accHTTPS = h, hs
		}
		if states, ok := webDNATAcceptStates(backend, accHTTP, accHTTPS); ok {
			fmt.Println()
			fmt.Println("Scoped DNAT accepts (inet cfm/input) — open the listener ports WITHOUT needing them in TCP_IN:")
			for _, st := range states {
				fmt.Printf("  %s: %s\n", st.mapping(), webDNATAcceptStateLabel(st.State))
			}
		}
	} else {
		fmt.Println("State: OFF")
	}

	if intentEnabled, present := LoadIntent(ScopeWeb); present {
		fmt.Printf("Persisted intent: %s (file=%s)\n", boolOnOff(intentEnabled), IntentPath(ScopeWeb))
	} else {
		fmt.Printf("Persisted intent: <none> (file=%s)\n", IntentPath(ScopeWeb))
	}
	// Transition + probe live in the daemon's process memory; fetch
	// them over the apiserver. When the daemon or apiserver is down
	// daemonSnapshot returns the zero value and these lines are
	// suppressed (same as before).
	snap := daemonSnapshot(ScopeWeb)
	if pr := snap.LastProbe; !pr.At.IsZero() {
		if pr.OK {
			fmt.Printf("Last health probe: ok at %s\n", pr.At.Format(time.RFC3339))
		} else {
			fmt.Printf("Last health probe: fail at %s reason=%q\n", pr.At.Format(time.RFC3339), pr.Reason)
		}
	}
	if lt := snap.LastTransition; !lt.At.IsZero() {
		if lt.Reason == "" {
			fmt.Printf("Last transition: %s state=%s action=%s\n", lt.At.Format(time.RFC3339), lt.State, lt.Action)
		} else {
			fmt.Printf("Last transition: %s state=%s action=%s reason=%q\n", lt.At.Format(time.RFC3339), lt.State, lt.Action, lt.Reason)
		}
	}

	fmt.Println()
	fmt.Println("Explanation:")
	fmt.Printf("  - ON  : creates a NAT prerouting table that DNATs tcp/80 and tcp+udp/443 to %s.\n", edgeTarget)
	fmt.Println("  - OFF : deletes that DNAT table, returning traffic handling to the normal path.")
	fmt.Println()
	fmt.Println("Commands:")
	fmt.Println("  cfm dnat on   [--http-port 9080] [--https-port 9043] [--priority -99]")
	fmt.Println("  priority -99:")
	fmt.Println("    Imunify/WebShield-first fallback mode. Imunify at -100 can DNAT matched traffic first; CFM catches the rest.")
	fmt.Println("  priority -101:")
	fmt.Println("    CFM-first mode. CFM catches web traffic before Imunify/WebShield.")
	fmt.Println("  To keep a priority, set NFT_DNAT_PRIORITY in cfm.conf: a restart, reboot or failsafe")
	fmt.Println("  recovery re-installs DNAT at that value (a --priority lasts until then).")
	fmt.Println("  cfm dnat off")

	worker := detectWorkerUser()
	bridgeSock := probeSocketDetailed("/var/run/cfm/cfm_nginx.sock", worker)
	ingestSock := probeSocketDetailed("/run/cfm/ingest.sock", worker)
	sslCollectorSock := probeSocketDetailed("/var/run/sslcollector.sock", worker)
	bridgeToken := probeReadable("/var/lib/cfm/lua/cfm_bridge_token.lua", worker)
	clearanceLua := probeReadable("/var/lib/cfm/lua/cfm_clearance.lua", worker)
	panelOn, _, _ := panelStatusWithBackend(backend)
	fmt.Printf("cPanel DNAT enabled: %t\n", panelOn)
	fmt.Printf("Worker user detected: %s\n", worker)
	fmt.Printf("Bridge token file: exists=%t root_readable=%t worker_readable=%s\n", bridgeToken.Exists, bridgeToken.ReadableByRoot, bridgeToken.ReadableByWorker)
	if bridgeToken.WorkerErr != "" {
		fmt.Printf("Bridge token worker read error: %s\n", bridgeToken.WorkerErr)
	}
	fmt.Printf("Clearance Lua file: exists=%t root_readable=%t worker_readable=%s\n", clearanceLua.Exists, clearanceLua.ReadableByRoot, clearanceLua.ReadableByWorker)
	if clearanceLua.WorkerErr != "" {
		fmt.Printf("Clearance Lua worker read error: %s\n", clearanceLua.WorkerErr)
	}
	fmt.Printf("Bridge socket (/var/run/cfm/cfm_nginx.sock): exists=%t socket=%t root_connectable=%t worker_connectable=%s group_write=%t\n", bridgeSock.Exists, bridgeSock.IsSocket, bridgeSock.ConnectableByRoot, bridgeSock.ConnectableByWorker, bridgeSock.GroupWritable)
	if bridgeSock.Err != "" {
		fmt.Printf("Bridge socket status: FAIL (%s)\n", bridgeSock.Err)
	}
	if bridgeSock.Err != "" {
		fmt.Printf("Decision backend: DEGRADED (last error: socket=/var/run/cfm/cfm_nginx.sock error=%s at %s)\n", bridgeSock.Err, time.Now().UTC().Format(time.RFC3339))
	} else if panelDecisionBackendLastErr != "" {
		fmt.Printf("Decision backend: DEGRADED (last error: %s at %s)\n", panelDecisionBackendLastErr, panelDecisionBackendLastErrAt.Format(time.RFC3339))
	} else {
		fmt.Println("Decision backend: OK")
	}
	fmt.Printf("Ingest socket (/run/cfm/ingest.sock): exists=%t socket=%t connectable=%t group_write=%t\n", ingestSock.Exists, ingestSock.IsSocket, ingestSock.ConnectableByRoot, ingestSock.GroupWritable)
	if ingestSock.Err != "" {
		fmt.Printf("Ingest socket status: FAIL (%s)\n", ingestSock.Err)
	}
	fmt.Printf("SSL collector socket (/var/run/sslcollector.sock): exists=%t socket=%t connectable=%t group_write=%t\n", sslCollectorSock.Exists, sslCollectorSock.IsSocket, sslCollectorSock.ConnectableByRoot, sslCollectorSock.GroupWritable)
	if sslCollectorSock.Err != "" {
		fmt.Printf("SSL collector socket status: FAIL (%s)\n", sslCollectorSock.Err)
	}
	fmt.Printf("Worker user in cfm group: %t\n", workerInCFMGroup())
	return 0
}

func dnatTargetLabel(edgeService string) string {
	label := "CFM edge proxy ports"
	if edgeService == "" {
		return label
	}
	if edgeService == panelListenerServiceAmbiguous {
		return label + " (ambiguous edge runtime: more than one of " + edgeengine.NameList() + ")"
	}
	return fmt.Sprintf("%s (%s)", label, edgeService)
}

// workerUserConfs: where the edge worker `user` line is looked for, first
// readable wins: plain nginx, then the edge engines in file-precedence order.
func workerUserConfs() []string {
	confs := []string{"/etc/nginx/nginx.conf"}
	for _, ep := range edgeengine.InFileOrder() {
		confs = append(confs, ep.MainConf)
	}
	return confs
}

func detectEdgeService() string {
	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}

	for _, ent := range procEntries {
		if !ent.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(ent.Name()); err != nil {
			continue
		}

		pidPath := filepath.Join("/proc", ent.Name())
		if service := normalizeEdgeService(readProcValue(filepath.Join(pidPath, "comm"))); service != "" {
			return service
		}
		if service := normalizeEdgeService(readProcValue(filepath.Join(pidPath, "cmdline"))); service != "" {
			return service
		}
	}

	return ""
}

func readProcValue(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " ")))
}

func normalizeEdgeService(s string) string {
	if s == "" {
		return ""
	}
	// File-precedence order: an engine's process line also contains "nginx",
	// so an engine is matched before plain nginx.
	for _, ep := range edgeengine.InFileOrder() {
		if ep.Name == "cfm-edge" {
			if isCfmEdgeProcess(s, ep) {
				return ep.Name
			}
			continue
		}
		if strings.Contains(s, ep.Name) {
			return ep.Name
		}
	}
	if strings.Contains(s, "nginx") {
		return "nginx"
	}
	return ""
}

// isCfmEdgeProcess: the cfm-edge processes themselves, never a process that
// merely mentions the name or the binary. A substring match (the rule the
// older engines keep) would also take CFM's own cfm-edge-listen-v6.sh, which
// runs before every edge start, a `tail -f /var/log/cfm-edge/…`,
// or `strace`/`vim`/`rpm -V` on /usr/sbin/cfm-edge. comm is exactly
// "cfm-edge"; the master's retitled cmdline is "nginx: master process
// <binary> [args]".
func isCfmEdgeProcess(s string, ep edgeengine.Profile) bool {
	if s == ep.Name {
		return true
	}
	rest, ok := strings.CutPrefix(s, "nginx: master process ")
	if !ok {
		return false
	}
	bin, _, _ := strings.Cut(rest, " ")
	for _, b := range ep.Binaries {
		if bin == b {
			return true
		}
	}
	return false
}

func help() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  cfm dnat                  (show ON/OFF + rules + explanation)")
	fmt.Fprintln(os.Stderr, "  cfm dnat on               (enable web DNAT: 80/443 -> the edge)")
	fmt.Fprintln(os.Stderr, "  cfm dnat off              (disable web DNAT)")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "  cfm dnat panel ...        (manage the panel DNAT chain [cPanel/DirectAdmin]; alias: `cfm dnat cpanel`; see `cfm dnat panel help`)")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "  cfm dnat bypass list             (show source IPs exempted from web DNAT)")
	fmt.Fprintln(os.Stderr, "  cfm dnat bypass add    <IP|CIDR> (exempt this source from web DNAT)")
	fmt.Fprintln(os.Stderr, "  cfm dnat bypass remove <IP|CIDR> (re-subject this source to web DNAT)")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Bypass list file: /etc/cfm/cfm.dnat_bypass")
	fmt.Fprintln(os.Stderr, "Bypass changes take effect immediately if DNAT is on; otherwise on next `cfm dnat on`.")
}

func runPanelCLI(args []string, backend firewall.Backend) int {
	if len(args) > 0 && args[0] == "help" {
		panelHelp()
		return 0
	}
	if len(args) >= 2 && args[0] == "challenge" {
		fmt.Fprintln(os.Stderr, "DEPRECATION: `cfm dnat cpanel challenge on|off` is deprecated and will be removed in a future release; use `cfm dnat cpanel on` or `cfm dnat cpanel off`.")
		switch args[1] {
		case "on":
			args = append([]string{"on"}, args[2:]...)
		case "off":
			args = append([]string{"off"}, args[2:]...)
		default:
			fmt.Fprintf(os.Stderr, "dnat cpanel: unknown deprecated challenge shortcut %q (use: cfm dnat cpanel on|off|status)\n", args[1])
			panelHelp()
			return 2
		}
	}
	// `cfm dnat cpanel bypass …` is a peer subcommand to on/off/status; it
	// edits /etc/cfm/cfm.dnat_cpanel_bypass and (when cpanel DNAT is on)
	// re-renders the panel DNAT table. Handled before the on/off arg
	// normalisation since the bypass mini-CLI has its own positional layout.
	if len(args) > 0 && args[0] == "bypass" {
		return runBypassCLI(args[1:], firewall.DNATBypassScopeCpanel, backend)
	}
	args, err := normalizePanelArgs(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		panelHelp()
		return 2
	}
	fs := flag.NewFlagSet("dnat cpanel", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	mode := fs.String("mode", "auto", "mode")
	priority := fs.Int("priority", -101, "priority")
	sub := "status"
	flagFirst := len(args) > 0 && strings.HasPrefix(args[0], "-")
	if len(args) > 0 && !flagFirst {
		sub = args[0]
		args = args[1:]
	}
	if sub == "on" {
		for _, a := range args {
			if a == "--help" || a == "-h" {
				panelOnHelp()
				return 0
			}
		}
	}
	if err := fs.Parse(args); err != nil {
		panelHelp()
		if errors.Is(err, flag.ErrHelp) { // -h / --help: usage, exit 0
			return 0
		}
		return 2
	}
	if clihelp.First(fs.Args()) { // `cfm dnat cpanel on help`: usage
		panelHelp()
		return 0
	}
	// `cfm dnat cpanel --priority -99 on`: the word after the flags was
	// dropped and the status printed. Say where flags go instead.
	if fs.NArg() > 0 {
		if flagFirst {
			fmt.Fprintf(os.Stderr, "dnat cpanel: unexpected %q: flags go after the subcommand (cfm dnat cpanel on --priority -99)\n", fs.Arg(0))
		} else {
			fmt.Fprintf(os.Stderr, "dnat cpanel %s: unexpected argument %q\n", sub, fs.Arg(0))
		}
		return 2
	}
	modeSet, prioSet := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "mode":
			modeSet = true
		case "priority":
			prioSet = true
		}
	})
	// An unknown --mode was accepted and ran the whole pipeline at -101 (a
	// typo such as `fallbak` silently lost the -99): refuse it up front.
	if modeSet && !panelModes[*mode] && (sub == "on" || sub == "status") {
		fmt.Fprintf(os.Stderr, "dnat cpanel: unknown --mode %q (auto, chain-imunify, direct-cpsrvd, fallback); nothing changed\n", *mode)
		return 2
	}
	pc := resolvePanelChoice(sub, *mode, *priority, modeSet, prioSet)
	if pc.err != nil {
		fmt.Fprintf(os.Stderr, "dnat cpanel %s: %v; nothing changed\n", sub, pc.err)
		return 1
	}
	*mode, *priority = pc.mode, pc.priority
	modeFromSaved, prioFromSaved := pc.modeFromSaved, pc.prioFromSaved
	selected := *mode
	if selected == "auto" {
		if len(detectedImunifyMappings()) > 0 {
			selected = "chain-imunify"
		} else {
			selected = "direct-cpsrvd"
		}
	}
	switch sub {
	case "on":
		// nft refuses a nat chain at -200 or below: refuse before the listener
		// reload and the rebuild (which would only fail and keep the old
		// chain), as `cfm dnat on` does.
		// Clamp first, as the backend does, so the confirmation and the
		// persisted priority say what is installed.
		*priority = clampNFTPriority(*priority)
		if *priority <= minNATChainPriority {
			fmt.Fprintf(os.Stderr, "dnat cpanel on failed: priority %d is not a valid nat priority (must be above %d); nothing changed\n", *priority, minNATChainPriority)
			return 2
		}
		// Intent is persisted only AFTER the full pipeline (listener
		// reload, nft DNAT, allowlist accepts) succeeds. Writing it up
		// front meant a mid-pipeline failure or the rollback branch left
		// intent=ON on disk; RestoreOnStartup would then silently
		// re-install DNAT on the next daemon restart, undoing the
		// rollback. Any failure path below returns without touching the
		// intent file, so the on-disk state is consistent with what was
		// actually applied.
		if err := applyPanelChallengeModeToPaths("forced", panelListenerChallengeConfigPaths); err != nil {
			fmt.Fprintln(os.Stderr, "dnat cpanel on failed:", err)
			return 1
		}
		if err := reloadPanelListenerService(); err != nil {
			fmt.Fprintln(os.Stderr, "dnat cpanel on failed:", err)
			return 1
		}
		if why := waitEdgeStore(getenvInt("HTTP_PORT", 9080)); why != "" {
			// As `cfm dnat on`: remembered, with the priority and mode asked
			// for, and the panel failsafe turns it on when the edge can serve
			// (an upgrade takes the panel off and on: it must not stay off).
			for what, err := range map[string]error{
				"intent":   persistPanelChallengeEnabled(true),
				"priority": PersistPanelPriority(*priority),
				"mode":     PersistPanelMode(*mode),
			} {
				if err != nil {
					fmt.Fprintf(os.Stderr, "dnat cpanel on: warning: persist %s: %v\n", what, err)
				}
			}
			fmt.Fprintf(os.Stderr, "dnat cpanel on: NOT YET: the edge has no certificate to serve (%s status=503%s), so the panels would show the self-signed one. The cfm daemon turns it on by itself (priority %d) once the edge can serve. Why it cannot: cfm edge check (certs-native-fresh)\n", edgeHealthPath, why, *priority)
			return 1
		}
		setPanelFirewallHealth("OK", "", true)
		if err := panelOnWithBackend(backend, *priority); err != nil {
			fmt.Fprintln(os.Stderr, "dnat cpanel on failed:", err)
			return 1
		}
		fmt.Println("Phase 1/2 (DNAT): OK")
		changes, err := ensurePanelAllowlistWithBackend(backend)
		if err != nil {
			setPanelFirewallHealth("FAILED", err.Error(), true)
			_ = backend.PanelDNATOff()
			setPanelFirewallHealth("PARTIAL", err.Error()+"; remediation: cfm dnat cpanel on", true)
			fmt.Fprintln(os.Stderr, "dnat cpanel on firewall failed:", err)
			return 1
		}
		setPanelFirewallHealth("OK", "", true)
		if err := persistPanelChallengeEnabled(true); err != nil {
			fmt.Fprintln(os.Stderr, "dnat cpanel on: warning: persist intent:", err)
		}
		// Persist the operator-chosen priority so failsafe-recover and
		// RestoreOnStartup re-apply this exact value instead of falling
		// back to the -101 default.
		if err := PersistPanelPriority(*priority); err != nil {
			fmt.Fprintln(os.Stderr, "dnat cpanel on: warning: persist priority:", err)
		}
		// The requested mode ("auto" stays auto: it is resolved again on the
		// next `on`), so a bare `on` re-uses it.
		if err := PersistPanelMode(*mode); err != nil {
			fmt.Fprintln(os.Stderr, "dnat cpanel on: warning: persist mode:", err)
		}
		if modeFromSaved || prioFromSaved {
			fmt.Printf("Re-used the saved %s (pass --mode / --priority to change)\n", pc.reused())
		}
		LogTransition(ScopeCPanel, "ON", "manual", fmt.Sprintf("mode=%s priority=%d", selected, *priority))
		fmt.Printf("DNAT cpanel: ON (mode=%s priority=%d)\n", selected, *priority)
		fmt.Println("Phase 2/2 (firewall): OK")
		if len(changes) == 0 {
			fmt.Println("Firewall: no changes")
		} else {
			for _, ch := range changes {
				fmt.Println("Firewall:", ch)
			}
		}
		return 0
	case "off":
		res, err := panelOffWithBackend(backend)
		changes := res.FirewallChanges
		if err != nil {
			fmt.Fprintln(os.Stderr, "dnat cpanel off failed:", err)
			return 1
		}
		LogTransition(ScopeCPanel, "OFF", "manual", "")
		fmt.Println("DNAT cpanel: OFF")
		for _, ch := range changes {
			fmt.Println("Firewall:", ch)
		}
		return 0
	case "status":
		on, rules, _ := panelStatusWithBackend(backend)
		fmt.Println("DNAT table: inet cfm_panel_redirect")
		if on {
			// Report the priority CFM actually installed, via the persisted
			// operator choice (PanelStartupPriority) — the engine-independent
			// source of truth that `panel on` writes and failsafe/restore
			// re-installs. The old line printed the `priority` flag default (-101
			// for every invocation), so it misreported a panel enabled at any
			// other priority (e.g. -99 via fallback mode or an explicit flag).
			// We deliberately do NOT parse the rule text here: it is the exec
			// engine's raw `nft list` output on one backend and a rendering of
			// the live chain on nftlib, and the two print a priority differently
			// (`dstnat + 1` vs -99).
			fmt.Printf("State: ON\nInstalled priority: %d\nSelected mode: %s\n", PanelStartupPriority(), selected)
			if modeFromSaved {
				fmt.Printf("Enabled with mode: %s (saved; a bare `cfm dnat cpanel on` re-uses it)\n", *mode)
			}
		} else {
			fmt.Println("State: OFF")
		}
		panelMode, luaLoaded, modePath := panelListenerGuardStateFromPaths(orderedPanelListenerConfigPaths())
		if panelMode == "unknown" {
			if persisted := loadPersistedPanelChallengeMode(); persisted != "" {
				panelMode = persisted
			} else {
				panelMode = defaultPanelChallengeMode
			}
		}
		panelLuaPath := panelLuaGuardPath()
		panelLua := checkPanelLuaGuard(panelLuaPath)
		panelDecision := probePanelDecisionEndpoint(orderedPanelListenerConfigPaths())
		onProfile := buildPanelChallengeStatus(panelChallengeEnabledMode, panelMode, luaLoaded)
		offProfile := buildPanelChallengeStatus(panelChallengeDisabledMode, panelChallengeDisabledMode, luaLoaded)
		_ = offProfile // status always resolves both ON and OFF policy profiles.
		policyActive := on && onProfile.Enforced
		fmt.Printf("DNAT cpanel state: %s\n", map[bool]string{true: "ON", false: "OFF"}[on])
		fmt.Printf("Policy: %s\n", map[bool]string{true: "active", false: "inactive"}[policyActive])
		if modePath != "" {
			fmt.Printf("Policy active file: %s\n", modePath)
		}
		if onProfile.MismatchCause != "" && on {
			fmt.Printf("WARNING: policy runtime/config mismatch (%s)\n", onProfile.MismatchCause)
		}
		fmt.Printf("Panel Lua guard loaded: %t\n", luaLoaded)
		fmt.Printf("Panel Lua guard path: %s\n", panelLua.Path)
		fmt.Printf("Panel Lua exists: %t\n", panelLua.Exists)
		fmt.Printf("Panel Lua readable: %t\n", panelLua.Readable)
		if panelLua.Path != "" {
			workerReadable, workerErr := panelLuaReadableByWorker(panelLua.Path)
			fmt.Printf("Panel Lua readable by worker(cfm): %t\n", workerReadable)
			if workerErr != "" {
				fmt.Printf("Panel Lua worker read check error: %s\n", workerErr)
			}
		}
		fmt.Printf("Panel Lua load check: %s\n", panelLua.LoadState)
		if panelLua.LoadError != "" && !(panelDecision.Status == "OK" && strings.Contains(panelLua.LoadError, "cfm_panel_selftest hook is missing")) {
			fmt.Printf("Panel Lua load check error: %s\n", panelLua.LoadError)
		}
		fmt.Printf("Panel decision endpoint: %s\n", panelDecision.Status)
		if panelDecision.Path != "" {
			fmt.Printf("Panel decision endpoint file: %s\n", panelDecision.Path)
		}
		if panelDecision.Detail != "" {
			fmt.Printf("Panel decision endpoint detail: %s\n", panelDecision.Detail)
		}
		if onProfile.EffectiveMode == panelChallengeEnabledMode && panelDecision.Status == "MISSING" {
			fmt.Println("WARNING: policy is active, but /__cfm_panel_decide is missing; panel challenge cannot work until listener config is corrected and reloaded.")
		}
		fw := panelFirewallStateWithBackend(backend)
		h := getPanelFirewallHealth()
		fsState := getPanelFailSafeState()
		fmt.Printf("Firewall state: %s\n", h.State)
		fmt.Printf("Panel failsafe enabled: %t\n", fsState.Enabled)
		fmt.Printf("Panel failsafe consecutive failures: %d\n", fsState.ConsecutiveFails)
		if !fsState.LastActionAt.IsZero() {
			fmt.Printf("Panel failsafe last action: %s\n", fsState.LastActionAt.Format(time.RFC3339))
		}
		if fsState.LastActionReason != "" {
			fmt.Printf("Panel failsafe last reason: %s\n", fsState.LastActionReason)
		}
		if h.LastReason != "" {
			fmt.Printf("Firewall last failure: %s\n", h.LastReason)
		}
		if intentEnabled, present := LoadIntent(ScopeCPanel); present {
			fmt.Printf("Persisted intent: %s (file=%s)\n", boolOnOff(intentEnabled), IntentPath(ScopeCPanel))
		} else {
			fmt.Printf("Persisted intent: <none> (file=%s)\n", IntentPath(ScopeCPanel))
		}
		// Transition + probe live in the daemon's process memory;
		// fetch them over the apiserver. Zero value when the daemon
		// or apiserver is unreachable, in which case both lines are
		// suppressed by the guards below.
		snap := daemonSnapshot(ScopeCPanel)
		if pr := snap.LastProbe; !pr.At.IsZero() {
			if pr.OK {
				fmt.Printf("Last health probe: ok at %s\n", pr.At.Format(time.RFC3339))
			} else {
				fmt.Printf("Last health probe: fail at %s reason=%q\n", pr.At.Format(time.RFC3339), pr.Reason)
			}
		}
		if lt := snap.LastTransition; !lt.At.IsZero() {
			if lt.Reason == "" {
				fmt.Printf("Last transition: %s state=%s action=%s\n", lt.At.Format(time.RFC3339), lt.State, lt.Action)
			} else {
				fmt.Printf("Last transition: %s state=%s action=%s reason=%q\n", lt.At.Format(time.RFC3339), lt.State, lt.Action, lt.Reason)
			}
		}
		fmt.Printf("Detected Imunify mappings: %s\n", strings.Join(detectedImunifyMappings(), ", "))
		active := firewall.ActivePanelDNATMappings()
		pairs := make([]string, 0, len(active))
		for _, m := range active {
			pairs = append(pairs, fmt.Sprintf("%d->%d", m.From, m.To))
		}
		fmt.Println("Active panel mappings: " + strings.Join(pairs, ", "))
		if on {
			fmt.Println("Generated nft rules:")
			fmt.Print(rules)
		}
		for _, m := range active {
			fmt.Printf("Port %d listener=%s firewall=%s\n", m.To, panelListenerState(m.To), fw[m.To])
		}
		if on && selected == "fallback" && len(detectedImunifyMappings()) > 0 {
			fmt.Println("WARNING: fallback mode is not a complete panel exploit guard when Imunify already redirects panel ports.")
		}
		bridgeSock := probeUnixSocket("/var/run/cfm/cfm_nginx.sock")
		ingestSock := probeUnixSocket("/run/cfm/ingest.sock")
		fmt.Printf("Bridge socket (/var/run/cfm/cfm_nginx.sock): exists=%t socket=%t connectable=%t group_write=%t\n", bridgeSock.Exists, bridgeSock.IsSocket, bridgeSock.Connectable, bridgeSock.WritableByGroup)
		if bridgeSock.Err != "" {
			fmt.Printf("Bridge socket status: FAIL (%s)\n", bridgeSock.Err)
		}
		if bridgeSock.Err != "" {
			fmt.Printf("Decision backend: DEGRADED (last error: socket=/var/run/cfm/cfm_nginx.sock error=%s at %s)\n", bridgeSock.Err, time.Now().UTC().Format(time.RFC3339))
		} else if panelDecisionBackendLastErr != "" {
			fmt.Printf("Decision backend: DEGRADED (last error: %s at %s)\n", panelDecisionBackendLastErr, panelDecisionBackendLastErrAt.Format(time.RFC3339))
		} else {
			fmt.Println("Decision backend: OK")
		}
		fmt.Printf("Ingest socket (/run/cfm/ingest.sock): exists=%t socket=%t connectable=%t group_write=%t\n", ingestSock.Exists, ingestSock.IsSocket, ingestSock.Connectable, ingestSock.WritableByGroup)
		if ingestSock.Err != "" {
			fmt.Printf("Ingest socket status: FAIL (%s)\n", ingestSock.Err)
		}
		sslCollectorSock := probeUnixSocket("/var/run/sslcollector.sock")
		fmt.Printf("SSL collector socket (/var/run/sslcollector.sock): exists=%t socket=%t connectable=%t group_write=%t\n", sslCollectorSock.Exists, sslCollectorSock.IsSocket, sslCollectorSock.Connectable, sslCollectorSock.WritableByGroup)
		if sslCollectorSock.Err != "" {
			fmt.Printf("SSL collector socket status: FAIL (%s)\n", sslCollectorSock.Err)
		}
		fmt.Printf("Worker user in cfm group: %t\n", workerInCFMGroup())
		return 0
	default:
		panelHelp()
		return 2
	}
}

// panelSubcommands are the words runPanelCLI dispatches on; a deprecated
// `--challenge` never takes one of them as its value.
var panelSubcommands = map[string]bool{"on": true, "off": true, "status": true, "bypass": true, "help": true}

type panelChoice struct {
	mode                         string
	priority                     int
	modeFromSaved, prioFromSaved bool
	err                          error
}

func (pc panelChoice) reused() string {
	switch {
	case pc.modeFromSaved && pc.prioFromSaved:
		return fmt.Sprintf("mode %s and priority %d", pc.mode, pc.priority)
	case pc.modeFromSaved:
		return "mode " + pc.mode
	default:
		return fmt.Sprintf("priority %d", pc.priority)
	}
}

// resolvePanelChoice is the mode and priority `panel on` / `status` use. A
// bare `on` (no --mode, no --priority) re-uses the ones panel DNAT was last
// turned on with: before, `off` then `on` silently went back to auto / -101,
// whatever the operator had chosen. An explicit --mode picks its own default
// priority again (fallback -99, else the flag default); --priority always
// wins, and alone it records the mode as auto (the mode is only a label and
// the fallback -99 default: nothing else reads it). `status` re-uses only the
// mode (it reports the installed priority).
func resolvePanelChoice(sub, mode string, priority int, modeSet, prioSet bool) panelChoice {
	pc := panelChoice{mode: mode, priority: priority}
	// `status` ignores --priority (it reports the installed one), so only
	// --mode keeps it from showing the saved mode.
	if !modeSet && (!prioSet || sub == "status") {
		if m, ok := LoadPanelMode(); ok {
			pc.mode, pc.modeFromSaved = m, true
		}
	}
	if !modeSet && !prioSet && sub == "on" {
		// A saved file that is there but does not parse is an unknown: a
		// bare `on` must not quietly fall back to the defaults and overwrite
		// it.
		for path, ok := range map[string]bool{panelDNATPriorityPath: savedPriorityOK(), panelDNATModePath: savedModeOK()} {
			if !ok {
				pc.err = fmt.Errorf("%s is unreadable or holds no valid value: pass --mode / --priority (or remove it)", path)
				return pc
			}
		}
		if p, ok := LoadPanelPriority(); ok {
			pc.priority, pc.prioFromSaved = p, true
			// Saved by a cfm that did not save the mode: -99 is what
			// fallback installs, so label it so (the status warning and
			// the summary read the label).
			if !pc.modeFromSaved && p == -99 {
				pc.mode, pc.modeFromSaved = "fallback", true
			}
		} else if !pc.modeFromSaved || pc.mode != "fallback" {
			// Nothing saved: the daemon's own default (NFT_PANEL_DNAT_PRIORITY
			// when set, else -101), not just the flag default, or `on` would
			// save -101 over the env override the daemon restores with.
			pc.priority = PanelStartupPriority()
		}
	}
	if pc.mode == "fallback" && !prioSet && !pc.prioFromSaved {
		pc.priority = -99
	}
	return pc
}

func normalizePanelArgs(args []string) ([]string, error) {
	out := make([]string, 0, len(args))
	subSeen := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if panelSubcommands[a] {
			subSeen = true
		}
		if strings.HasPrefix(a, "mode=") {
			out = append(out, "--mode", strings.TrimPrefix(a, "mode="))
			continue
		}
		if strings.HasPrefix(a, "priority=") {
			out = append(out, "--priority", strings.TrimPrefix(a, "priority="))
			continue
		}
		if strings.HasPrefix(a, "challenge=") {
			fmt.Fprintln(os.Stderr, "DEPRECATION: `challenge=` is deprecated and ignored; `cfm dnat cpanel on` now always enables challenge mode.")
			continue
		}
		if strings.HasPrefix(a, "--challenge") {
			fmt.Fprintln(os.Stderr, "DEPRECATION: `--challenge` is deprecated and ignored; `cfm dnat cpanel on` now always enables challenge mode.")
			// `--challenge <value>`: drop its value too, or it would read as a
			// stray word after the flags.
			// The word after it is its value unless it is the subcommand
			// itself (`--challenge on`); once the subcommand has come
			// (`on --challenge off`), any word is the value.
			if a == "--challenge" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") &&
				(subSeen || !panelSubcommands[args[i+1]]) {
				i++
			}
			continue
		}
		if strings.Contains(a, "=") && !strings.HasPrefix(a, "-") {
			return nil, fmt.Errorf("dnat cpanel: unsupported key=value argument %q; use mode=, priority=, or --flags", a)
		}
		out = append(out, a)
	}
	return out, nil
}

func panelHelp() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  (`cfm dnat panel …` is the panel-neutral alias of `cfm dnat cpanel …` — identical behaviour)")
	fmt.Fprintln(os.Stderr, "  cfm dnat cpanel status [--mode auto|chain-imunify|direct-cpsrvd|fallback] [--priority -101|-99]")
	fmt.Fprintln(os.Stderr, "  cfm dnat cpanel on     [--mode auto|chain-imunify|direct-cpsrvd|fallback] [--priority -101|-99]")
	fmt.Fprintln(os.Stderr, "  cfm dnat cpanel off")
	fmt.Fprintln(os.Stderr, "  cfm dnat cpanel help")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "  cfm dnat cpanel bypass list             (show source IPs exempted from cPanel panel DNAT)")
	fmt.Fprintln(os.Stderr, "  cfm dnat cpanel bypass add    <IP|CIDR> (exempt this source from cPanel panel DNAT)")
	fmt.Fprintln(os.Stderr, "  cfm dnat cpanel bypass remove <IP|CIDR> (re-subject this source to cPanel panel DNAT)")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Commands: status, on, off, bypass")
	fmt.Fprintln(os.Stderr, "Modes: auto, chain-imunify, direct-cpsrvd, fallback")
	fmt.Fprintln(os.Stderr, "A bare `on` (no --mode, no --priority) re-uses the mode and priority it was last turned on with.")
	fmt.Fprintln(os.Stderr, "Priority guidance: -101 (CFM-first), -99 (Imunify-first)")
	fmt.Fprintln(os.Stderr, "Challenge behavior: cfm dnat cpanel on always enables forced challenge mode.")
	fmt.Fprintln(os.Stderr, "Bypass list file: /etc/cfm/cfm.dnat_cpanel_bypass")
	fmt.Fprintln(os.Stderr, "Bypass use case: cluster nodes and cPanel-to-cPanel WHM Transfer Tool source hosts whose")
	fmt.Fprintln(os.Stderr, "  rsync stream (whm_xfer_download-ssl) needs direct cpsrvd access without panel filtering.")
	fmt.Fprintln(os.Stderr, "Migration: deprecated `cfm dnat cpanel challenge on|off` and `--challenge` are accepted for one release cycle with warnings.")
	fmt.Fprintln(os.Stderr, "Argument formats: --mode direct-cpsrvd or mode=direct-cpsrvd (same for priority)")
}

func panelOnHelp() {
	fmt.Fprintln(os.Stdout, "Usage: cfm dnat cpanel on [--mode auto|chain-imunify|direct-cpsrvd|fallback] [--priority -101|-99]")
	fmt.Fprintln(os.Stdout, "Modes: auto, chain-imunify, direct-cpsrvd, fallback")
	fmt.Fprintln(os.Stdout, "Priority guidance: -101 (CFM-first), -99 (Imunify-first)")
	fmt.Fprintln(os.Stdout, "With neither flag, `on` re-uses the mode and priority it was last turned on with.")
	fmt.Fprintln(os.Stdout, "Challenge behavior: ON always applies forced challenge mode.")
	fmt.Fprintln(os.Stdout, "Examples: --mode direct-cpsrvd, mode=direct-cpsrvd, --priority -101, priority=-101")
}

// priorityOverrideWarning: a --priority that differs from cfm.conf's
// NFT_DNAT_PRIORITY holds only until the daemon next installs the chain on its
// own - a restart (RestoreOnStartup re-applies cfm.conf's priority), a reboot or
// a failsafe recovery. cfm.conf is the one place the choice persists.
func priorityOverrideWarning(applied, configured int, configRead bool) string {
	if !configRead {
		// The daemon can't read it either, so it leaves the chain alone on a
		// restart; a reboot or failsafe recovery would use the -99 fallback.
		return fmt.Sprintf("WARNING: cfm.conf could not be read, so NFT_DNAT_PRIORITY is not verified; "+
			"fix cfm.conf and set NFT_DNAT_PRIORITY = %d there to keep priority %d.", applied, applied)
	}
	if applied == configured {
		return ""
	}
	if applied == 0 {
		// cfm.conf maps 0 to the -99 default, so 0 can't be kept there.
		return fmt.Sprintf("WARNING: priority 0 differs from cfm.conf's NFT_DNAT_PRIORITY (%d) and can't be kept: "+
			"cfm.conf reads 0 as the -99 default, so a restart, reboot or failsafe recovery applies %d. "+
			"The nearest value cfm.conf keeps is -1 or 1.", configured, configured)
	}
	return fmt.Sprintf("WARNING: priority %d differs from cfm.conf's NFT_DNAT_PRIORITY (%d): it holds only until cfm restarts, "+
		"the host reboots or the failsafe re-installs DNAT, which all apply cfm.conf's value. "+
		"To keep %d, set NFT_DNAT_PRIORITY = %d in cfm.conf.", applied, configured, applied, applied)
}

// dropRedirectToOtherPorts runs after a failed `cfm dnat on`. Both backends
// replace the redirect in one transaction, so a failure keeps the redirect
// that was in force. That is right unless `on` was moving to OTHER listener
// ports: the old redirect then points at ports the edge may no longer serve,
// and the failsafe would not notice, because it probes the daemon's own
// HTTP_PORT/HTTPS_PORT (WebEdgePorts), which after an edge move name the new
// ports. For that case only, whichever step failed, remove the redirect:
// traffic goes straight to the backend, and it says so. That was the nft
// engine's outcome before (it deleted the table before writing the new one);
// the nftlib engine used to keep the stale redirect. Intent is unchanged, so
// with intent ON the failsafe re-installs the redirect to the daemon's ports
// once the edge answers there. The table is read AFTER the failure, so a batch
// the kernel committed despite an error (it then names the new ports) is left
// alone, and an unreadable table is reported, never guessed.
func dropRedirectToOtherPorts(backend firewall.Backend, family, table string, httpPort, httpsPort int) {
	on, err := backend.DNATStatus(family, table)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dnat on: could not check the redirect after the failure (%v); run `cfm dnat` and verify it points at %d/%d\n", err, httpPort, httpsPort)
		return
	}
	if !on {
		return
	}
	show, err := backend.DNATShow(family, table)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dnat on: could not read the redirect after the failure (%v); run `cfm dnat` and verify it points at %d/%d\n", err, httpPort, httpsPort)
		return
	}
	oldHTTP, oldHTTPS, ok := firewall.ParseDNATListenerPorts(show)
	if !ok {
		fmt.Fprintf(os.Stderr, "dnat on: could not tell which ports the redirect points at; run `cfm dnat` and verify it points at %d/%d\n", httpPort, httpsPort)
		return
	}
	if oldHTTP == httpPort && oldHTTPS == httpsPort {
		fmt.Fprintf(os.Stderr, "dnat on: the previous redirect (tcp/80->:%d, tcp+udp/443->:%d) is still in force\n", oldHTTP, oldHTTPS)
		return
	}
	reason := fmt.Sprintf("dnat on to %d/%d failed; removed the redirect to the old ports %d/%d", httpPort, httpsPort, oldHTTP, oldHTTPS)
	if err := backend.DNATOff(family, table); err != nil {
		fmt.Fprintf(os.Stderr, "dnat on: the redirect still points at the OLD ports %d/%d and could not be removed (%v); if the edge no longer listens there, the sites are down: run `cfm dnat off`\n", oldHTTP, oldHTTPS, err)
		return
	}
	LogTransition(ScopeWeb, "OFF", "manual-failed", reason)
	fmt.Fprintf(os.Stderr, "dnat on: removed the redirect to the old ports %d/%d (the edge may no longer listen there); web traffic goes straight to the backend until `cfm dnat on` succeeds (with intent ON, the failsafe re-installs it to the daemon's HTTP_PORT/HTTPS_PORT once the edge answers there)\n", oldHTTP, oldHTTPS)
}

// validListenerPort reports whether p can be a DNAT target port.
func validListenerPort(p int) bool { return p >= 1 && p <= 65535 }
