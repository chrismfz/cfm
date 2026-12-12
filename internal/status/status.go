package status

import (
	"bufio"
	"bytes"
	"cfm/internal/cfmlog"
	"cfm/internal/clihelp"
	"cfm/internal/detconf"
	"cfm/internal/detectors"
	edgediag "cfm/internal/diagnostics/edge"
	"cfm/internal/dnat"
	"cfm/internal/edgeengine"
	"cfm/internal/enrich"
	"cfm/internal/firewall"
	"cfm/internal/firewall/setinventory"
	"cfm/internal/ipquery"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const topN = 10 // δεν διαβάζουμε από config

// ---------------------------------------------------------------------------
// Public entry
// ---------------------------------------------------------------------------

type DaemonInfo struct {
	Running  bool     `json:"running"`
	PIDs     []int    `json:"pids,omitempty"`
	Cmdlines []string `json:"cmdlines,omitempty"`
}

type ServiceInfo struct {
	Installed bool   `json:"installed"`
	Enabled   string `json:"enabled,omitempty"` // enabled/disabled/static/indirect/unknown
	Active    string `json:"active,omitempty"`  // active/inactive/failed/unknown
}

type nftCounter struct {
	Name    string
	Packets int
}

type HitCount struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

func getDaemonInfo() DaemonInfo {
	if _, err := exec.LookPath("pgrep"); err == nil {
		out, _ := exec.Command("pgrep", "-fa", "cfm daemon").CombinedOutput()
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		var pids []int
		var cmds []string
		for _, ln := range lines {
			ln = strings.TrimSpace(ln)
			if ln == "" {
				continue
			}
			parts := strings.Fields(ln)
			if len(parts) < 2 {
				continue
			}
			pid, _ := strconv.Atoi(parts[0])
			cmd := strings.TrimSpace(strings.TrimPrefix(ln, parts[0]))
			if !strings.Contains(cmd, "cfm") || !strings.Contains(cmd, "daemon") {
				continue
			}
			pids = append(pids, pid)
			cmds = append(cmds, cmd)
		}
		return DaemonInfo{Running: len(pids) > 0, PIDs: pids, Cmdlines: cmds}
	}
	// fallback με ps
	out, _ := exec.Command("ps", "ax", "-o", "pid=,cmd=").CombinedOutput()
	var pids []int
	var cmds []string
	for _, ln := range strings.Split(string(out), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		parts := strings.Fields(ln)
		if len(parts) < 2 {
			continue
		}
		pid, _ := strconv.Atoi(parts[0])
		cmd := strings.TrimSpace(strings.TrimPrefix(ln, parts[0]))
		if strings.Contains(cmd, "cfm") && strings.Contains(cmd, "daemon") {
			pids = append(pids, pid)
			cmds = append(cmds, cmd)
		}
	}
	return DaemonInfo{Running: len(pids) > 0, PIDs: pids, Cmdlines: cmds}
}

// DaemonInfoNow returns the current cfm daemon process visibility.
func DaemonInfoNow() DaemonInfo {
	return getDaemonInfo()
}

func trim1(b []byte) string         { return strings.TrimSpace(string(b)) }
func must(b []byte, _ error) []byte { return b }

func getUnitServiceInfo(unit string) ServiceInfo {
	si := ServiceInfo{}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return si
	} // όχι systemd
	// Installed?
	loadOut, _ := exec.Command("systemctl", "show", "-p", "LoadState", unit).CombinedOutput()
	if bytes.Contains(loadOut, []byte("LoadState=loaded")) {
		si.Installed = true
	}
	// Enabled?
	en := trim1(must(exec.Command("systemctl", "is-enabled", unit).CombinedOutput()))
	if en == "" {
		en = "unknown"
	}
	si.Enabled = en
	// Active?
	ac := trim1(must(exec.Command("systemctl", "is-active", unit).CombinedOutput()))
	if ac == "" {
		ac = "unknown"
	}
	si.Active = ac
	return si
}

// UnitServiceInfoNow returns current systemd state for the provided unit.
func UnitServiceInfoNow(unit string) ServiceInfo {
	return getUnitServiceInfo(unit)
}

func serviceHuman(si ServiceInfo) string {
	if !si.Installed {
		return "Service is not installed"
	}
	en := si.Enabled
	switch en {
	case "enabled", "disabled", "static", "indirect":
	default:
		en = "unknown"
	}
	var act string
	switch si.Active {
	case "active":
		act = "started"
	case "inactive":
		act = "stopped"
	case "failed":
		act = "failed"
	default:
		act = "unknown"
	}
	return fmt.Sprintf("Service is %s and %s", en, act)
}

var (
	reAckOnly = regexp.MustCompile(`tcp flags (?:& \(syn\|ack\) == ack|ack / syn,ack)`)
	reSynAck  = regexp.MustCompile(`tcp flags (?:& \(syn\|ack\) == \(syn\|ack\)|syn,ack / syn,ack)`)
	reNoSyn   = regexp.MustCompile(`tcp flags (?:& syn == 0|! syn)`)
)

func Run(args []string, backend firewall.Backend) {

	// optional enrich (δεν διαβάζουμε config· ψάχνει μόνο σε standard dirs)
	en, _ := enrich.New("/etc/cfm", "./configs")
	defer func() {
		if en != nil {
			en.Close()
		}
	}()

	fs := flag.NewFlagSet("status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	showTimings := fs.Bool("timings", false, "print per-section timings")
	showTTL := fs.Bool("ttl-summary", false, "include TTL summary (slower)")
	cacheTTL := fs.Duration("cache-ttl", 0, "cache table/sets summary for duration (example: 5s)")
	// `cfm status` takes flags only: `status help` ran the full status. A
	// leading help word is answered here, not by the flag package's os.Exit.
	if clihelp.First(args) {
		args = args[:1]
	} else {
		_ = fs.Parse(args)
		args = fs.Args()
	}
	if rc, done := clihelp.NoArgs("status", "usage: cfm status [--json] [--timings] [--ttl-summary] [--cache-ttl 5s]", args); done {
		if rc != 0 {
			os.Exit(rc)
		}
		return
	}
	timing := make(map[string]int64)
	printTimings := func() {
		if !*showTimings {
			return
		}
		fmt.Println("\nTiming (ms):")
		keys := make([]string, 0, len(timing))
		for k := range timing {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  %-22s %d\n", k+":", timing[k])
		}
	}

	// Daemon/Service state
	di := getDaemonInfo()
	si := getUnitServiceInfo("cfm.service")

	// 1) Table/sets summary (ίδιο output με το παλιό runStatus)
	t0 := time.Now()
	st, fromCache := readCachedTableSummary(*cacheTTL)
	if !fromCache {
		st = readTableSummary(backend)
		if *cacheTTL > 0 && !st.incomplete() {
			writeCachedTableSummary(st)
		}
	}
	timing["table_summary_ms"] = time.Since(t0).Milliseconds()
	if fromCache {
		timing["table_summary_cache_hit"] = 1
	} else {
		timing["table_summary_cache_hit"] = 0
	}
	st.Daemon = di
	st.Service = si

	if *asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return
	}

	hdrLeft := "CFM daemon not running"
	if di.Running && len(di.PIDs) > 0 {
		hdrLeft = fmt.Sprintf("CFM daemon running (PID:%d)", di.PIDs[0])
	}
	fmt.Printf("-%s | %s-\n", hdrLeft, serviceHuman(si))

	printSummary(st)

	// --- Challenge section (nft + journal) ---
	t0 = time.Now()
	printChallengeStatus(en)
	timing["challenge_ms"] = time.Since(t0).Milliseconds()

	// --- TTL summary (manual hosts + nets) ---
	if st.TablePresent && *showTTL {
		t0 = time.Now()
		// BLOCK v4
		b4hTTL, b4hTot := countTTLInSet(backend, "block_v4")
		b4nTTL, b4nTot := countTTLInSet(backend, "block_v4_nets")
		// BLOCK v6
		b6hTTL, b6hTot := countTTLInSet(backend, "block_v6")
		b6nTTL, b6nTot := countTTLInSet(backend, "block_v6_nets")
		b6cTTL, b6cTot := countTTLInSet(backend, "block_v6_clients") // automatic IPv6 client /64s
		b6nTTL, b6nTot = b6nTTL+b6cTTL, b6nTot+b6cTot
		// ALLOW v4
		a4hTTL, a4hTot := countTTLInSet(backend, "allow_v4")
		a4nTTL, a4nTot := countTTLInSet(backend, "allow_v4_nets")
		// ALLOW v6
		a6hTTL, a6hTot := countTTLInSet(backend, "allow_v6")
		a6nTTL, a6nTot := countTTLInSet(backend, "allow_v6_nets")

		fmt.Println("TTL summary:")
		fmt.Printf("  BLOCK v4: %d/%d with TTL\n", b4hTTL+b4nTTL, b4hTot+b4nTot)
		fmt.Printf("  BLOCK v6: %d/%d with TTL\n", b6hTTL+b6nTTL, b6hTot+b6nTot)
		if (a4hTot + a4nTot + a6hTot + a6nTot) > 0 {
			fmt.Printf("  ALLOW v4: %d/%d with TTL\n", a4hTTL+a4nTTL, a4hTot+a4nTot)
			fmt.Printf("  ALLOW v6: %d/%d with TTL\n", a6hTTL+a6nTTL, a6hTot+a6nTot)
		}
		timing["ttl_summary_ms"] = time.Since(t0).Milliseconds()
	}

	// --- Conntrack + locals + TCP_IN ports (needed for TopN) ---
	t0 = time.Now()
	entries, err := readConntrack()
	if err != nil {
		printTimings()
		return
	}
	locals := localIPs()
	tcpIn := readTCPInPorts(backend)
	timing["conntrack_scan_ms"] = time.Since(t0).Milliseconds()

	// 2) Top N από conntrack (inbound προς TCP_IN)
	//    - Χρησιμοποίησε τα entries/locals/tcpIn που ήδη υπολογίστηκαν πριν το printRecent
	if len(tcpIn) == 0 {
		// καμία πολιτική TCP_IN φορτωμένη — δεν δείχνουμε Top N
		printTimings()
		return
	}

	t0 = time.Now()
	total, byState, topPorts, topIPs := topNStats(entries, tcpIn, locals, topN)
	timing["topn_aggregate_ms"] = time.Since(t0).Milliseconds()

	fmt.Printf("\nConnections: total=%d", total)
	if len(byState) > 0 {
		fmt.Print(" (")
		i := 0
		for st, c := range byState {
			if i > 0 {
				fmt.Print(", ")
			}
			fmt.Printf("%s=%d", st, c)
			i++
		}
		fmt.Print(")")
	}
	fmt.Println()

	if len(topPorts) > 0 {
		fmt.Println("Top ports (active inbound conns):")
		for _, kv := range topPorts {
			fmt.Printf("  :%-5s  %6d\n", kv.Key, kv.Count)
		}
	}

	if len(topIPs) > 0 {
		t0 = time.Now()
		fmt.Println("Top remote IPs (active inbound conns):")
		for _, h := range topIPs {
			// --- extras: states & ports ---
			states := stateBreakdownByIP(entries, tcpIn, locals, h.IP)
			ports := portBreakdownByIP(entries, tcpIn, locals, h.IP)

			var extras []string
			if est := states["ESTABLISHED"]; est > 0 {
				extras = append(extras, fmt.Sprintf("EST:%d", est))
			}
			if syn := states["SYN_SENT"]; syn > 0 {
				extras = append(extras, fmt.Sprintf("SYN:%d", syn))
			}
			if tw := states["TIME_WAIT"]; tw > 0 {
				extras = append(extras, fmt.Sprintf("TW:%d", tw))
			}
			// top port μόνο (όπως το παράδειγμά σου "Port: 443")
			if len(ports) > 0 {
				topPort, topCnt := 0, 0
				for p, c := range ports {
					if c > topCnt {
						topPort, topCnt = p, c
					}
				}
				// αν θέλεις μόνο το port χωρίς "=count", βάλε fmt.Sprintf("Port:%d", topPort)
				extras = append(extras, fmt.Sprintf("Port:%d", topPort))
			}
			extraStr := ""
			if len(extras) > 0 {
				extraStr = " - " + strings.Join(extras, ", ")
			}

			// --- enrich meta όπως πριν ---
			meta := ""
			if en != nil {
				r := en.Lookup(h.IP)
				metaParts := make([]string, 0, 3)
				if r.ASNName != "" {
					metaParts = append(metaParts, r.ASNName)
				} else if r.ASN != 0 {
					metaParts = append(metaParts, "AS"+strconv.Itoa(int(r.ASN)))
				}
				if r.Country != "" {
					if r.City != "" {
						metaParts = append(metaParts, r.Country+" / "+r.City)
					} else {
						metaParts = append(metaParts, r.Country)
					}
				}
				if r.PTR != "" {
					metaParts = append(metaParts, r.PTR)
				}
				if len(metaParts) > 0 {
					meta = " - [" + strings.Join(metaParts, " | ") + "]"
				}
			}

			// Μικραίνω το padding της IP για να χωρέσουν όλα σε μία γραμμή
			fmt.Printf("  %-17s %6d%s%s\n", h.IP, h.Count, extraStr, meta)
		}
		timing["topn_enrich_print_ms"] = time.Since(t0).Milliseconds()
	}

	printTimings()

}

func printBridgeInterceptorStatus_unused(backend firewall.Backend) {
	fmt.Println("\n---- Bridge / Interceptor ----")

	dnatState := "OFF"
	if on, err := dnat.Status(backend); err == nil && on {
		dnatState = "ON"
	}

	openrestySvc := getUnitServiceInfo("openresty.service")
	angieSvc := getUnitServiceInfo("angie.service")
	bridgeCfg := resolveBridgeRuntimeConfig()

	sockProbe := probeSSLCollector("/var/run/sslcollector.sock")

	cfmToken := resolveLuaToken(edgeengine.LuaTokenCandidates())
	bridgeToken := readBridgeTokenProbe()
	bridgeRuntime := probeBridgeRuntime(bridgeCfg, bridgeToken)

	fmt.Printf("  %-24s %s\n", "DNAT:", dnatState)
	fmt.Printf("  %-24s %s\n", "OpenResty:", serviceTriple(openrestySvc))
	fmt.Printf("  %-24s %s\n", "Angie:", serviceTriple(angieSvc))
	fmt.Printf("  %-24s %s\n", "sslcollector.sock:", sockProbe.Category)
	fmt.Printf("  %-24s path=%s uid=%s gid=%s mode=%s probe=%s%s\n",
		"",
		sockProbe.Path,
		sockProbe.UID,
		sockProbe.GID,
		sockProbe.Mode,
		sockProbe.Category,
		sockProbe.ErrorText,
	)
	fmt.Printf("  %-24s %s\n", "challenge token (CHALLENGE_TOKEN):", tokenHealth(cfmToken))
	fmt.Printf("  %-24s %s\n", "edge bridge token (OPENRESTY_TOKEN):", tokenHealth(bridgeToken))
	fmt.Printf("  %-24s %s\n", "bridge socket auth:", bridgeRuntime.summary())
	fmt.Printf("  %-24s socket=%s source=%s token_src=%s mode=%s\n",
		"",
		bridgeCfg.DisplaySocketPath,
		bridgeCfg.SocketSource,
		bridgeRuntime.TokenPath,
		bridgeRuntime.ModeText,
	)
	if sockProbe.StatsSummary != "" {
		fmt.Printf("  %-24s %s\n", "sslcollector stats:", sockProbe.StatsSummary)
	} else {
		fmt.Printf("  %-24s %s\n", "sslcollector stats:", "unavailable")
	}
}

func serviceTriple(s ServiceInfo) string {
	installed := "not-installed"
	if s.Installed {
		installed = "installed"
	}
	return fmt.Sprintf("%s/%s/%s", installed, s.Enabled, s.Active)
}

type sslCollectorProbe struct {
	Path         string
	UID          string
	GID          string
	Mode         string
	Category     string
	ErrorText    string
	StatsSummary string
}

func probeSSLCollector(path string) sslCollectorProbe {
	out := sslCollectorProbe{
		Path:     path,
		UID:      "-",
		GID:      "-",
		Mode:     "-",
		Category: "MISSING",
	}

	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return out
		}
		out.Category = "INVALID"
		out.ErrorText = ": " + shortErr(err)
		return out
	}

	mode := st.Mode().Perm()
	out.Mode = fmt.Sprintf("0%03o", mode)
	if st.Mode()&os.ModeSocket == 0 {
		out.Category = "INVALID"
		out.ErrorText = ": not a unix socket"
		return out
	}

	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		out.Category = "INVALID"
		out.ErrorText = ": stat metadata unavailable"
		return out
	}
	out.UID = uidText(stat.Uid)
	out.GID = gidText(stat.Gid)

	if !socketPermsOK(stat, mode) {
		out.Category = "FS_PERM_WARN"
		out.ErrorText = ": expected root:cfm 0660"
		return out
	}

	tok := resolveLuaToken(edgeengine.LuaTokenCandidates())
	if !tok.Valid {
		out.Category = "AUTH_FAIL"
		out.ErrorText = ": token missing/invalid"
		return out
	}

	probe, stats, probeErr := probeSSLCollectorHTTP(path, tok.Token)
	out.Category = probe
	if probeErr != "" {
		out.ErrorText = ": " + probeErr
	}
	out.StatsSummary = stats
	return out
}

func probeSSLCollectorHTTP(path, token string) (category, statsSummary, errText string) {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", path)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{ // clihttp-exception: the sslcollector unix socket, with its own token
		Timeout:   3 * time.Second,
		Transport: tr,
	}

	req, _ := http.NewRequest(http.MethodGet, "http://unix/stats", nil)
	req.Header.Set("X-SSLCollector-Token", token)

	resp, err := client.Do(req)
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "connection refused") || strings.Contains(msg, "timeout") {
			return "CONNECT_FAIL", "", shortErr(err)
		}
		return "CONNECT_FAIL", "", shortErr(err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return "AUTH_FAIL", "", fmt.Sprintf("http %d", resp.StatusCode)
	case http.StatusOK:
	default:
		return "CONNECT_FAIL", "", fmt.Sprintf("http %d", resp.StatusCode)
	}

	var st struct {
		UniquePairs   int            `json:"UniquePairs"`
		ExactHosts    int            `json:"ExactHosts"`
		WildcardZones int            `json:"WildcardZones"`
		KnownFiles    int            `json:"KnownFiles"`
		BySource      map[string]int `json:"BySource"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st); err != nil {
		return "OK", "unavailable", shortErr(err)
	}

	statsSummary = fmt.Sprintf(
		"pairs=%d exact_hosts=%d wildcards=%d files=%d sources=%s",
		st.UniquePairs,
		st.ExactHosts,
		st.WildcardZones,
		st.KnownFiles,
		compactSourceMap(st.BySource),
	)
	return "OK", statsSummary, ""
}

func compactSourceMap(m map[string]int) string {
	if len(m) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s:%d", k, m[k]))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func socketPermsOK(st *syscall.Stat_t, mode os.FileMode) bool {
	cfm, err := user.LookupGroup("cfm")
	if err != nil {
		return st.Uid == 0 && st.Gid == 0 && mode == 0o660
	}
	cfmGID, err := strconv.ParseUint(cfm.Gid, 10, 32)
	if err != nil {
		return st.Uid == 0 && mode == 0o660
	}
	return st.Uid == 0 && st.Gid == uint32(cfmGID) && mode == 0o660
}

func uidText(uid uint32) string {
	s := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(s); err == nil && u.Username != "" {
		return fmt.Sprintf("%s(%s)", u.Username, s)
	}
	return s
}

func gidText(gid uint32) string {
	s := strconv.FormatUint(uint64(gid), 10)
	if g, err := user.LookupGroupId(s); err == nil && g.Name != "" {
		return fmt.Sprintf("%s(%s)", g.Name, s)
	}
	return s
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	if len(msg) > 120 {
		return msg[:120] + "..."
	}
	return msg
}

type luaTokenProbe struct {
	Token   string
	Present bool
	Valid   bool
}

var (
	luaReturnRe = regexp.MustCompile(`(?m)^\s*return\s+("(\\.|[^"\\])*")\s*$`)
)

var (
	canonicalBridgeTokenPath = "/var/lib/cfm/lua/cfm_bridge_token.lua"
	bridgeSocketProbe        = probeNginxBridgeSocket
	socketStat               = os.Stat
	detectorsConfigPath      = "/etc/cfm/detectors.conf"
)

func readLuaToken(path string) luaTokenProbe {
	b, err := os.ReadFile(path)
	if err != nil {
		return luaTokenProbe{}
	}
	m := luaReturnRe.FindSubmatch(b)
	if len(m) < 2 {
		return luaTokenProbe{Present: true}
	}
	literal := string(m[1])
	tok, err := strconv.Unquote(literal)
	if err != nil || strconv.Quote(tok) != literal {
		return luaTokenProbe{Present: true}
	}
	return luaTokenProbe{
		Token:   tok,
		Present: true,
		Valid:   isStrongToken(tok),
	}
}

func resolveLuaToken(paths []string) luaTokenProbe {
	for _, p := range paths {
		t := readLuaToken(p)
		if t.Present {
			return t
		}
	}
	return luaTokenProbe{}
}

func isStrongToken(tok string) bool {
	return edgediag.IsStrongToken(tok)
}

func tokenHealth(t luaTokenProbe) string {
	if !t.Present {
		return "MISSING"
	}
	if !t.Valid {
		return "INVALID"
	}
	return "OK"
}

func tokenLinkHealth(shared, local luaTokenProbe) string {
	if !local.Present {
		return "MISSING"
	}
	if !shared.Valid || !local.Valid {
		return "MISMATCH"
	}
	if shared.Token == local.Token {
		return "OK"
	}
	return "MISMATCH"
}

func tokenDiagnosticLine(canonical, local luaTokenProbe) string {
	if !local.Present {
		return "missing"
	}
	match := "mismatch"
	if canonical.Valid && local.Valid && canonical.Token == local.Token {
		match = "match"
	}
	return fmt.Sprintf("present=%t valid=%t canonical_%s", local.Present, local.Valid, match)
}

type bridgeRuntimeConfig struct {
	Enabled           bool
	SocketPath        string
	DisplaySocketPath string
	SocketSource      string
}

type bridgeRuntimeProbe struct {
	Status     string
	Details    string
	TokenPath  string
	ModeText   string
	HTTPStatus int
}

func (p bridgeRuntimeProbe) summary() string {
	if strings.TrimSpace(p.Details) == "" {
		return p.Status
	}
	return p.Status + " (" + p.Details + ")"
}

func resolveBridgeRuntimeConfig() bridgeRuntimeConfig {
	const (
		defaultSockPath = "/var/run/cfm/cfm_nginx.sock"
		legacySockPath  = "/var/run/cfm_nginx.sock"
	)
	// Edge mode is the only mode: the bridge is always on, so the status panel
	// always probes it. OPENRESTY_MODE is deprecated and ignored (only
	// OPENRESTY_SOCK is still honored for a custom socket path).
	cfg := bridgeRuntimeConfig{
		Enabled:      true,
		SocketPath:   defaultSockPath,
		SocketSource: "fallback",
	}

	kv := readDetectorSectionKV(resolveDetectorsConfigPath(), "webdetector")
	if v, ok := kv["OPENRESTY_SOCK"]; ok {
		if clean := detconf.CleanValue(v); clean != "" {
			cfg.SocketPath = clean
			cfg.SocketSource = "config"
		}
	}
	if cfg.SocketSource == "fallback" {
		if !pathExists(cfg.SocketPath) && pathExists(legacySockPath) {
			cfg.SocketPath = legacySockPath
		}
	}
	cfg.DisplaySocketPath = normalizeRunPathForDisplay(cfg.SocketPath)
	return cfg
}

func resolveDetectorsConfigPath() string {
	return detectorsConfigPath
}

// readDetectorSectionKV returns a section from the EFFECTIVE (merged) detector
// config — base detectors.conf + detectors.d overlays — for overlay-tunable
// knobs like OPENRESTY_SOCK, so the probe matches what the daemon runs (a
// base-only read false-alarms when such a key moved into an overlay). NOTE:
// this is NOT the right source for CHALLENGE_TOKEN / OPENRESTY_TOKEN — the
// daemon runs the per-host store (hostsecrets), filled once from
// detectors.conf (hostsecrets.ConfSection; see
// edgediag.ReadChallengeTokenProbe).
func readDetectorSectionKV(path, section string) map[string]string {
	return sectionKV(detectors.ReadLayeredFile, path, section)
}

func sectionKV(read func(string) (detectors.Sections, error), path, section string) map[string]string {
	out := map[string]string{}
	sections, err := read(path)
	if err != nil {
		return out
	}
	if kv, ok := sections.ByName[section]; ok {
		for k, v := range kv {
			out[strings.ToUpper(strings.TrimSpace(k))] = v
		}
	}
	return out
}

func readBridgeTokenProbe() luaTokenProbe {
	return readLuaToken(canonicalBridgeTokenPath)
}

func pathExists(path string) bool {
	_, err := socketStat(path)
	return err == nil
}

func normalizeRunPathForDisplay(path string) string {
	trim := strings.TrimSpace(path)
	if trim == "/run" || strings.HasPrefix(trim, "/run/") {
		return "/var" + trim
	}
	if trim == "/var/run" || strings.HasPrefix(trim, "/var/run/") {
		return trim
	}
	return trim
}

func probeBridgeRuntime(cfg bridgeRuntimeConfig, bridgeToken luaTokenProbe) bridgeRuntimeProbe {
	out := bridgeRuntimeProbe{
		Status:    "DISABLED",
		TokenPath: canonicalBridgeTokenPath,
		ModeText:  "disabled",
	}
	if cfg.Enabled {
		out.ModeText = "enabled"
	} else {
		return out
	}

	out.Status = "TOKEN_MISSING"
	if !bridgeToken.Present {
		out.Details = "canonical bridge token not found"
		return out
	}
	out.Status = "TOKEN_INVALID"
	if !bridgeToken.Valid {
		out.Details = "canonical bridge token failed policy"
		return out
	}

	st, err := socketStat(cfg.SocketPath)
	if err != nil {
		if os.IsNotExist(err) {
			return bridgeRuntimeProbe{
				Status:    "MISSING",
				Details:   "socket path missing",
				TokenPath: out.TokenPath,
				ModeText:  out.ModeText,
			}
		}
		return bridgeRuntimeProbe{
			Status:    "CONNECT_FAIL",
			Details:   shortErr(err),
			TokenPath: out.TokenPath,
			ModeText:  out.ModeText,
		}
	}
	if st.Mode()&os.ModeSocket == 0 {
		return bridgeRuntimeProbe{
			Status:    "MISSING",
			Details:   "path exists but is not unix socket",
			TokenPath: out.TokenPath,
			ModeText:  out.ModeText,
		}
	}

	httpStatus, bodySnippet, err := bridgeSocketProbe(cfg.SocketPath, bridgeToken.Token)
	if err != nil {
		return bridgeRuntimeProbe{
			Status:    "CONNECT_FAIL",
			Details:   shortErr(err),
			TokenPath: out.TokenPath,
			ModeText:  out.ModeText,
		}
	}
	switch httpStatus {
	case http.StatusOK:
		if bodySnippet != "" {
			return bridgeRuntimeProbe{
				Status:     "OK",
				Details:    bodySnippet,
				TokenPath:  out.TokenPath,
				ModeText:   out.ModeText,
				HTTPStatus: httpStatus,
			}
		}
		return bridgeRuntimeProbe{
			Status:     "OK",
			TokenPath:  out.TokenPath,
			ModeText:   out.ModeText,
			HTTPStatus: httpStatus,
		}
	case http.StatusUnauthorized, http.StatusForbidden:
		return bridgeRuntimeProbe{
			Status:     "AUTH_FAIL",
			Details:    fmt.Sprintf("http %d", httpStatus),
			TokenPath:  out.TokenPath,
			ModeText:   out.ModeText,
			HTTPStatus: httpStatus,
		}
	default:
		return bridgeRuntimeProbe{
			Status:     "CONNECT_FAIL",
			Details:    fmt.Sprintf("http %d", httpStatus),
			TokenPath:  out.TokenPath,
			ModeText:   out.ModeText,
			HTTPStatus: httpStatus,
		}
	}
}

func probeNginxBridgeSocket(sockPath, token string) (int, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	dialer := &net.Dialer{Timeout: 1500 * time.Millisecond}
	tr := &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{ // clihttp-exception: the nginx bridge unix socket, with its own token
		Transport: tr,
		Timeout:   2 * time.Second,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/nginx/status", nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("X-CFM-Token", token)

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()

	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(b))
		if msg != "" {
			return resp.StatusCode, shortErr(errors.New(msg)), nil
		}
		return resp.StatusCode, "", nil
	}

	var payload map[string]any
	if err := json.Unmarshal(b, &payload); err != nil {
		return resp.StatusCode, "invalid json", nil
	}
	if len(payload) == 0 {
		return resp.StatusCode, "empty json", nil
	}
	if stats, ok := payload["stats"].(map[string]any); ok {
		if timing, ok := stats["timing"].(map[string]any); ok {
			totalP95 := intFromAny(timing["total_p95_ms"])
			totalP99 := intFromAny(timing["total_p99_ms"])
			queueP95 := intFromAny(timing["queue_wait_p95_ms"])
			timeoutLast := intFromAny(timing["timeout_count_last_minute"])
			return resp.StatusCode, fmt.Sprintf("bridge_timing total_p95=%dms total_p99=%dms queue_wait_p95=%dms timeouts_last_min=%d", totalP95, totalP99, queueP95, timeoutLast), nil
		}
	}
	return resp.StatusCode, "json ok", nil
}

func intFromAny(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case float32:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	default:
		return 0
	}
}

func resolveRuntimeCFMConfigPath() string {
	if b, err := os.ReadFile("/run/cfm/config.path"); err == nil {
		dir := strings.TrimSpace(string(b))
		if dir != "" {
			return filepath.Join(dir, "cfm.conf")
		}
	}
	return "/etc/cfm/cfm.conf"
}

func readSimpleKVConfig(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		i := strings.Index(line, "=")
		if i <= 0 {
			continue
		}
		k := strings.ToUpper(strings.TrimSpace(line[:i]))
		v := strings.TrimSpace(line[i+1:])
		if k == "" {
			continue
		}
		out[k] = v
	}
	return out
}

// ---------------------------------------------------------------------------
// Part A: nft summary (ό,τι έκανες παλιότερα, απλώς μεταφερμένο εδώ)
// ---------------------------------------------------------------------------

type statusRow struct {
	Set      string `json:"set"`
	Action   string `json:"action"`
	Family   string `json:"family"`
	Scope    string `json:"scope"`
	Feed     string `json:"feed"`
	Hosts    int    `json:"hosts"`
	Prefixes int    `json:"prefixes"`
	// Err: the set's elements could not be read (its counts are unknown).
	Err string `json:"error,omitempty"`
}

type statusOut struct {
	TablePresent bool `json:"table_present"`
	RulesPresent bool `json:"rules_present"`
	// ReadError: table inet cfm could not be read; presence and counts are
	// unknown (never reported as "absent" or zero).
	ReadError string `json:"read_error,omitempty"`
	// RulesErr: the table and its sets were read but the rules were not;
	// RulesPresent is then unknown.
	RulesErr string      `json:"rules_error,omitempty"`
	Sets     []statusRow `json:"sets"`
	Totals   struct {
		Allow   struct{ Hosts, Prefixes, Entries int } `json:"allow"`
		Block   struct{ Hosts, Prefixes, Entries int } `json:"block"`
		Overall int                                    `json:"overall"`
	} `json:"totals"`

	Daemon  DaemonInfo  `json:"daemon"`
	Service ServiceInfo `json:"service"`
}

type statusCacheFile struct {
	CreatedAt int64     `json:"created_at"`
	Summary   statusOut `json:"summary"`
}

func statusCachePath() string {
	base := "/run/cfm"
	if st, err := os.Stat(base); err != nil || !st.IsDir() {
		base = os.TempDir()
	}
	return filepath.Join(base, "cfm_status_table_summary.json")
}

func readCachedTableSummary(ttl time.Duration) (statusOut, bool) {
	if ttl <= 0 {
		return statusOut{}, false
	}
	b, err := os.ReadFile(statusCachePath())
	if err != nil {
		return statusOut{}, false
	}
	var c statusCacheFile
	if err := json.Unmarshal(b, &c); err != nil {
		return statusOut{}, false
	}
	if c.CreatedAt <= 0 {
		return statusOut{}, false
	}
	if time.Since(time.Unix(c.CreatedAt, 0)) > ttl {
		return statusOut{}, false
	}
	return c.Summary, true
}

func writeCachedTableSummary(st statusOut) {
	payload, err := json.Marshal(statusCacheFile{CreatedAt: time.Now().Unix(), Summary: st})
	if err != nil {
		return
	}
	_ = os.WriteFile(statusCachePath(), payload, 0o600)
}

// readTableSummary counts the rules and the set entries of table inet cfm.
//
// Two readers, one result. The exec backend's ListTableJSON is `nft -j list
// table`: rules and set elements in one dump. The nftlib backend's is its own
// shape (set names in "set_info", no rules, no elements), and on a host whose
// nft cannot print JSON, or prints a warning on stderr, the exec dump does not
// parse either. Those cases count from the text dump (`nft -t -n list table`,
// never netlink: nftlib cannot read the input chain over netlink) and read each
// set's elements with ListSetElementsRaw. Before this, nftlib nodes printed
// "table present, but no rules found" and zero totals over a full firewall.
//
// A read that fails is reported in ReadError (or a row's Err), never as zero.
func readTableSummary(backend firewall.Backend) statusOut {
	out := statusOut{}
	raw, jerr := backend.ListTableJSON("inet", "cfm")
	if jerr == nil {
		if ok := summaryFromNftJSON(raw, &out); ok {
			finishTableSummary(&out)
			return out
		}
	}
	info := map[string]string{}
	if jerr == nil {
		info = setInfoTypes(raw) // nftlib: the sets it listed over netlink
	}
	names := map[string]string{}
	txt, terr := backend.ListTableTextNoDNS("inet", "cfm")
	switch {
	case terr == nil:
		out.TablePresent = true
		out.RulesPresent = countChainRules(txt) > 0
		names = tableSetTypes(txt)
	case len(info) > 0:
		// nftlib listed the table's sets, so the table is there: only the
		// rule count is unknown (the text dump can time out on a loaded node).
		out.TablePresent = true
		out.RulesErr = oneLine(terr.Error())
	default:
		if jerr != nil && isNoSuchTable(jerr.Error()+" "+terr.Error()+" "+txt) {
			return out // TablePresent=false: nft says the table is not there
		}
		out.ReadError = oneLine(terr.Error())
		if jerr != nil {
			out.ReadError += " (json: " + oneLine(jerr.Error()) + ")"
		}
		return out
	}
	for n, t := range info {
		names[n] = t
	}
	for _, name := range sortedKeys(names) {
		action, family, scope, feed, ok := setinventory.ClassifySet(name)
		if !ok {
			continue
		}
		family = familyForType(names[name], family)
		row := statusRow{Set: name, Action: action, Family: family, Scope: scope, Feed: feed}
		elems, err := backend.ListSetElementsRaw(name)
		if err != nil {
			row.Err = err.Error()
		} else {
			for _, e := range elems {
				countElem(e, &row)
			}
		}
		addRow(&out, row)
	}
	finishTableSummary(&out)
	return out
}

// summaryFromNftJSON fills out from `nft -j list table` output. false when raw
// is not that shape (nftlib's, or unparseable): the caller then reads the text
// dump instead.
func summaryFromNftJSON(raw []byte, out *statusOut) bool {
	var parsed struct {
		Nftables []struct {
			Table *struct {
				Name string `json:"name"`
			} `json:"table,omitempty"`
			Set *struct {
				Name string        `json:"name"`
				Type interface{}   `json:"type"`
				Elem []interface{} `json:"elem"`
			} `json:"set,omitempty"`
			Rule *struct {
				Chain string `json:"chain"`
			} `json:"rule,omitempty"`
		} `json:"nftables"`
	}
	// A Decoder reads the first JSON value and ignores what follows it: the
	// exec backend appends nft's stderr (a warning about a table another tool
	// manages, on a firewalld host) to the JSON on stdout.
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&parsed); err != nil {
		return false
	}
	hasTable := false
	for _, it := range parsed.Nftables {
		if it.Table != nil {
			hasTable = true
		}
	}
	if !hasTable {
		return false
	}
	out.TablePresent = true
	rc := 0
	for _, it := range parsed.Nftables {
		if it.Rule != nil {
			rc++
		}
	}
	out.RulesPresent = rc > 0
	for _, it := range parsed.Nftables {
		if it.Set == nil {
			continue
		}
		set := it.Set
		action, family, scope, feed, ok := setinventory.ClassifySet(set.Name)
		if !ok {
			continue
		}
		typ, _ := set.Type.(string)
		family = familyForType(typ, family)
		row := statusRow{Set: set.Name, Action: action, Family: family, Scope: scope, Feed: feed}
		for _, el := range set.Elem {
			countJSONElem(el, &row)
		}
		addRow(out, row)
	}
	return true
}

// countJSONElem counts one `nft -j` set element: a bare address, a
// {"prefix":…} or {"range":…}, or either wrapped as {"elem":{"val":…}} when
// the element carries a timeout or expiry (it was not counted before).
func countJSONElem(el interface{}, row *statusRow) {
	switch v := el.(type) {
	case string:
		countElem(v, row)
	case map[string]interface{}:
		if inner, ok := v["elem"].(map[string]interface{}); ok {
			countJSONElem(inner["val"], row)
			return
		}
		if _, ok := v["prefix"]; ok {
			row.Prefixes++
			return
		}
		if _, ok := v["range"]; ok {
			row.Prefixes++
		}
	}
}

// countElem counts one element as ListSetElementsRaw prints it: an address is
// a host, a CIDR ("a/n") or a range ("a-b") a prefix.
func countElem(e string, row *statusRow) {
	e = strings.TrimSpace(e)
	if e == "" {
		return
	}
	if strings.ContainsAny(e, "/-") {
		row.Prefixes++
	} else {
		row.Hosts++
	}
}

func familyForType(typ, family string) string {
	switch typ {
	case "ipv4_addr":
		return "v4"
	case "ipv6_addr":
		return "v6"
	}
	return family
}

func addRow(out *statusOut, row statusRow) {
	out.Sets = append(out.Sets, row)
	if row.Action == "ALLOW" {
		out.Totals.Allow.Hosts += row.Hosts
		out.Totals.Allow.Prefixes += row.Prefixes
	} else {
		out.Totals.Block.Hosts += row.Hosts
		out.Totals.Block.Prefixes += row.Prefixes
	}
}

// oneLine folds a multi-line error (nft prints the command and a caret line
// under it) into one line.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// incomplete: some part of the summary could not be read (not cached, so the
// next run reads again).
func (st statusOut) incomplete() bool {
	if st.ReadError != "" || st.RulesErr != "" {
		return true
	}
	for _, r := range st.Sets {
		if r.Err != "" {
			return true
		}
	}
	return false
}

// stripQuoted removes the "…" strings of an nft text line (a comment, a log
// prefix, an interface name), so a brace inside one is not counted.
func stripQuoted(s string) string {
	var b strings.Builder
	in := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if in {
			if c == '\\' {
				i++
			} else if c == '"' {
				in = false
			}
			continue
		}
		if c == '"' {
			in = true
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// isNoSuchTable: nft's answer for a table that does not exist.
func isNoSuchTable(msg string) bool {
	return strings.Contains(msg, "No such file or directory")
}

// countChainRules counts the rules in an `nft list table` text dump: the
// statements directly inside a `chain X {` block, not its type/hook/policy
// line, its comment "…" line, a # comment or a blank line. A rule whose anonymous set wraps over
// several lines is counted once (only lines that START at the chain's own
// depth count). Sets, maps, counters and quotas sit outside chains.
func countChainRules(txt string) int {
	n := 0
	inChain := false
	depth := 0 // brace depth inside the current chain (1 = chain body)
	for _, ln := range strings.Split(txt, "\n") {
		t := strings.TrimSpace(ln)
		if !inChain {
			if strings.HasPrefix(t, "chain ") && strings.HasSuffix(t, "{") {
				inChain = true
				depth = 1
			}
			continue
		}
		startDepth := depth
		bare := stripQuoted(t)
		depth += strings.Count(bare, "{") - strings.Count(bare, "}")
		if depth <= 0 {
			inChain = false
			continue
		}
		if startDepth != 1 || t == "" || strings.HasPrefix(t, "#") || t == "}" {
			continue
		}
		// the chain's own type/hook/policy line and its comment "…" line
		if strings.HasPrefix(t, "type ") || strings.HasPrefix(t, "policy ") || strings.HasPrefix(t, "comment \"") {
			continue
		}
		n++
	}
	return n
}

// tableSetTypes returns every named set in an `nft list table` text dump with
// its key type ("" when the dump does not say).
func tableSetTypes(txt string) map[string]string {
	out := map[string]string{}
	cur := ""
	for _, ln := range strings.Split(txt, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "set ") && strings.HasSuffix(t, "{") {
			f := strings.Fields(t)
			if len(f) >= 3 {
				cur = f[1]
				out[cur] = ""
			}
			continue
		}
		if cur != "" && strings.HasPrefix(t, "type ") {
			out[cur] = strings.TrimSpace(strings.TrimPrefix(t, "type "))
			cur = ""
		}
		if t == "}" {
			cur = ""
		}
	}
	return out
}

// setInfoTypes reads the nftlib backend's ListTableJSON shape ("set_info").
func setInfoTypes(raw []byte) map[string]string {
	var parsed struct {
		SetInfo []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"set_info"`
	}
	out := map[string]string{}
	if json.Unmarshal(raw, &parsed) != nil {
		return out
	}
	for _, s := range parsed.SetInfo {
		if s.Name != "" {
			out[s.Name] = s.Type
		}
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// finishTableSummary computes the totals and sorts the rows.
func finishTableSummary(out *statusOut) {
	out.Totals.Allow.Entries = out.Totals.Allow.Hosts + out.Totals.Allow.Prefixes
	out.Totals.Block.Entries = out.Totals.Block.Hosts + out.Totals.Block.Prefixes
	out.Totals.Overall = out.Totals.Allow.Entries + out.Totals.Block.Entries

	sort.Slice(out.Sets, func(i, j int) bool {
		a, b := out.Sets[i], out.Sets[j]
		ai := 1
		if a.Scope == "manual" {
			ai = 0
		}
		bj := 1
		if b.Scope == "manual" {
			bj = 0
		}
		if ai != bj {
			return ai < bj
		}
		if a.Action != b.Action {
			return a.Action < b.Action
		}
		if a.Family != b.Family {
			return a.Family < b.Family
		}
		if a.Feed != b.Feed {
			return a.Feed < b.Feed
		}
		return a.Set < b.Set
	})
}

func printSummary(st statusOut) {
	if st.ReadError != "" && !st.TablePresent {
		fmt.Println("Firewall: UNKNOWN (could not read table inet cfm: " + st.ReadError + ")")
		return
	}
	if st.TablePresent {
		if st.RulesErr != "" {
			fmt.Println("Firewall: table present, rules could not be read (" + st.RulesErr + ")")
		} else if st.RulesPresent {
			fmt.Println("Firewall: active (table inet cfm present, rules installed)")
		} else {
			fmt.Println("Firewall: table present, but no rules found")
		}
	} else {
		fmt.Println("Firewall: inactive (table inet cfm NOT present)")
		return
	}
	fmt.Printf("Totals: ALLOW=%d (hosts=%d, prefixes=%d)  BLOCK=%d (hosts=%d, prefixes=%d)  Overall=%d\n",
		st.Totals.Allow.Entries, st.Totals.Allow.Hosts, st.Totals.Allow.Prefixes,
		st.Totals.Block.Entries, st.Totals.Block.Hosts, st.Totals.Block.Prefixes,
		st.Totals.Overall,
	)
	unread := 0
	for _, r := range st.Sets {
		if r.Err != "" {
			unread++
		}
	}
	if unread > 0 {
		fmt.Printf("  (%d set(s) could not be read — the totals leave them out)\n", unread)
	}
	fmt.Println("Sets:")
	for _, r := range st.Sets {
		extra := ""
		if r.Feed != "" {
			extra = " [feed: " + r.Feed + "]"
		}
		if r.Err != "" {
			fmt.Printf(" - %-5s %-2s %-6s %-35s READ FAILED: %s%s\n",
				r.Action, r.Family, r.Scope, r.Set, r.Err, extra)
			continue
		}
		fmt.Printf(" - %-5s %-2s %-6s %-35s hosts=%-5d prefixes=%-5d%s\n",
			r.Action, r.Family, r.Scope, r.Set, r.Hosts, r.Prefixes, extra)
	}
}

// ---------------------------------------------------------------------------
// Part B: conntrack + aggregations (χωρίς config)
// ---------------------------------------------------------------------------

type ctEntry struct {
	Proto string
	State string
	Src   string
	Dst   string
	Sport int
	Dport int
}

func readConntrack() ([]ctEntry, error) {
	path := "/proc/net/nf_conntrack"
	if _, err := os.Stat(path); err != nil {
		path = "/proc/net/ip_conntrack"
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []ctEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		ln := sc.Text()
		parts := strings.Fields(ln)
		if len(parts) < 8 {
			continue
		}
		proto := parts[2]
		state := parts[5]
		var src, dst string
		var sport, dport int
		for _, p := range parts {
			if strings.HasPrefix(p, "src=") && src == "" {
				src = strings.TrimPrefix(p, "src=")
			} else if strings.HasPrefix(p, "dst=") && dst == "" {
				dst = strings.TrimPrefix(p, "dst=")
			} else if strings.HasPrefix(p, "sport=") && sport == 0 {
				sport, _ = strconv.Atoi(strings.TrimPrefix(p, "sport="))
			} else if strings.HasPrefix(p, "dport=") && dport == 0 {
				dport, _ = strconv.Atoi(strings.TrimPrefix(p, "dport="))
			}
		}
		if src == "" || dst == "" || dport == 0 {
			continue
		}
		out = append(out, ctEntry{Proto: proto, State: state, Src: src, Dst: dst, Sport: sport, Dport: dport})
	}
	return out, sc.Err()
}

func localIPs() map[string]struct{} {
	m := make(map[string]struct{})
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			switch v := a.(type) {
			case *net.IPNet:
				if v.IP != nil {
					m[v.IP.String()] = struct{}{}
				}
			case *net.IPAddr:
				if v.IP != nil {
					m[v.IP.String()] = struct{}{}
				}
			}
		}
	}
	return m
}

type topKV struct {
	Key   string
	Count int
}

type topHost struct {
	IP    string
	Count int
}

func topNStats(entries []ctEntry, tcpIn map[int]struct{}, locals map[string]struct{}, n int) (total int, byState map[string]int, ports []topKV, hosts []topHost) {
	byState = map[string]int{}
	mp := map[int]int{}
	ipHits := map[string]int{}

	for _, e := range entries {
		total++
		if e.Proto == "tcp" {
			byState[e.State]++
		}
		_, inbound := locals[e.Dst]
		_, isServer := tcpIn[e.Dport]
		if inbound && isServer {
			mp[e.Dport]++
			ipHits[e.Src]++
		}
	}

	for p, c := range mp {
		ports = append(ports, topKV{Key: strconv.Itoa(p), Count: c})
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].Count > ports[j].Count })
	if len(ports) > n {
		ports = ports[:n]
	}

	for ip, c := range ipHits {
		hosts = append(hosts, topHost{IP: ip, Count: c})
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Count > hosts[j].Count })
	if len(hosts) > n {
		hosts = hosts[:n]
	}
	return
}

// ---------------------------------------------------------------------------
// Part C: read TCP_IN from nft (no config)
// ---------------------------------------------------------------------------

func readTCPInPorts(backend firewall.Backend) map[int]struct{} {
	out := make(map[int]struct{})
	raw, err := backend.ListSetJSON("inet", "cfm", "tcp_in_ports")
	if err != nil {
		return out
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return out
	}
	arr, _ := root["nftables"].([]any)
	for _, it := range arr {
		m, _ := it.(map[string]any)
		setObj, ok := m["set"].(map[string]any)
		if !ok {
			continue
		}
		elems, _ := setObj["elem"].([]any)
		if len(elems) == 0 {
			elems, _ = setObj["elements"].([]any)
		}
		for _, e := range elems {
			switch v := e.(type) {
			case float64:
				p := int(v)
				if p > 0 && p <= 65535 {
					out[p] = struct{}{}
				}
			case string:
				if p, err := strconv.Atoi(v); err == nil && p > 0 && p <= 65535 {
					out[p] = struct{}{}
				}
			case map[string]any:
				// Handle {"range":[from,to]}
				if rng, ok := v["range"].([]any); ok && len(rng) == 2 {
					from := toInt(rng[0])
					to := toInt(rng[1])
					addPortRange(out, from, to)
					continue
				}
				// Handle {"interval":{"from":X,"to":Y}} (κάποιες εκδόσεις JSON)
				if iv, ok := v["interval"].(map[string]any); ok {
					from := toInt(iv["from"])
					to := toInt(iv["to"])
					addPortRange(out, from, to)
					continue
				}
			}
		}
	}
	return out
}

// helpers για ranges
func toInt(x any) int {
	switch t := x.(type) {
	case float64:
		return int(t)
	case string:
		i, _ := strconv.Atoi(t)
		return i
	default:
		return 0
	}
}
func addPortRange(out map[int]struct{}, from, to int) {
	if from <= 0 || to <= 0 || to < from {
		return
	}
	// ασφάλεια: αν το range είναι τεράστιο, κόφ’το (status CLI είναι lightweight)
	if to-from > 5000 { // adjust αν θέλεις
		to = from + 5000
	}
	if to > 65535 {
		to = 65535
	}
	for p := from; p <= to; p++ {
		out[p] = struct{}{}
	}
}

// helper to read counters from nft JSON
func readNftCounters(backend firewall.Backend) (map[string]int, error) {
	out := map[string]int{}
	b, err := backend.ListTableJSON("inet", "cfm")
	if err != nil {
		return out, err
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		return out, err
	}
	arr, _ := root["nftables"].([]any)
	for _, it := range arr {
		m, _ := it.(map[string]any)
		c, ok := m["counter"].(map[string]any)
		if !ok {
			continue
		}
		name, _ := c["name"].(string)
		pkts := 0
		if pk, ok := c["packets"].(float64); ok {
			pkts = int(pk)
		}
		if name != "" {
			out[name] = pkts
		}
	}
	return out, nil
}

// countTTLInSet reports how many elements of the named set carry a TTL vs. the
// total element count. Goes through the firewall backend so both the nft and
// nftlib engines use the same code path.
func countTTLInSet(backend firewall.Backend, set string) (withTTL, total int) {
	if backend == nil {
		return 0, 0
	}
	elems, err := backend.ListSetElementsTimed(set)
	if err != nil {
		return 0, 0
	}
	for _, e := range elems {
		if _, ok := ipquery.ParseEntry(e.Elem); !ok { // address, CIDR or "first-last"
			continue
		}
		total++
		if e.Expires > 0 {
			withTTL++
		}
	}
	return
}

//helpers for IP status conntrack

// helpers for IP status conntrack (inbound προς local + μόνο TCP_IN ports)
func stateBreakdownByIP(entries []ctEntry, tcpIn map[int]struct{}, locals map[string]struct{}, ip string) map[string]int {
	m := map[string]int{}
	for _, e := range entries {
		if e.Src != ip {
			continue
		}
		// ίδια λογική με topNStats: inbound προς local & dport ∈ TCP_IN
		if _, inbound := locals[e.Dst]; !inbound {
			continue
		}
		if _, isServer := tcpIn[e.Dport]; !isServer {
			continue
		}
		m[e.State]++
	}
	return m
}

func portBreakdownByIP(entries []ctEntry, tcpIn map[int]struct{}, locals map[string]struct{}, ip string) map[int]int {
	m := map[int]int{}
	for _, e := range entries {
		if e.Src != ip {
			continue
		}
		if _, inbound := locals[e.Dst]; !inbound {
			continue
		}
		if _, isServer := tcpIn[e.Dport]; !isServer {
			continue
		}
		m[e.Dport]++
	}
	return m
}

//////////////CHALLENGE//////////////
// ---------------------------------------------------------------------------
// Challenge printing
// ---------------------------------------------------------------------------

func printChallengeStatus(en *enrich.Enricher) {
	// Edge challenge-engine activity from the journal ([challenge] lines).
	// The legacy DNAT artifacts this section used to probe (prerouting rules,
	// challenge_guard, challenge_v4/v6 sets) are retired — edge-unification
	// Phase 1; only the journal totals remain.
	since, ok := serviceActiveSince()
	if ok {
		ch, sol, topIPs, topASNs := readChallengeJournalStats(since, en)
		if ch == 0 && sol == 0 {
			return
		}
		fmt.Printf("\n---- Challenge ----\n")
		fmt.Printf("Totals since service start (%s): %d challenged / %d solved\n", since, ch, sol)

		if len(topIPs) > 0 {
			fmt.Println("Top 5 IPs challenged:")
			for _, kv := range topIPs {
				fmt.Printf("  %-17s %6d\n", kv.Key, kv.Count)
			}
		}
		if len(topASNs) > 0 {
			fmt.Println("Top 5 ASNs challenged:")
			for _, kv := range topASNs {
				fmt.Printf("  %-28s %6d\n", kv.Key, kv.Count)
			}
		}
	}
}

func serviceActiveSince() (string, bool) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "", false
	}
	if _, err := exec.LookPath("journalctl"); err != nil {
		return "", false
	}
	out, err := exec.Command("systemctl", "show", "-p", "ActiveEnterTimestamp", "cfm.service").CombinedOutput()
	if err != nil {
		return "", false
	}
	s := strings.TrimSpace(string(out))
	s = strings.TrimPrefix(s, "ActiveEnterTimestamp=")
	s = strings.TrimSpace(s)
	if s == "" || s == "n/a" {
		return "", false
	}
	// journalctl likes it as-is (e.g. "Tue 2026-02-17 16:12:03 EET")
	return s, true
}

var (
	reChalIP = regexp.MustCompile(`\bip=([0-9a-fA-F:.]+)\b`)
)

// classifyChallengeLine reads one challenge log line: the client's ip=,
// whether it is an enforced challenge (enforced=challenge, _failed or
// _dryrun; never _suppressed) and whether it is a solve (result=solved).
// Only the lines the counters are about qualify: "[challenge]" followed
// directly by ip= (every solve and enforcement writer starts that way; trap,
// verify_reject and the other keyword lines do not). A Go-quoted value
// (ua="…, next="…, a host="…" that is not a plain token) is skipped whole,
// so text a client chose never counts; a quote that does not close before a
// separator ends the read, and only the first result= counts.
// ok=false for a line that does not qualify.
func classifyChallengeLine(ln string) (ip string, enforced, solved, ok bool) {
	// Split on the ASCII separators the writers use, never on Unicode
	// spaces: a no-break space a client put in a next or Host must stay
	// inside its own token.
	toks := strings.FieldsFunc(ln, func(r rune) bool { return r == ' ' || r == '\t' })
	i := 0
	for i < len(toks) && toks[i] != "[challenge]" {
		i++
	}
	if i+1 >= len(toks) || !strings.HasPrefix(toks[i+1], "ip=") {
		return "", false, false, false
	}
	m := reChalIP.FindStringSubmatch(toks[i+1])
	if len(m) < 2 || m[0] != toks[i+1] {
		return "", false, false, false
	}
	// Walk the rest of the line from the ip token on. A key="…" value (the
	// writers Go-quote every client value that is not a plain token: ua,
	// next, host, method, reason…) is skipped whole, so text inside it is
	// never read as a token; one that does not end in a quote followed by a
	// separator (a stray or unterminated quote) ends the read. Only the
	// first result= counts.
	at := strings.Index(ln, toks[i]+" "+toks[i+1])
	if at < 0 {
		return m[1], false, false, true
	}
	rest := ln[at+len(toks[i])+1+len(toks[i+1]):]
	sawResult := false
	for {
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			break
		}
		tok := rest
		if end := strings.IndexAny(rest, " \t"); end >= 0 {
			tok = rest[:end]
		}
		if eq := strings.Index(tok, `="`); eq > 0 && reLogKey.MatchString(tok[:eq]) {
			q, err := strconv.QuotedPrefix(rest[eq+1:])
			if err != nil {
				break
			}
			after := rest[eq+1+len(q):]
			if after != "" && after[0] != ' ' && after[0] != '\t' {
				break
			}
			rest = after
			continue
		}
		switch {
		case strings.HasPrefix(tok, "result="):
			if !sawResult && tok == "result=solved" {
				solved = true
			}
			sawResult = true
		case strings.HasPrefix(tok, "enforced=challenge") && tok != "enforced=challenge_suppressed":
			enforced = true
		}
		rest = rest[len(tok):]
	}
	return m[1], enforced, solved, true
}

// reLogKey is a key on a challenge line.
var reLogKey = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

func readChallengeJournalStats(since string, en *enrich.Enricher) (challenged, solved int, topIPs, topASNs []HitCount) {
	// Try journald first (if service logs go there)
	lines := journalChallengeLines(since)

	ipCounts := map[string]int{}
	asnCounts := map[string]int{}

	for _, ln := range lines {
		if !strings.Contains(ln, "[challenge]") && !strings.Contains(ln, " [challenge]") {
			continue
		}
		ip, enforced, solvedLine, ok := classifyChallengeLine(ln)
		if !ok {
			continue
		}

		// Count "challenged" only when actually enforced (not suppressed)
		if enforced {
			challenged++
			ipCounts[ip]++

			// ASN bucket (best-effort)
			if en != nil {
				r := en.Lookup(ip)
				if r.ASN != 0 {
					key := fmt.Sprintf("AS%d", r.ASN)
					if r.ASNName != "" {
						key = fmt.Sprintf("AS%d %s", r.ASN, r.ASNName)
					}
					asnCounts[key]++
				}
			}
		}

		if solvedLine {
			solved++
		}
	}

	topIPs = topHitCounts(ipCounts, 5)
	topASNs = topHitCounts(asnCounts, 5)

	// Fallback: if journald is empty, parse file logs (common in your setup)
	if challenged == 0 && solved == 0 {
		fileLines := fileChallengeLinesSince(since)
		if len(fileLines) > 0 {
			ipCounts = map[string]int{}
			asnCounts = map[string]int{}
			for _, ln := range fileLines {
				var ip string
				var enforced, solvedLine, ok bool
				if strings.HasPrefix(ln, "{") {
					ip, enforced, solvedLine, ok = classifyChallengeJSON(ln)
				} else if strings.Contains(ln, "[challenge]") {
					ip, enforced, solvedLine, ok = classifyChallengeLine(ln)
				}
				if !ok {
					continue
				}

				if enforced {
					challenged++
					ipCounts[ip]++
					if en != nil {
						r := en.Lookup(ip)
						if r.ASN != 0 {
							key := fmt.Sprintf("AS%d", r.ASN)
							if r.ASNName != "" {
								key = fmt.Sprintf("AS%d %s", r.ASN, r.ASNName)
							}
							asnCounts[key]++
						}
					}
				}
				if solvedLine {
					solved++
				}
			}
			topIPs = topHitCounts(ipCounts, 5)
			topASNs = topHitCounts(asnCounts, 5)
		}
	}

	return
}

func journalChallengeLines(since string) []string {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return nil
	}
	// -o cat: no syslog prefixes, easier parsing
	cmd := exec.Command("journalctl",
		"-u", "cfm.service",
		"--no-pager",
		"-o", "cat",
		"--since", since,
		"-n", "20000",
	)
	b, err := cmd.CombinedOutput()
	if err != nil || len(b) == 0 {
		return nil
	}
	return strings.Split(string(b), "\n")
}

func fileChallengeLinesSince(since string) []string {
	// Parse since time (best-effort). If we can't parse, we still return last lines.
	var sinceT time.Time
	var haveSince bool
	if t, err := time.ParseInLocation("Mon 2006-01-02 15:04:05 MST", since, time.Local); err == nil {
		sinceT, haveSince = t, true
	}

	paths := []string{
		"/var/log/cfm-service.log",
		challengesLogPath(challengesTextPath, challengesJSONPath),
		"/var/log/cfm.log",
	}

	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		defer f.Close()

		// Read only tail (last ~2MB) to keep it fast
		st, _ := f.Stat()
		if st != nil && st.Size() > 2*1024*1024 {
			_, _ = f.Seek(st.Size()-2*1024*1024, io.SeekStart)
		}
		b, _ := io.ReadAll(f)
		lines := strings.Split(string(b), "\n")

		if haveSince {
			return linesSince(lines, sinceT, time.Local)
		}
		return lines
	}
	return nil
}

// linesSince keeps the lines stamped at or after sinceT. A line starts with
// "YYYY-MM-DD HH:MM:SS", the daemon's LOCAL time (the log package's stamp),
// so it is read in loc: read as UTC, every line of the hours between UTC and
// local time on a node east of UTC counted as "since service start" (an EET
// node's status counted two hours before its restart).
func linesSince(lines []string, sinceT time.Time, loc *time.Location) []string {
	var out []string
	for _, ln := range lines {
		if strings.HasPrefix(ln, "{") {
			// a cfm.challenges.json.log row: its ts is RFC 3339
			var row struct {
				TS string `json:"ts"`
			}
			if json.Unmarshal([]byte(ln), &row) != nil {
				continue
			}
			if t, err := time.Parse(time.RFC3339, row.TS); err == nil && !t.Before(sinceT) {
				out = append(out, ln)
			}
			continue
		}
		if len(ln) < 19 {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02 15:04:05", ln[:19], loc)
		if err != nil || t.Before(sinceT) {
			continue
		}
		out = append(out, ln)
	}
	return out
}

const (
	challengesTextPath = "/var/log/cfm/cfm.challenges.log"
	challengesJSONPath = "/var/log/cfm/cfm.challenges.json.log"
)

// challengesLogPath picks the challenges log to count from: the one being
// written, by the same rule as cfm_log_tail (cfmlog.ChallengesLogPath); the
// text path when neither exists (nothing to read either way).
func challengesLogPath(text, jsonPath string) string {
	if p := cfmlog.ChallengesLogPath(text, jsonPath); p != "" {
		return p
	}
	return text
}

// classifyChallengeJSON is classifyChallengeLine for a cfm.challenges.json.log
// row: a [challenge] line with no sub-tag that opens with no keyword (event
// absent, or the outcome itself, and no words), with its ip; enforced from enforced=
// (challenge, _failed, _dryrun; never _suppressed), solved from
// result=solved. Keys cannot be forged in a row (a repeat keeps the first
// value), so no quote rule is needed.
func classifyChallengeJSON(ln string) (ip string, enforced, solved, ok bool) {
	var row struct {
		Tag      string   `json:"tag"`
		Sub      string   `json:"sub"`
		Event    string   `json:"event"`
		IP       string   `json:"ip"`
		Result   string   `json:"result"`
		Enforced string   `json:"enforced"`
		Words    []string `json:"words"`
		// keyword-keyed lines that carry an ip but are never a solve or a
		// challenge (the text rule wants ip= first; a row has no order)
		Trap      json.RawMessage `json:"trap"`
		ResOrphan json.RawMessage `json:"res_orphan"`
	}
	if json.Unmarshal([]byte(ln), &row) != nil || row.Tag != "challenge" || row.Sub != "" || row.IP == "" {
		return "", false, false, false
	}
	if (row.Event != "" && row.Event != row.Result) || len(row.Words) > 0 || row.Trap != nil || row.ResOrphan != nil {
		return "", false, false, false
	}
	if m := reChalIP.FindStringSubmatch("ip=" + row.IP); len(m) < 2 || m[1] != row.IP {
		return "", false, false, false
	}
	enforced = strings.HasPrefix(row.Enforced, "challenge") && row.Enforced != "challenge_suppressed"
	return row.IP, enforced, row.Result == "solved", true
}

func topHitCounts(m map[string]int, n int) []HitCount {
	if len(m) == 0 {
		return nil
	}
	out := make([]HitCount, 0, len(m))
	for k, v := range m {
		out = append(out, HitCount{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
