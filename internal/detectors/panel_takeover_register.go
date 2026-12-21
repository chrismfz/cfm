package detectors

import (
	"net/netip"
	"os"
	"strings"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/detectors/meta"
	"cfm/internal/detectors/paneltakeover"
	"cfm/internal/logging"
)

const panelTakeoverType = "panel_takeover"

// panelTakeoverAccessLog is cPanel's access_log, the detector's one required
// source; a node without it is no cPanel node and gets no built-in section.
const panelTakeoverAccessLog = "/usr/local/cpanel/logs/access_log"

// cpanelAccessLogPresent reports a cPanel node (a var so tests decide).
var cpanelAccessLogPresent = func() bool {
	_, err := os.Stat(panelTakeoverAccessLog)
	return err == nil
}

// panelTakeoverDefaults is the [panel_takeover] section a cPanel node runs
// when its detectors.conf has none (every node whose file predates it). It
// must equal the stock configs/detectors.conf section
// (TestPanelTakeoverDefaultsMatchReferenceConfig pins it). Shadow only: the
// detector writes detection_history and notifies, it never blocks.
func panelTakeoverDefaults() KV {
	return KV{
		"ENABLED":            "1",
		"EVERY":              "10s",
		"WINDOW":             "15m",
		"ACCESS_LOG":         panelTakeoverAccessLog,
		"SESSION_LOG":        "/usr/local/cpanel/logs/session_log",
		"BODY_FACTS_LOG":     "/var/log/cfm-edge/body_facts.log",
		"ARCHIVE_DIR":        "/usr/local/cpanel/logs/archive",
		"HISTORY_DAYS":       "365",
		"MIN_HISTORY_DAYS":   "3",
		"ASN_MIN_DAYS":       "14",
		"SKIP_ROOT_TRANSFER": "1",
		"ALLOW_NETS":         "",
	}
}

// applyBuiltinPanelTakeover adds the default section on a cPanel node whose
// config has no panel_takeover section. A written section, ENABLED = 0
// included, is left as written.
func applyBuiltinPanelTakeover(secs *Sections) {
	if secs == nil {
		return
	}
	for name := range secs.ByName {
		if typ, _ := SplitTypeInstance(name); typ == panelTakeoverType {
			return
		}
	}
	if !cpanelAccessLogPresent() {
		return
	}
	if secs.ByName == nil {
		secs.ByName = make(map[string]KV)
	}
	if secs.ByType == nil {
		secs.ByType = make(map[string][]string)
	}
	def := panelTakeoverDefaults()
	def[cfmEndpointsSyntheticKey] = "1"
	secs.ByName[panelTakeoverType] = def
	secs.ByType[panelTakeoverType] = []string{panelTakeoverType}
}

// parseNets reads addresses and CIDRs (an address is its own /32 or /128);
// what does not parse is logged and skipped.
func parseNets(section string, list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		logging.Logf("[detectors] %s: ALLOW_NETS entry %q is no address or CIDR; skipped", section, s)
	}
	return out
}

func init() {
	def := panelTakeoverDefaults()
	meta.Register(meta.DetectorMeta{
		TypeKey:          panelTakeoverType,
		Title:            "cPanel account takeover (shadow)",
		Description:      "A cPanel session from a country (or network) the account has not used, followed within minutes by risky actions (a PHP upload, a mailbox password change, a new mailbox, FTP account, SSH key or cron job). Alerts and detection_history only; never blocks.",
		DefaultsTemplate: map[string]string(def),
	})
	Register(panelTakeoverType, func(section string, kv KV, global KV) (core.PeriodicDetector, error) {
		cfg := paneltakeover.DetectorConfig{
			Every:        kvDur(kv, "EVERY", 10*time.Second),
			AccessLog:    kvStrClean(kv, "ACCESS_LOG", panelTakeoverAccessLog),
			SessionLog:   kvStrClean(kv, "SESSION_LOG", def["SESSION_LOG"]),
			BodyFactsLog: kvStrClean(kv, "BODY_FACTS_LOG", def["BODY_FACTS_LOG"]),
			ArchiveDir:   kvStrClean(kv, "ARCHIVE_DIR", def["ARCHIVE_DIR"]),
			Engine: paneltakeover.Config{
				Window:           kvDur(kv, "WINDOW", 15*time.Minute),
				HistoryDays:      kvInt(kv, "HISTORY_DAYS", 365),
				MinHistoryDays:   kvInt(kv, "MIN_HISTORY_DAYS", 3),
				ASNMinDays:       kvInt(kv, "ASN_MIN_DAYS", 14),
				SkipRootTransfer: kvBool(kv, "SKIP_ROOT_TRANSFER", true),
				AllowNets:        parseNets(section, csvKV(kv, "ALLOW_NETS")),
			},
		}
		d := paneltakeover.New(cfg)
		d.SetName(section)
		noteResolvedSource(section, resolvedSource{Kind: srcKindFile, Target: cfg.AccessLog})
		logging.Logf("[detectors] start %s (shadow: alerts only; every=%s window=%s history=%dd min=%dd asn_min=%dd allow_nets=%d skip_root_transfer=%t log=%s)",
			section, cfg.Every, cfg.Engine.Window, cfg.Engine.HistoryDays, cfg.Engine.MinHistoryDays, cfg.Engine.ASNMinDays,
			len(cfg.Engine.AllowNets), cfg.Engine.SkipRootTransfer, cfg.AccessLog)
		return d, nil
	})
}
