package detectors

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"

	core "cfm/internal/detectors/core"
	"cfm/internal/detectors/meta"
	"cfm/internal/detectors/takeover"
	"cfm/internal/logging"
)

const accountTakeoverType = "account_takeover"

// accountTakeoverDefaults is the [account_takeover] section a node runs when
// its detectors.conf has none (every node whose file predates it): ssh and FTP
// logins are watched on any host, cPanel's sessions where cPanel is. It must
// equal the stock configs/detectors.conf section
// (TestAccountTakeoverDefaultsMatchReferenceConfig pins it). Shadow only: the
// detector writes detection_history and notifies, it never blocks.
func accountTakeoverDefaults() KV {
	return KV{
		"ENABLED":            "1",
		"EVERY":              "10s",
		"WINDOW":             "15m",
		"WATCH_SSH":          "1",
		"WATCH_FTP":          "1",
		"WATCH_MAIL":         "1",
		"WATCH_WORDPRESS":    "1",
		"WORDPRESS_HOME":     "GR, CY",
		"LEARN_DAYS":         "14",
		"ACCESS_LOG":         "/usr/local/cpanel/logs/access_log",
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

// applyBuiltinAccountTakeover adds the default section to a config that has no
// account_takeover section. A written section, ENABLED = 0
// included, is left as written.
func applyBuiltinAccountTakeover(secs *Sections) {
	if secs == nil {
		return
	}
	for name := range secs.ByName {
		if typ, _ := SplitTypeInstance(name); typ == accountTakeoverType {
			return
		}
	}
	if secs.ByName == nil {
		secs.ByName = make(map[string]KV)
	}
	if secs.ByType == nil {
		secs.ByType = make(map[string][]string)
	}
	def := accountTakeoverDefaults()
	def[cfmEndpointsSyntheticKey] = "1"
	secs.ByName[accountTakeoverType] = def
	secs.ByType[accountTakeoverType] = []string{accountTakeoverType}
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

// countrySet reads a list of ISO country codes; "none" is an empty set. What
// is no code is logged and skipped.
func countrySet(section, v string) map[string]bool {
	out := map[string]bool{}
	for _, c := range strings.FieldsFunc(strings.ToUpper(v), func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		switch {
		case len(c) == 2 && c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z':
			out[c] = true
		case c != "NONE":
			logging.Logf("[detectors] %s: WORDPRESS_HOME entry %q is no two-letter country code; skipped", section, c)
		}
	}
	return out
}

// optionalLog reads a log path that "none" (or "off") turns off; an empty
// value is the default, as for every string key.
func optionalLog(kv KV, key, def string) string {
	v := kvStrClean(kv, key, def)
	if strings.EqualFold(v, "none") || strings.EqualFold(v, "off") {
		return ""
	}
	return v
}

func init() {
	def := accountTakeoverDefaults()
	meta.Register(meta.DetectorMeta{
		TypeKey:          accountTakeoverType,
		Title:            "Account takeover (shadow)",
		Description:      "A login from a country it was never used from, and what a thief does next: a cPanel session with a PHP upload, a mailbox password change, a new mailbox, FTP account, SSH key or cron job, or a terminal; an ssh password or a key never seen on that login; an executable file over FTP; a WordPress login followed by a plugin upload or a WPCode snippet. Alerts and detection_history only; never blocks.",
		DefaultsTemplate: map[string]string(def),
	})
	Register(accountTakeoverType, func(section string, kv KV, global KV) (core.PeriodicDetector, error) {
		if section != accountTakeoverType {
			// one login feed, one store: two would each see half of it
			return nil, fmt.Errorf("only one [%s] section can run; [%s] is not started", accountTakeoverType, section)
		}
		cfg := takeover.DetectorConfig{
			Every:        kvDur(kv, "EVERY", 10*time.Second),
			AccessLog:    optionalLog(kv, "ACCESS_LOG", def["ACCESS_LOG"]),
			SessionLog:   optionalLog(kv, "SESSION_LOG", def["SESSION_LOG"]),
			BodyFactsLog: optionalLog(kv, "BODY_FACTS_LOG", def["BODY_FACTS_LOG"]),
			ArchiveDir:   optionalLog(kv, "ARCHIVE_DIR", def["ARCHIVE_DIR"]),
			Engine: takeover.Config{
				Window:           kvDur(kv, "WINDOW", 15*time.Minute),
				HistoryDays:      kvInt(kv, "HISTORY_DAYS", 365),
				MinHistoryDays:   kvInt(kv, "MIN_HISTORY_DAYS", 3),
				ASNMinDays:       kvInt(kv, "ASN_MIN_DAYS", 14),
				SkipRootTransfer: kvBool(kv, "SKIP_ROOT_TRANSFER", true),
				LearnDays:        kvInt(kv, "LEARN_DAYS", 14),
				SSH:              kvBool(kv, "WATCH_SSH", true),
				FTP:              kvBool(kv, "WATCH_FTP", true),
				Mail:             kvBool(kv, "WATCH_MAIL", true),
				WordPress:        kvBool(kv, "WATCH_WORDPRESS", true),
				WPHome:           countrySet(section, kvStrClean(kv, "WORDPRESS_HOME", def["WORDPRESS_HOME"])),
				AllowNets:        parseNets(section, csvKV(kv, "ALLOW_NETS")),
			},
		}
		d := takeover.New(cfg)
		d.SetName(section)
		logging.Logf("[detectors] start %s (shadow: alerts only; every=%s window=%s history=%dd min=%dd asn_min=%dd learn=%dd ssh=%t ftp=%t mail=%t wordpress=%t allow_nets=%d skip_root_transfer=%t cpanel_log=%s)",
			section, cfg.Every, cfg.Engine.Window, cfg.Engine.HistoryDays, cfg.Engine.MinHistoryDays, cfg.Engine.ASNMinDays, cfg.Engine.LearnDays,
			cfg.Engine.SSH, cfg.Engine.FTP, cfg.Engine.Mail, cfg.Engine.WordPress, len(cfg.Engine.AllowNets), cfg.Engine.SkipRootTransfer, cfg.AccessLog)
		return d, nil
	})
}
