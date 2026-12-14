package logging

import (
	"cfm/internal/config"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	logFile            *os.File
	apiLogFile         *os.File
	detectorLogFile    *os.File
	smtpLogFile        *os.File
	challengesLogFile  *os.File
	wafLogFile         *os.File
	mysqlLogFile       *os.File // mysql enforcer
	socketLogFile      *os.File
	once               sync.Once
	cfg                *config.LoggingConfig
	clamLogFile        *os.File
	lsmLogFile         *os.File // cfm-lsm DETECT + lifecycle lines
	clientsLogFile     *os.File // the client ledger (webdetector client_ledger.go), JSON Lines
	abuseShadowLogFile *os.File // entity-abuse shadow signals (Signal C, …; form_abuse and ref_join also feed live decisions)
)

var debugEnabled = os.Getenv("CFM_DEBUG") == "1"

func DebugEnabled() bool { return debugEnabled }

// Init πρέπει να καλεστεί από main με την config
func Init(c *config.LoggingConfig) {
	cfg = c
	once.Do(func() {
		paths := ResolvedPaths(*cfg)
		// κύριο log
		if cfg.File != "" {
			if f, err := os.OpenFile(cfg.File, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
				logFile = f
			} else {
				fmt.Printf("failed to open log file %s: %v\n", cfg.File, err)
			}
		}

		// API log
		apiPath := paths.APIFile
		if apiPath != "" {
			if f, err := os.OpenFile(apiPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
				apiLogFile = f
			} else {
				fmt.Printf("failed to open api log file %s: %v\n", apiPath, err)
			}
		}

		// CLAM log
		clamPath := paths.CLAMFile
		if f, err := os.OpenFile(clamPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
			clamLogFile = f
		} else {
			fmt.Printf("failed to open clam log file %s: %v\n", clamPath, err)
		}

		// LSM log (/var/log/cfm/lsm.log). Honours LSM_LOG_FILE if set
		// in cfm.conf; otherwise defaults to /var/log/cfm/lsm.log so
		// operators get cfm-lsm DETECT + lifecycle lines in a dedicated
		// file rather than mixed into the main cfm.log. Same opening
		// rules as the other per-subsystem sinks: O_APPEND|O_CREATE,
		// failure falls back transparently to logFile (cfm.log) so a
		// permissions hiccup doesn't drop events.
		lsmPath := paths.LSMFile
		if f, err := os.OpenFile(lsmPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
			lsmLogFile = f
		} else {
			fmt.Printf("failed to open lsm log file %s: %v\n", lsmPath, err)
		}

		// SMTP log (cfm.smtp.log). If SMTPFile empty, derive from main log path.
		smtpPath := paths.SMTPFile
		if smtpPath != "" {
			if f, err := os.OpenFile(smtpPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
				smtpLogFile = f
			} else {
				fmt.Printf("failed to open smtp log file %s: %v\n", smtpPath, err)
			}
		}

		// CHALLENGES log
		challengesPath := paths.CHALLENGESFile

		// SOCKET bridge log
		socketPath := paths.SOCKETFile
		if socketPath != "" {
			if f, err := os.OpenFile(socketPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
				socketLogFile = f
			} else {
				fmt.Printf("failed to open socket log file %s: %v\n", socketPath, err)
			}
		}
		challengeJSONMu.Lock()
		challengeJSONPath = challengeJSONPathFor(challengesPath)
		challengeJSONMu.Unlock()
		if challengesPath != "" {
			if f, err := os.OpenFile(challengesPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
				challengesLogFile = f
			} else {
				fmt.Printf("failed to open challenges log file %s: %v\n", challengesPath, err)
			}
		}

		// WAF log
		wafPath := paths.WAFFile
		if f, err := os.OpenFile(wafPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
			wafLogFile = f
		} else {
			fmt.Printf("failed to open waf log file %s: %v\n", wafPath, err)
		}

		// Abuse-shadow log (entity-abuse signals; Signal C, …).
		abuseShadowPath := "/var/log/cfm/cfm.abuse_shadow.log"
		if f, err := os.OpenFile(abuseShadowPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
			abuseShadowLogFile = f
		} else {
			fmt.Printf("failed to open abuse-shadow log file %s: %v\n", abuseShadowPath, err)
		}

		// The client ledger (webdetector client_ledger.go): one JSON line per
		// (vhost, client) visit, rotated by the /var/log/cfm/*.log block.
		clientsPath := "/var/log/cfm/cfm.clients.log"
		if f, err := os.OpenFile(clientsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
			clientsLogFile = f
		} else {
			fmt.Printf("failed to open client ledger log file %s: %v\n", clientsPath, err)
		}

		// MYSQL GOVERNOR log
		mysqlPath := paths.MYSQLFile
		if mysqlPath != "" {
			if f, err := os.OpenFile(mysqlPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
				mysqlLogFile = f
			} else {
				fmt.Printf("failed to open mysql log file %s: %v\n", mysqlPath, err)
			}
		}

		// DETECTOR log
		detectorPath := paths.DETECTORFile
		if detectorPath != "" {
			if f, err := os.OpenFile(detectorPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
				detectorLogFile = f
			} else {
				fmt.Printf("failed to open detector log file %s: %v\n", detectorPath, err)
			}
		}
	})
}

func Logf(format string, args ...interface{}) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("%s %s\n", ts, msg)

	if cfg == nil || cfg.Stdout {
		fmt.Print(line)
	}
	if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

// NEW: ξεχωριστό κανάλι για API logs
func LogfAPI(format string, args ...interface{}) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("%s %s\n", ts, msg)

	if cfg == nil || cfg.APIStdout {
		fmt.Print(line)
	}
	if apiLogFile != nil {
		_, _ = apiLogFile.WriteString(line)
	} else if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

// NEW: ξεχωριστό κανάλι για Detector Logs
func LogfDETECTOR(format string, args ...interface{}) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("%s %s\n", ts, msg)

	if cfg == nil || cfg.DETECTORStdout {
		fmt.Print(line)
	}
	if detectorLogFile != nil {
		_, _ = detectorLogFile.WriteString(line)
	} else if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

// LogfCHALLENGES writes one line to the challenges log: the text file
// (cfm.challenges.log, unless CHALLENGE_TEXT_LOG = 0) and its JSON twin
// (cfm.challenges.json.log, unless CHALLENGE_JSON_LOG = 0), both stamped
// with the same instant.
func LogfCHALLENGES(format string, args ...interface{}) {
	logChallenges(fmt.Sprintf(format, args...), "")
}

// LogCHALLENGESTail writes msg with textTail appended on the text line only:
// the solved line's legacy free-text geo tail, which the JSON leaves out
// (cc / asn / asn_name carry it).
func LogCHALLENGESTail(msg, textTail string) {
	logChallenges(msg, textTail)
}

func logChallenges(msg, textTail string) {
	now := time.Now()
	wroteJSON := false
	if ChallengeJSONEnabled() {
		wroteJSON = ChallengeJSON(ChallengeLineJSON(msg, now))
	}
	// the text log also takes any line the JSON log could not (an open or
	// write failure, no path): the challenges log is never lost whole
	if ChallengeTextEnabled() || !wroteJSON {
		line := fmt.Sprintf("%s %s%s\n", now.Format("2006-01-02 15:04:05"), msg, textTail)
		if cfg == nil || cfg.CHALLENGESStdout {
			fmt.Print(line)
		}
		if challengesLogFile != nil {
			_, _ = challengesLogFile.WriteString(line)
		} else if logFile != nil {
			_, _ = logFile.WriteString(line)
		}
	}
}

// LogfABUSESHADOW writes the entity-abuse shadow lines to
// /var/log/cfm/cfm.abuse_shadow.log (Signal C rate outliers, …). Never stdout —
// it can be chatty during burn-in; falls back to the main log if the dedicated
// file could not be opened.
func LogfABUSESHADOW(format string, args ...interface{}) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	line := fmt.Sprintf("%s %s\n", ts, fmt.Sprintf(format, args...))
	if abuseShadowLogFile != nil {
		_, _ = abuseShadowLogFile.WriteString(line)
	} else if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

// LogfCLIENTS writes one client-ledger line (already JSON, no timestamp
// prefix: the line carries its own "ts") to /var/log/cfm/cfm.clients.log.
// Never stdout, never the main log: without its file the line is dropped
// (it is a corpus, a few thousand lines a minute).
func LogfCLIENTS(format string, args ...interface{}) {
	if clientsLogFile == nil {
		return
	}
	_, _ = clientsLogFile.WriteString(fmt.Sprintf(format, args...) + "\n")
}

// NEW: ξεχωριστό κανάλι για WAF Logs
func LogfWAF(format string, args ...interface{}) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("%s %s\n", ts, msg)

	if cfg == nil || cfg.WAFStdout {
		fmt.Print(line)
	}
	if wafLogFile != nil {
		_, _ = wafLogFile.WriteString(line)
	} else if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

func LogfSMTP(format string, args ...interface{}) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	line := fmt.Sprintf("%s %s\n", ts, fmt.Sprintf(format, args...))
	if smtpLogFile != nil {
		_, _ = smtpLogFile.WriteString(line)
	}
	if cfg == nil || cfg.SMTPStdout {
		fmt.Print(line)
	}
}

// LogfMYSQLGOVERNOR writes governor events to cfm.mysql.log.
func LogfMYSQLGOVERNOR(format string, args ...interface{}) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("%s %s\n", ts, msg)

	if cfg == nil || cfg.MYSQLStdout {
		fmt.Print(line)
	}
	if mysqlLogFile != nil {
		_, _ = mysqlLogFile.WriteString(line)
	} else if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

// CLAM LOGGING
func LogfCLAM(format string, args ...interface{}) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("%s %s\n", ts, msg)

	if cfg == nil || cfg.CLAMStdout {
		fmt.Print(line)
	}
	if clamLogFile != nil {
		_, _ = clamLogFile.WriteString(line)
	} else if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

// LogfLSM writes cfm-lsm DETECT + lifecycle events to the dedicated
// lsm log (default /var/log/cfm/lsm.log; configurable via LSM_LOG_FILE
// in cfm.conf). Falls back to the main cfm.log when the dedicated file
// could not be opened — so a permissions hiccup never drops events.
//
// kmsg emission is independent (see internal/lsm/kmsg.go) so an
// operator who routes /dev/kmsg via rsyslog still gets the same lines.
func LogfLSM(format string, args ...interface{}) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("%s %s\n", ts, msg)

	if cfg == nil || cfg.LSMStdout {
		fmt.Print(line)
	}
	if lsmLogFile != nil {
		_, _ = lsmLogFile.WriteString(line)
	} else if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

func LogfSOCKET(format string, args ...interface{}) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("%s %s\n", ts, msg)

	if cfg == nil || cfg.SOCKETStdout {
		fmt.Print(line)
	}
	if socketLogFile != nil {
		_, _ = socketLogFile.WriteString(line)
	} else if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

// ResolvedPaths returns c with every log path the daemon opens filled in: a
// side log without its own *_LOG_FILE key goes next to the main LOG_FILE with
// ".<kind>" before the extension (cfm.log → cfm.waf.log), and the logs that
// are always written get their fixed default when nothing else names them.
// Init opens exactly these paths; the config-drift check compares with them,
// so an absent WAF_LOG_FILE that lands on the stock path reads "no change".
func ResolvedPaths(c config.LoggingConfig) config.LoggingConfig {
	side := func(explicit, kind string) string {
		if explicit != "" || c.File == "" {
			return explicit
		}
		ext := filepath.Ext(c.File)
		if ext == "" {
			return c.File + "." + kind
		}
		return strings.TrimSuffix(c.File, ext) + "." + kind + ext
	}
	c.APIFile = side(c.APIFile, "api")
	c.CLAMFile = side(c.CLAMFile, "clam")
	if c.CLAMFile == "" {
		c.CLAMFile = "/var/log/cfm/cfm.clam.log"
	}
	if c.LSMFile == "" {
		c.LSMFile = "/var/log/cfm/lsm.log"
	}
	c.SMTPFile = side(c.SMTPFile, "smtp")
	c.CHALLENGESFile = side(c.CHALLENGESFile, "challenges")
	c.SOCKETFile = side(c.SOCKETFile, "socket")
	c.WAFFile = side(c.WAFFile, "waf")
	if c.WAFFile == "" {
		c.WAFFile = "/var/log/cfm/cfm.waf.log"
	}
	c.MYSQLFile = side(c.MYSQLFile, "mysql")
	c.DETECTORFile = side(c.DETECTORFile, "detector")
	return c
}
