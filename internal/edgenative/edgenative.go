// Package edgenative is the daemon's side of cfm-edge's native module: its
// fingerprints of the ClientHello (cfm-edge NATIVE-FP.md) and its country and
// ASN table (cfm-edge NATIVE-GEO.md): the drop-in that turns it on, in shadow
// (phase G2) or deciding (G3), what the edge says of it
// (/cfm-admin/native-stats, cfm_native.lua), and how often its ASN is the
// daemon's own.
package edgenative

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// GeoDropIn is what cfm-edge.conf includes as /etc/cfm-edge/cfm-geo.con[f]
// (a glob: absent = off).
const GeoDropIn = "/etc/cfm-edge/cfm-geo.conf"

// GeoDirective is the directive it holds.
const GeoDirective = "cfm_geo_table"

// GeoSymbol is what a cfm-edge with the directive exports. The directive came
// one build earlier; CFM needs both.
const GeoSymbol = "cfm_native_status_v1"

// Tables is the native module's own account of a file of the daemon's (the edge
// tables, the Site Cache's policies), in the worker that was asked.
type Tables struct {
	State  string `json:"state"` // on, off, failed
	Loaded *struct {
		Seq     uint64 `json:"seq"`
		Written int64  `json:"written"`
		At      int64  `json:"at"`    // when that worker read it
		Spare   bool   `json:"spare"` // from edgetables.SparePath
		// Trial (the Site Cache's only): sites whose pages are on trial; nil: a cfm-edge that knows of none.
		Trial *int `json:"trial"`
		// Viewed (the same): sites that ignore WooCommerce's "recently viewed" cookie; nil: as above.
		Viewed *int `json:"viewed"`
	} `json:"loaded"`
	Trouble *string `json:"trouble"` // why the file on disk is not loaded
	// HideConsent (the Site Cache's only): the configuration has cfm_cache_hide_consent on; nil: not reported.
	HideConsent *bool `json:"hide_consent"`
}

// TablesSeen counts cfm-edge's answers by list since the edge's start
// (cfm_tables.lua). Native: this cfm-edge has the functions (nil: a Lua from
// before 2026-12-29).
type TablesSeen struct {
	Native   *bool       `json:"native"`
	Since    int64       `json:"since"`
	NoneAt   int64       `json:"none_at"` // the last time cfm-edge had no such list
	Ban      TablesCount `json:"ban"`
	Revoked  TablesCount `json:"revoked"`
	Lockdown TablesCount `json:"lockdown"`
	Deny     TablesCount `json:"deny"`
	FP       TablesCount `json:"fp"` // the fingerprint policies
	UA       TablesCount `json:"ua"` // the user-agent emergency rules
	// Addr: this cfm-edge also answers for the clients left alone and the trusted proxies.
	Addr     bool        `json:"addr"`
	Throttle TablesCount `json:"throttle"` // Yes: a request refused; None: one it did not count
}

// TablesCount: Yes, an entry applied; None, cfm-edge had no such list; Unsure, a
// deny needs a country or an ASN that was not known.
type TablesCount struct {
	Yes    int64 `json:"yes"`
	None   int64 `json:"none"`
	Unsure int64 `json:"unsure"`
	NoneAt int64 `json:"none_at"` // the last None; 0: none, or an older Lua
}

// WAFSettings: Own, how many of the node's own it goes by; Refused, the names of those that it does not know.
type WAFSettings struct {
	Enabled bool  `json:"enabled"`
	Own     int   `json:"own"`
	Refused Names `json:"refused"`
}

// Names is a list that may be empty. The edge's Lua reads cfm-edge's status and writes it anew, and there an empty list is {}: without this one
// such list makes the whole of Stats unreadable, and every check that asks the edge says "unknown" (all nodes, 2027-01-02).
type Names []string

// UnmarshalJSON reads a list, or {} for none.
func (n *Names) UnmarshalJSON(b []byte) error {
	if string(bytes.TrimSpace(b)) == "{}" {
		*n = nil
		return nil
	}
	return json.Unmarshal(b, (*[]string)(n))
}

// GeoOn reports whether conf holds the directive outside a comment.
func GeoOn(conf []byte) bool {
	for l := range strings.Lines(string(conf)) {
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = l[:i]
		}
		for stmt := range strings.SplitSeq(l, ";") {
			if f := strings.Fields(stmt); len(f) > 0 && f[0] == GeoDirective {
				return true
			}
		}
	}
	return false
}

// GeoNativeVar is the variable that says the table decides: a constant of the
// drop-in, read by cfm_native.lua. nginx alone reads it nowhere, so a CFM
// older than phase G3 runs the same drop-in as the shadow's.
const GeoNativeVar = "$cfm_geo_native"

// GeoNativeLine is what makes the table decide, next to the directive.
const GeoNativeLine = "map 1 " + GeoNativeVar + " { default on; }"

var geoNativeRe = regexp.MustCompile(`(?s)\bmap\s+\S+\s+` + regexp.QuoteMeta(GeoNativeVar) + `\s*\{\s*default\s+"?on"?\s*;\s*\}`)

// GeoNative reports whether conf makes the table decide (GeoNativeLine,
// outside a comment).
func GeoNative(conf []byte) bool { return geoNativeRe.MatchString(uncommented(conf)) }

func uncommented(conf []byte) string {
	var b strings.Builder
	for l := range strings.Lines(string(conf)) {
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = l[:i] + "\n"
		}
		b.WriteString(l)
	}
	return b.String()
}

// Counts is one family's comparisons. Agree has AgreeNone in it: both sides
// said "no record". OtherVersion: the two databases are not of one build, or
// it is not known. NotReported: the edge's table said nothing.
type Counts struct {
	Agree        int64 `json:"agree"`
	AgreeNone    int64 `json:"agree_none"`
	Differ       int64 `json:"differ"`
	OtherVersion int64 `json:"other_version"`
	NotReported  int64 `json:"not_reported"`
	Failed       int64 `json:"lua_failed"` // CFM's own lookup failed (the name is from the Lua's days)
}

// Compared is a field's comparisons since Since (Unix time, 0: none yet).
type Compared struct {
	Since int64  `json:"since"`
	V4    Counts `json:"v4"`
	V6    Counts `json:"v6"`
	// Unsure is how many in a row, from UnsureSince to UnsureLast, could not be compared
	// (another version, not looked up): the counts above are old then. The ASN's
	// only. An address the edge did not report is not among them.
	Unsure      int64 `json:"unsure,omitempty"`
	UnsureSince int64 `json:"unsure_since,omitempty"`
	UnsureLast  int64 `json:"unsure_last,omitempty"`
}

// Differ is how many answers of the two families differed.
func (c Compared) Differ() int64 { return c.V4.Differ + c.V6.Differ }

type counters struct{ agree, none, differ, other, silent, failed atomic.Int64 }

func (c *counters) read() Counts {
	return Counts{c.agree.Load(), c.none.Load(), c.differ.Load(), c.other.Load(), c.silent.Load(), c.failed.Load()}
}

// ASNShadow compares the ASN the edge sends with a decision (asn=, asnb=)
// with the daemon's own.
type ASNShadow struct {
	since  atomic.Int64
	v4, v6 counters
	said   atomic.Int64

	unsure, unsureSince, unsureLast atomic.Int64
}

// notCompared counts one more in a row that could not be compared.
func (s *ASNShadow) notCompared(now int64) {
	if s.unsure.Add(1) == 1 {
		s.unsureSince.Store(now)
	}
	s.unsureLast.Store(now)
}

// ASN is the daemon's, one for its life: a config reload builds a new bridge
// and must not start it anew.
var ASN ASNShadow

// See counts one decision: asn and asnb as the edge sent them. An edge that
// sends no asnb is off or an older one, and is not counted. own reads the
// daemon's ASN and its database's build. It returns what differs, at most
// once in 30 s, for a log line on the node.
func (s *ASNShadow) See(ip, asn, asnb string, own func(string) (uint, string, uint64)) (differs string) {
	if asnb == "" || own == nil {
		return ""
	}
	now := time.Now().Unix()
	s.since.CompareAndSwap(0, now)
	c := &s.v4
	if strings.IndexByte(ip, ':') >= 0 {
		c = &s.v6
	}
	if asn == "" {
		c.silent.Add(1)
		return ""
	}
	native, err := strconv.ParseUint(asn, 10, 32)
	build, berr := strconv.ParseUint(asnb, 10, 64)
	if err != nil || berr != nil {
		c.silent.Add(1)
		return ""
	}
	mine, _, myBuild := own(ip)
	switch {
	case myBuild == 0:
		c.failed.Add(1)
		s.notCompared(now)
	case build != myBuild:
		c.other.Add(1)
		s.notCompared(now)
	case uint64(mine) == native:
		c.agree.Add(1)
		s.unsure.Store(0)
		if native == 0 {
			c.none.Add(1)
		}
	default:
		c.differ.Add(1)
		s.unsure.Store(0)
		if last := s.said.Load(); now-last >= 30 && s.said.CompareAndSwap(last, now) {
			return fmt.Sprintf("daemon=%d native=%d build=%d", mine, native, build)
		}
	}
	return ""
}

// Read is the comparisons so far.
func (s *ASNShadow) Read() Compared {
	r := Compared{Since: s.since.Load(), V4: s.v4.read(), V6: s.v6.read(), Unsure: s.unsure.Load()}
	if r.Unsure > 0 {
		r.UnsureSince, r.UnsureLast = s.unsureSince.Load(), s.unsureLast.Load()
	}
	return r
}

// DB is one database behind the edge's table.
type DB struct {
	From  string `json:"from"`
	Build int64  `json:"build"`
}

// Geo is the native module's own account of the table
// (cfm_native_status_v1; cfm-edge modules/ngx_cfm/README.md).
type Geo struct {
	State  string `json:"state"`
	Path   string `json:"path,omitempty"`
	Zone   int64  `json:"zone_bytes,omitempty"`
	Used   int64  `json:"used_bytes,omitempty"`
	Reader bool   `json:"reader_slot"`
	Table  *struct {
		Gen      int64 `json:"gen"`
		Bytes    int64 `json:"bytes"`
		LoadedAt int64 `json:"loaded_at"`
		Ms       int64 `json:"ms"`
		Country  DB    `json:"country"`
		ASN      DB    `json:"asn"`
	} `json:"table"`
	Trouble *struct {
		At      int64  `json:"at"`
		Refused bool   `json:"refused"`
		Now     bool   `json:"now"`
		Why     string `json:"why"`
	} `json:"trouble"`
}

// Decides is who answers the country in the worker that was asked: By is
// "native", or "daemon" where the table does not decide ("lua" from the older
// Lua, which had a lookup of its own). Since the edge's start: the native
// answers (counted by 16) and the times the table said nothing, the last at
// NoneAt (Unix time).
type Decides struct {
	By     string `json:"by"`
	Native int64  `json:"native"`
	None   int64  `json:"none"`
	NoneAt int64  `json:"none_at"`
}

// FP counts the TLS connections with cfm-edge's own ClientHello fingerprints and
// without, since the edge's start, by their first request (its
// cfm_log). Panel: the panel ports. Q: qtp, over HTTP/3 only. Run: how many had none since the last
// one seen.
type FP struct {
	Since     int64 `json:"since"`
	Seen      int64 `json:"seen"`
	None      int64 `json:"none"`
	Panel     int64 `json:"panel"`
	PanelNone int64 `json:"panel_none"`
	QSeen     int64 `json:"q_seen"`
	QNone     int64 `json:"q_none"`

	NoneRun      int64 `json:"none_run"`
	PanelNoneRun int64 `json:"panel_none_run"`
	QNoneRun     int64 `json:"q_none_run"`

	// Tuple is nil when this cfm-edge builds no `tls_fp` tuple, or its Lua counts none.
	Tuple *Tuple `json:"tuple"`
}

// Tuple counts the TLS requests that needed the edge's `tls_fp` tuple
// ($cfm_tls_tuple) and had it, or not (cfm_native.lua tuple_count), never behind a
// trusted proxy. Seen and PanelSeen are counted by 16 per worker. NoneAt: the last
// time there was none. Seen is nil from the Lua before it, whose `tuple` compared
// two.
type Tuple struct {
	Seen      *int64 `json:"seen"`
	None      int64  `json:"none"`
	NoneAt    int64  `json:"none_at"`
	PanelSeen int64  `json:"panel_seen"`
	PanelNone int64  `json:"panel_none"`
}

// Stats is /cfm-admin/native-stats. Native is nil when the running cfm-edge
// does not report (NotReported says why).
type Stats struct {
	Native *struct {
		V   int  `json:"v"`
		Geo *Geo `json:"geo"`
		FP  *struct {
			State string `json:"state"` // on, off, failed
			Tuple bool   `json:"tuple"` // it has $cfm_tls_tuple
		} `json:"fp"` // nil: a cfm-edge without them
		Clear *struct {
			Guard bool `json:"guard"` // cfm_clear_guard is on
		} `json:"clear"` // nil: a cfm-edge without it
		Tables *Tables `json:"tables"` // nil: a cfm-edge without them
		Cache  *Tables `json:"cache"`  // the Site Cache's policies; nil: a cfm-edge without them
		// Answers is what cfm-edge did with the answers of the sites with the page cache on; nil: a cfm-edge without it.
		Answers *CacheAnswers `json:"answers"`
		// WAFExcludes is the list of the WAF's excludes; nil: a cfm-edge without them.
		WAFExcludes *Excludes `json:"waf_excludes"`
		Log         *Log      `json:"log"` // nil: a cfm-edge without it
		// Uploads counts what was not handed over for its scan; nil: a cfm-edge that does not say.
		Uploads *Uploads `json:"uploads"`
		Flow    *Flow    `json:"flow"` // nil: a cfm-edge without it
		// Node is the daemon's file of switches (edge-node.policy); nil: a cfm-edge without it.
		Node *Tables `json:"node"`
		// WAFSettings is what the edge goes by of what the node sets for its WAF; nil: a cfm-edge without it, or the daemon's file does not say.
		WAFSettings *WAFSettings `json:"waf_settings"`
		Ask         *Ask         `json:"ask"`  // nil: a cfm-edge without it
		Post        *Post        `json:"post"` // nil: a cfm-edge without it
		// HTTP3 is the list of the sites that offer HTTP/3; nil: a cfm-edge without it.
		HTTP3 *HTTP3 `json:"http3"`
	} `json:"native"`
	NotReported string      `json:"not_reported"`
	Decides     *Decides    `json:"geo_decides"`
	FP          *FP         `json:"fp_seen"`
	Clearance   *Clearance  `json:"clearance"`   // nil: an older Lua
	TablesSeen  *TablesSeen `json:"tables_seen"` // nil: off, or an older Lua
	CacheSeen   *CacheSeen  `json:"cache_seen"`  // nil: an older Lua

	ExcludesSeen *ExcludesSeen `json:"excludes_seen"` // nil: an older Lua or cfm-edge
}

// Excludes is cfm-edge's list of the WAF's excludes (cfm-edge NATIVE-WAF-EXCLUDES.md), in the worker that answered.
type Excludes struct {
	State  string `json:"state"` // on, off, failed
	Loaded *struct {
		Seq     uint64 `json:"seq"`
		Written int64  `json:"written"`
		At      int64  `json:"at"`
		Spare   bool   `json:"spare"`
		All     int    `json:"all"`
		// Critical: the whole WAF but for the kept families.
		Critical int `json:"critical"`
		Rules    int `json:"rules"`
		// Modes: entries whose rules do another thing there (0 from a cfm-edge before engine 24).
		Modes int `json:"modes"`
		// LeftOut: entries this cfm-edge cannot read; the rules run there.
		LeftOut int `json:"left_out"`
	} `json:"loaded"`
	Trouble *string `json:"trouble"` // why the last file was not taken
	Panics  int64   `json:"panics"`
}

// HTTP3 is cfm-edge's list of the sites that offer HTTP/3 (cfm_http3), in the worker that answered.
type HTTP3 struct {
	State  string `json:"state"`   // on, off, failed
	AltSvc bool   `json:"alt_svc"` // the config has cfm_alt_svc on somewhere
	Loaded *struct {
		Seq     uint64 `json:"seq"`
		Written int64  `json:"written"`
		At      int64  `json:"at"`
		Spare   bool   `json:"spare"`
		Hosts   int    `json:"hosts"`
		Wild    int    `json:"wild"`     // "*.example.com"
		LeftOut int    `json:"left_out"` // lines this cfm-edge cannot read
	} `json:"loaded"`
	Trouble *string `json:"trouble"` // why the last file was not taken
}

// ExcludesSeen is what the edge's Lua was told of its requests (cfm_waf_excluded.lua), since the edge's start. Neither:
// nothing was excluded.
type ExcludesSeen struct {
	By       string `json:"by"` // "native": cfm-edge decides; "": a Lua from before 2026-12-31, by a list of its own
	Neither  int64  `json:"neither"`
	All      int64  `json:"all"`
	Critical int64  `json:"critical"`
	Rules    int64  `json:"rules"`
	None     int64  `json:"none"` // cfm-edge said nothing: every rule ran
	NoneAt   int64  `json:"none_at"`
	Failed   int64  `json:"failed"` // asking it raised: every rule ran
}

// Flow is what cfm-edge does with a request by itself (its NATIVE-FLOW.md), counted since the edge's start.
type Flow struct {
	Static      bool  `json:"static"` // cfm_flow static: the static files' location
	Refused     int64 `json:"refused"`
	WouldRefuse int64 `json:"would_refuse"`
	Failed      int64 `json:"failed"` // cfm.lua had the request instead

	// The first steps of cfm.lua (cfm_flow front), where cfm-edge takes them.
	Front       bool  `json:"front"`
	Passed      int64 `json:"passed"`  // to the site unchecked: the bypass list, the node's own, /.well-known/
	WentOn      int64 `json:"went_on"` // to cfm.lua's later steps
	Bans        int64 `json:"bans"`    // refused by an edge ban
	WouldBan    int64 `json:"would_ban"`
	UA          int64 `json:"ua"`   // refused by a user agent's rule
	FP          int64 `json:"fp"`   // refused by a fingerprint's policy
	None        int64 `json:"none"` // it was asked about a list or a counter it does not have, and let the request go on
	NoneAt      int64 `json:"none_at"`
	FrontFailed int64 `json:"front_failed"` // cfm.lua had the request instead
	Left        int64 `json:"left"`         // to cfm.lua whole
	// Where cfm.lua takes them and cfm-edge's answer is compared.
	Same   int64 `json:"same"`
	Differ int64 `json:"differ"`

	// The rest of the way (cfm_middle; step 5.3): where cfm.lua sent a request next to where cfm-edge would have.
	Middle       bool  `json:"middle"`
	MiddleSame   int64 `json:"middle_same"`
	MiddleDiffer int64 `json:"middle_differ"` // another end
	MiddleAt     int64 `json:"middle_at"`     // when there was last one of MiddleDiffer or MiddleShort
	MiddleFact   int64 `json:"middle_fact"`   // what cfm-edge found out itself (the cookie, its being taken back, an armed deny) is not what cfm.lua found
	// GETs that were cfm-edge's from the first step to the last (step 5.4), where the host has it on; GetFailed passed, with an alarm, but for GetFailedRefused.
	GetSite          int64 `json:"get_site"`
	GetPage          int64 `json:"get_page"` // of those, from the page cache or to be stored in it
	GetChallenge     int64 `json:"get_challenge"`
	GetRefused       int64 `json:"get_refused"`
	GetFailed        int64 `json:"get_failed"`
	GetFailedAt      int64 `json:"get_failed_at"`
	GetFailedRefused int64 `json:"get_failed_refused"`
	// Hits of the WAF (step 5.5): done by cfm-edge where the host is `all`; the daemon to be told of them, or not, for it had heard of that client lately; what of
	// that did not get there (no connection, no answer to a challenge's mark in time). Those that cfm.lua did, next to what cfm-edge would have told and done: the same, or something else.
	HitDone     int64 `json:"hit_done"`
	HitTold     int64 `json:"hit_told"`
	HitQuiet    int64 `json:"hit_quiet"`
	HitUntold   int64 `json:"hit_untold"`
	HitUntoldAt int64 `json:"hit_untold_at"`
	HitSame     int64 `json:"hit_same"`
	HitDiffer   int64 `json:"hit_differ"`
	HitDifferAt int64 `json:"hit_differ_at"`
	HitLost     int64 `json:"hit_lost"` // windows given up before their end, for want of room: that client is told of once more

	// Requests with a body (step 5.6), done by cfm-edge where the host is `whole`: whose body it read; POSTs that it kept for after the challenge, and that came back. Those that
	// cfm.lua did, next to what cfm-edge would have read, asked its WAF engine and handed over for a scan: the same, or something else. And the uploads whose visitor waited for
	// ClamAV: all, those refused, and those that passed without an answer.
	BodyRead     int64 `json:"body_read"`
	BodyKept     int64 `json:"body_kept"`
	BodyBack     int64 `json:"body_back"`
	BodySame     int64 `json:"body_same"`
	BodyDiffer   int64 `json:"body_differ"`
	BodyDifferAt int64 `json:"body_differ_at"`
	ScanAsked    int64 `json:"scan_asked"`
	ScanFound    int64 `json:"scan_found"`
	ScanNone     int64 `json:"scan_none"`
	ScanNoneAt   int64 `json:"scan_none_at"`
	// What went wrong, and when last: a challenged form that could not be kept and is lost; one that came back and passed without all that the WAF says of it; a request
	// that passed without the daemon's word, for it could not be asked.
	BodyLost    int64 `json:"body_lost"`
	BackUnread  int64 `json:"back_unread"`
	Unasked     int64 `json:"unasked"`
	GoneWrongAt int64 `json:"gone_wrong_at"`

	Lacked   int64 `json:"lacked"` // left to cfm.lua because cfm-edge did not have something, and when last
	LackedAt int64 `json:"lacked_at"`
	// Why the others there were cfm.lua's: what they are, and what cfm-edge does not have.
	LeftBody     int64 `json:"left_body"`
	LeftForm     int64 `json:"left_form"`
	LeftPages    int64 `json:"left_pages"`
	LeftPanel    int64 `json:"left_panel"`
	LeftTest     int64 `json:"left_test"`
	LeftRevoked  int64 `json:"left_revoked"`
	LeftDeny     int64 `json:"left_deny"`
	LeftHit      int64 `json:"left_hit"`
	LeftSwitches int64 `json:"left_switches"`
	LeftLists    int64 `json:"left_lists"`
	LeftToken    int64 `json:"left_token"`
	LeftSettings int64 `json:"left_waf_settings"`
	LeftExcludes int64 `json:"left_excludes"`
	LeftVerdict  int64 `json:"left_verdict"`
	LeftMemory   int64 `json:"left_no_memory"`
	LeftHeaders  int64 `json:"left_headers"`  // more header lines than the WAF reads
	LeftPolicies int64 `json:"left_policies"` // FP_POLICY = 0
	LeftNoPlace  int64 `json:"left_no_place"` // a form that cfm-edge could not keep, should it meet a challenge
	LeftBusy     int64 `json:"left_busy"`     // no connection was left for a question to the daemon or for what it is told of a hit, or too many challenges waited for it to hear

	MiddleShort int64 `json:"middle_short"` // it would have asked something that cfm.lua never learnt

	Panel *Panel `json:"panel"` // nil: no listener of cPanel's ports has cfm_flow panel
}

// Panel is what became of requests to cPanel's ports (cfm-edge's NATIVE-PANEL.md, P2), by what ended them: where cfm_panel.lua decides and cfm-edge
// would have done the same, and where cfm-edge decides itself.
type Panel struct {
	Same map[string]int64 `json:"same"`
	Did  map[string]int64 `json:"did"`
	Own  int64            `json:"own"` // the same, for the node's own addresses: the daemon's question, once a minute on every port

	PageGoneAt int64 `json:"page_gone_at"` // when the challenge's page last did not come
	Differ     int64 `json:"differ"`       // another end, or another question to the WAF
	DifferAt   int64 `json:"differ_at"`
	Short      int64 `json:"short"` // it would have asked something that cfm_panel.lua never learnt
	ShortAt    int64 `json:"short_at"`
	Skipped    int64 `json:"skipped"` // not compared: a worker that does not know the WAF's settings yet, or the node's settings changed just now
	SkippedAt  int64 `json:"skipped_at"`
	Failed     int64 `json:"failed"` // a fault of its own: where it decides, the request went to cPanel
	FailedAt   int64 `json:"failed_at"`
	Lacked     int64 `json:"lacked"` // a list, a rule or a switch was not there, and its check was left out
	LackedAt   int64 `json:"lacked_at"`
	Unasked    int64 `json:"unasked"` // no connection was left to ask this daemon
	UnaskedAt  int64 `json:"unasked_at"`
	LetIn      int64 `json:"let_in"` // solved the challenge, came back without a good cookie, and was let in, whoever decided
	LetInAt    int64 `json:"let_in_at"`
	Row        int64 `json:"row"` // so many different browsers of those since a good cookie came last (counted to 8)
}

// Ask is how cfm-edge asks the daemon for its decisions (its NATIVE-FLOW.md, step 3), counted since the edge's start.
type Ask struct {
	State     string `json:"state"`     // on, off
	Token     bool   `json:"token"`     // it has the daemon's token
	Open      bool   `json:"open"`      // the daemon is left alone just now
	SilentAt  int64  `json:"silent_at"` // when it last did not answer
	Asked     int64  `json:"asked"`
	Copies    int64  `json:"copies"` // answered from what is kept
	Timeout   int64  `json:"timeout"`
	Connect   int64  `json:"connect"`
	Broken    int64  `json:"broken"` // what came was no answer
	HTTP      int64  `json:"http"`   // not a 200
	LeftAlone int64  `json:"left_alone"`
	NoToken   int64  `json:"no_token"`
	TooLong   int64  `json:"too_long"` // answers too long to be kept
	Again     int64  `json:"again"`    // asked again, for the daemon had closed the connection
	Failed    int64  `json:"failed"`   // a fault of cfm-edge's own
	Full      int64  `json:"full"`     // a worker had no connection to spare, and the Lua asked
	Told      int64  `json:"told"`     // what the daemon is only told, and nobody waits for
	Untold    int64  `json:"untold"`   // of that, what it did not take
	// Where cfm_decision.lua asks and cfm-edge is compared.
	Same   int64 `json:"same"`
	Differ int64 `json:"differ"`
}

// Post is what became of the POSTs that met a challenge and that cfm-edge kept (its NATIVE-FLOW.md, step 4), since the edge's start.
type Post struct {
	State     string `json:"state"`      // on, off
	Waiting   int64  `json:"waiting"`    // now
	Kept      int64  `json:"kept"`       // where cfm.lua keeps them and cfm-edge is compared, too
	Back      int64  `json:"back"`       // put back by cfm-edge
	NotTheirs int64  `json:"not_theirs"` // asked for too late, by another client, or twice
	Refused   int64  `json:"refused"`    // there was no room
	PushedOut int64  `json:"pushed_out"` // had to go for a newer one
	Unfit     int64  `json:"unfit"`      // asked for with another path, or by no plain GET
	Failed    int64  `json:"failed"`     // a fault of cfm-edge's own
	// Where cfm.lua puts them back and cfm-edge is compared.
	Same   int64 `json:"same"`
	Differ int64 `json:"differ"`
	Gone   int64 `json:"gone"` // cfm-edge's had to go already
}

// Uploads is what cfm-edge could not hand the daemon for its ClamAV scan since the edge's start.
type Uploads struct {
	Failed    int64 `json:"failed"` // too much waited, a full disk
	FailedAt  int64 `json:"failed_at"`
	Unknown   int64 `json:"unknown"` // forms that came while it had no policy, with a file or not
	UnknownAt int64 `json:"unknown_at"`
}

// Log is what cfm-edge did with the line of each request it sends the daemon (cfm-edge NATIVE-LOG.md), all workers
// since the edge's start.
type Log struct {
	State     string `json:"state"` // on, off
	Since     int64  `json:"since"`
	Sent      int64  `json:"sent"`
	SentAt    int64  `json:"sent_at"`
	Dropped   int64  `json:"dropped"` // waited too long for the daemon, or were too many
	DroppedAt int64  `json:"dropped_at"`
	Failed    int64  `json:"failed"` // could not be made
	FailedAt  int64  `json:"failed_at"`
	AwayAt    int64  `json:"away_at"` // the last time the daemon was not there
}

// CacheSeen is what the edge's Lua had of cfm-edge's Site Cache rules since the edge's
// start (cfm_cache.lua).
type CacheSeen struct {
	Native bool  `json:"native"` // this cfm-edge has them
	None   int64 `json:"none"`   // requests it said nothing of
	NoneAt int64 `json:"none_at"`
	// Page: a Lua from before 2026-12-29 (it compared its own answers with cfm-edge's).
	Page json.RawMessage `json:"page"`
}

// CacheAnswers counts, since the edge's start, what follows for an answer of a site with the page cache on: may it be stored, which cookies leave
// it, and the X-CFM-Cache header (cfm-edge's NATIVE-FLOW.md, step 6). cfm-edge does it for the hosts that are on in cfm-answers.conf, and
// compares itself with cfm_cache.lua for the others.
type CacheAnswers struct {
	State string `json:"state"` // on; off: the edge's config does not have $cfm_cache_answers
	// Of those it did itself: fetched and fit to be stored, fetched and not, from a copy, of a site on trial, with the header.
	Storable   int64 `json:"storable"`
	KeptOut    int64 `json:"kept_out"`
	Copies     int64 `json:"copies"`
	Trials     int64 `json:"trials"`
	Looks      int64 `json:"looks"`
	CookiesOut int64 `json:"cookies_out"` // the Set-Cookie lines it took out
	// None is how many it had no policies for. Nothing is stored then, nor where it Failed.
	None     int64 `json:"none"`
	NoneAt   int64 `json:"none_at"`
	Failed   int64 `json:"failed"`
	FailedAt int64 `json:"failed_at"`
	// Same and Differ are of cfm_cache.lua's, compared.
	Same     int64 `json:"same"`
	Differ   int64 `json:"differ"`
	DifferAt int64 `json:"differ_at"`
}

// Done is how many answers cfm-edge did itself.
func (a CacheAnswers) Done() int64 { return a.Storable + a.KeptOut + a.Copies + a.Trials }

// Clearance is the edge's count of the clearance cookies cfm-edge checked and made
// (cfm_clearance.lua).
type Clearance struct {
	// Available: this cfm-edge has the functions. Nil: the edge still runs a Lua
	// from before 2026-12-28, which counts otherwise.
	Available     *bool `json:"available"`
	Since         int64 `json:"since"`
	OK            int64 `json:"ok"`
	Expired       int64 `json:"expired"`
	BadSig        int64 `json:"bad_sig"`
	IPMismatch    int64 `json:"ip_mismatch"`
	HostMismatch  int64 `json:"host_mismatch"`
	ScopeMismatch int64 `json:"scope_mismatch"`
	Made          int64 `json:"made"`
	NotMade       int64 `json:"not_made"`
	NotMadeAt     int64 `json:"not_made_at"`
	PanelOK       int64 `json:"panel_ok"` // how many of OK and Made were for a panel port
	PanelMade     int64 `json:"panel_made"`
}

var token atomic.Pointer[string]

// SetToken gives Fetch the bridge's token (the edge checks it, as for
// /cfm-admin/purge-ip).
func SetToken(t string) { token.Store(&t) }

// ErrOldEdge: the edge has no /cfm-admin/native-stats (its config or Lua
// predates it).
var ErrOldEdge = fmt.Errorf("the edge's config or Lua has no /cfm-admin/native-stats")

// Fetch asks the edge on loopback, port the web listener's.
func Fetch(ctx context.Context, port int) (Stats, error) {
	var st Stats
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/cfm-admin/native-stats", port), nil)
	if err != nil {
		return st, err
	}
	if t := token.Load(); t != nil {
		req.Header.Set("X-CFM-Token", *t)
	}
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return st, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return st, err
	}
	// The location sets it on every answer; an older config hands
	// /cfm-admin/ to the daemon's own pages.
	if resp.Header.Get("X-CFM-Native") == "" {
		return st, ErrOldEdge
	}
	if resp.StatusCode != http.StatusOK {
		return st, fmt.Errorf("/cfm-admin/native-stats answered %s", resp.Status)
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return st, fmt.Errorf("/cfm-admin/native-stats: %w", err)
	}
	return st, nil
}
