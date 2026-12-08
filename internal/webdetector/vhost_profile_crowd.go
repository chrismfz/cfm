package webdetector

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The vhost page's "who is coming now" block (P6 V0, docs/challenge-arming.md
// §2.5): the numbers behind the anomaly badge's tells for this host's short
// window, the tells they make now, and the host's last automatic arms with
// how each ended. Part of GET /api/v1/webdet/vhost-profile (admin only): the
// readings and the tells are operator policy.
//
// The readings are the same render as vhost_features / vhost_profile
// (vhostProfileShortRender), and the tells the same anomalyTells, so the page
// and the lines never disagree: the browser readings (the b_* fields of
// vhost_features: the addresses with no bot UA), which the tells read, and
// the whole crowd's static share and in-site referrals. A reading not
// measured is absent (nil), never a fabricated zero.
type VhostProfileCrowd struct {
	WindowSec float64 `json:"window_sec"`
	// Measured: the host had requests in the short window.
	Measured bool `json:"measured"`
	// Tells: anomalyTells now (a behaviour tell with a concentration or
	// audience one; "bots"
	// alone for a crowd of self-declared bots); empty when none.
	Tells []string `json:"tells"`

	Clients   int  `json:"clients"` // browser clients (firewall.CountKey)
	IPs       int  `json:"ips"`
	BotIPs    int  `json:"bot_ips"`
	BotCapped bool `json:"bot_capped,omitempty"`

	OneshotPct *int `json:"oneshot_pct,omitempty"`
	OneshotN   int  `json:"oneshot_n,omitempty"`
	NoassetPct *int `json:"noasset_pct,omitempty"`
	NoassetN   int  `json:"noasset_n,omitempty"`
	StaticPct  *int `json:"static_pct,omitempty"`
	// The asset gate (abuse_shadow_anomaly_browser.go): browser clients with
	// 2+ pages, those of them that loaded the site's own assets, and whether
	// the asset tells can be read.
	GateBrowsing int    `json:"gate_browsing"`
	GateAssets   int    `json:"gate_assets"`
	GateOpen     bool   `json:"gate_open"`
	RefIntPct    *int   `json:"ref_int_pct,omitempty"`
	RefIntN      int    `json:"ref_int_n,omitempty"`
	UATopPct     *int   `json:"ua_top_pct,omitempty"`
	NetTopPct    *int   `json:"net_top_pct,omitempty"`
	ASNTop       uint   `json:"asn_top,omitempty"`
	ASNTopPct    *int   `json:"asn_top_pct,omitempty"`
	DCAllPct     *int   `json:"dc_all_pct,omitempty"`
	CCN          int    `json:"cc_n,omitempty"`
	ASNN         int    `json:"asn_n,omitempty"`
	CCTop        string `json:"cc_top,omitempty"`
	CCTopPct     *int   `json:"cc_top_pct,omitempty"`
	CCKnown      int    `json:"cc_known,omitempty"`

	// Arms: the host's last automatic arms (newest first), from the arm
	// ledger's outcome rows.
	Arms []VhostProfileArm `json:"arms"`
}

// VhostProfileArm is one automatic arm of the host, as the ledger closed it.
type VhostProfileArm struct {
	At time.Time `json:"at"`
	// Host: the arm's host (this one, or its www. / apex twin: the automatic
	// challenge arms the two separately).
	Host          string `json:"host"`
	Trigger       string `json:"trigger,omitempty"`
	OffReason     string `json:"off_reason,omitempty"`
	DurSec        int    `json:"dur_sec,omitempty"`
	Challenged    int    `json:"challenged"`
	ChallengedBot int    `json:"challenged_bot"`
	Solved        int    `json:"solved"`
	Rejects       int    `json:"rejects"`
	Lost          bool   `json:"lost,omitempty"`
	// Humans: would_lift reason=humans fired; HumansAudOK: its solvers came
	// from one country (the aud reading); Aud: the reading over the arm.
	Humans      bool   `json:"humans,omitempty"`
	HumansAud   string `json:"humans_aud,omitempty"`
	HumansAudOK bool   `json:"humans_aud_ok,omitempty"`
	Aud         string `json:"aud,omitempty"`
	// Tells: the anomaly badge's tells at the arm (from its context), empty
	// for an arm the badge did not exist for.
	Tells []string `json:"tells,omitempty"`
}

// vhostProfileMaxArms caps the arms listed.
const vhostProfileMaxArms = 10

func pctPtr(x int) *int {
	if x < 0 {
		return nil
	}
	return &x
}

// vhostProfileCrowd builds the block for a normalized host.
func (e *Engine) vhostProfileCrowd(host string) VhostProfileCrowd {
	c := VhostProfileCrowd{Tells: []string{}, Arms: []VhostProfileArm{}}
	c.WindowSec = e.cfg.Window.Seconds()
	_, r := e.vhostProfileShortRender(e.vhostProfileShort(host), "-")
	if r.ok {
		c.Measured = true
		if t := anomalyTells(r); t != nil {
			c.Tells = t
		}
		c.Clients, c.IPs, c.BotIPs, c.BotCapped = r.clients, r.ips, r.botIPs, r.botCapped
		b := r.b
		c.OneshotPct, c.OneshotN = pctPtr(b.oneshotPct), b.oneshotN
		c.NoassetPct, c.NoassetN = pctPtr(b.noassetPct), b.noassetN
		c.StaticPct = pctPtr(r.staticPct)
		c.GateBrowsing, c.GateAssets, c.GateOpen = b.gateBrowsing, b.gateAssets, b.gateOpen
		if r.refIntN > 0 {
			c.RefIntPct, c.RefIntN = pctPtr(r.refIntPct), r.refIntN
		}
		c.UATopPct, c.NetTopPct = pctPtr(b.uaTopPct), pctPtr(b.netTopPct)
		if b.asn != 0 { // the ASN readings exist only with a known ASN
			c.ASNTop, c.ASNTopPct, c.DCAllPct = b.asn, pctPtr(b.asnTopPct), pctPtr(b.dcAllPct)
		}
		if b.geoCCKnown > 0 {
			c.CCN, c.CCTop, c.CCKnown = b.ccN, b.ccTop, b.geoCCKnown
			c.CCTopPct = pctPtr(vpPctInt(b.ccTopN, b.geoCCKnown))
		}
		c.ASNN = b.asnN
	}
	if e.history != nil {
		// This host's arms and its www. / apex twin's, newest first.
		for _, h := range []string{host, vhostTwin(host)} {
			if h == "" {
				continue
			}
			rows, err := e.history.QueryEvents(h, "", "challenge_vhost_arm_outcome", vhostProfileMaxArms)
			if err != nil {
				continue
			}
			for _, ev := range rows {
				c.Arms = append(c.Arms, vhostProfileArmOf(ev))
			}
		}
		sort.SliceStable(c.Arms, func(i, j int) bool { return c.Arms[i].At.After(c.Arms[j].At) })
		if len(c.Arms) > vhostProfileMaxArms {
			c.Arms = c.Arms[:vhostProfileMaxArms]
		}
	}
	return c
}

// vhostTwin is the www. / apex twin of a host ("" for an IP literal).
func vhostTwin(host string) string {
	if apex, ok := strings.CutPrefix(host, "www."); ok {
		return apex
	}
	if strings.ContainsAny(host, ":") || !strings.Contains(host, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return "www." + host
}

var onCtxAnomaly = regexp.MustCompile(`(?:^| )anomaly=(\S+)`)

func vhostProfileArmOf(ev HistoryEvent) VhostProfileArm {
	p := ev.Payload
	str := func(k string) string { s, _ := p[k].(string); return s }
	num := func(k string) int {
		switch v := p[k].(type) {
		case float64:
			return int(v)
		case int:
			return v
		}
		return 0
	}
	a := VhostProfileArm{
		At:            time.Unix(ev.TsUnix, 0).UTC(),
		Host:          ev.Host,
		Trigger:       str("trigger"),
		OffReason:     str("off_reason"),
		DurSec:        num("dur_sec"),
		Challenged:    num("challenged"),
		ChallengedBot: num("challenged_bot"),
		Solved:        num("solved"),
		Rejects:       num("rejects"),
	}
	if a.OffReason == "" {
		a.OffReason = ev.Reason
	}
	a.Lost, _ = p["lost"].(bool)
	if sh, ok := p["shadow"].(map[string]interface{}); ok {
		if _, ok := sh["would_lift_humans_sec"]; ok {
			a.Humans = true
		}
		a.HumansAud, _ = sh["humans_aud"].(string)
		a.HumansAudOK, _ = sh["humans_aud_ok"].(bool)
		a.Aud, _ = sh["aud"].(string)
	}
	if m := onCtxAnomaly.FindStringSubmatch(str("on_ctx")); m != nil && m[1] != "-" {
		a.Tells = strings.Split(m[1], "+")
	}
	return a
}
