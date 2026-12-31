package agent

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"cfm/internal/firewall"
	"cfm/internal/locate"
	"cfm/internal/logging"
	"cfm/internal/proxyipfilter"
	"cfm/internal/unblock"
)

// unblockPart bounds the requests of one unblock.DoMany. A mass unblock is
// split into even parts of at most this many, each confirmed as soon as it is
// done, so cfm-web sees progress and a restart mid-way loses one part, not the
// whole batch. Even parts keep each part of a split batch at 250 requests or
// more — far past the batch size (in distinct IPs) up to which every IP gets
// imunify's white grace entry — so where the split falls doesn't change who
// gets it, short of a part made mostly of repeated or invalid IPs.
const unblockPart = 500

// ProcessUnblocks unblocks a batch of pending requests — one unblock.DoMany
// per part of up to unblockPart requests (nft, cfm.deny, fail2ban,
// imunify, feeds allow, WAF planes) — and confirms each part's requests to
// the API as it finishes, success=true always so the queue never sticks.
// found holds each request's pre-removal locate result (where & why), keyed
// by request ID; it rides back on the confirm so cfm-web can aggregate
// fleet-wide findings. cfgDir, when set, has cfm.deny cleaned too
// (best-effort).
func (c *APIClient) ProcessUnblocks(ctx context.Context, be firewall.Backend, cfgDir string, reqs []PendingUnblock, found map[int]*locate.Result) {
	parts := (len(reqs) + unblockPart - 1) / unblockPart
	for i := 0; i < parts; i++ {
		c.processUnblockPart(ctx, be, cfgDir, reqs[i*len(reqs)/parts:(i+1)*len(reqs)/parts], found, fmt.Sprintf("part %d/%d", i+1, parts))
	}
}

func (c *APIClient) processUnblockPart(ctx context.Context, be firewall.Backend, cfgDir string, reqs []PendingUnblock, found map[int]*locate.Result, part string) {
	var ips []net.IP
	for _, it := range reqs {
		if ip := net.ParseIP(it.IP); ip != nil {
			ips = append(ips, ip)
		}
	}

	var results map[string]*unblock.Result
	if be == nil {
		logging.LogfAPI("[unblock] no backend available for %d IPs (%s)", len(ips), part)
	} else if len(ips) > 0 {
		ttl := 4 * time.Hour  // covers max feed sync interval
		whiteTTL := time.Hour // imunify grace window, mirrors cfm-web's 1h greylist
		start := time.Now()
		// Not banned again for what it was banned for, before the bans go. The
		// allow below is only for an address a feed lists: a lenient (GR/CY)
		// ban never reaches one.
		proxyipfilter.GraceUnblocked(ips...)
		results = unblock.DoMany(ctx, ips, unblock.Options{
			BE:              be,
			ConfigDir:       cfgDir,
			TempWhitelist:   true, // whitelist override if from feeds
			AllowTTL:        &ttl,
			Reporter:        c, // θα στείλει reason "feeds:..." ή "manual"
			ReportWhy:       "agent",
			SendAPI:         false,
			ImunifyWhiteTTL: &whiteTTL,
			WAF:             unblock.WAFCleanerHook(), // clear edge Lua WAF planes too (nil in DNAT mode)
		})
		logging.LogfAPI("[unblock] unblocked %d IPs in %s (%s), no automatic ban for %s", len(ips), time.Since(start).Round(time.Millisecond), part, proxyipfilter.UnblockGrace)
	}

	for _, it := range reqs {
		var res *unblock.Result
		if ip := net.ParseIP(it.IP); ip == nil {
			logging.LogfAPI("[unblock] invalid IP in request id=%d ip=%q", it.ID, it.IP)
		} else if results != nil {
			res = results[ip.String()]
		}
		c.confirmUnblock(it.ID, it.IP, found[it.ID], res)
	}
}

// confirmUnblock logs the unblock's steps, folds its WAF-plane findings into
// the request's locate result and confirms the request to the API.
func (c *APIClient) confirmUnblock(id int, ipStr string, found *locate.Result, res *unblock.Result) {
	if found == nil {
		// Kept through the WAF findings below: a search that never ran must
		// not read as one that found nothing (locate.Result.Incomplete).
		found = &locate.Result{Query: ipStr, Skipped: map[string]string{"search": "did not run"}}
	}
	if res != nil {
		// Each step with its time (one batch step's time is the batch's, on
		// every IP of it): the line that says where an unblock spent 28 s.
		for _, s := range res.Steps {
			took := ""
			if s.Dur > 0 {
				took = " [" + s.Dur.Round(time.Millisecond).String() + "]"
			}
			if s.Err != "" {
				logging.LogfAPI("[unblock] %s %-9s via %-10s ERR=%s %s%s", ipStr, s.Action, s.Source, s.Err, strings.TrimSpace(s.Detail), took)
			} else {
				logging.LogfAPI("[unblock] %s %-9s via %-10s %s%s", ipStr, s.Action, s.Source, strings.TrimSpace(s.Detail), took)
			}
		}

		// Fold any WAF-plane findings into the locate result so they ride back
		// on the unblock-confirm call. This is how the edge Lua enforcement
		// planes (challenge/block/throttle) surface in cfm-web's fleet-wide
		// "Found On (where & why)" summary — they never appear in a blocklist
		// search. Each Location carries an Action (ALLOW/BLOCK/CHALLENGE/MATCH)
		// so cfm-web can label it correctly rather than assuming every finding
		// is a block.
		if res.WAF != nil && len(res.WAF.Cleared) > 0 {
			for _, f := range res.WAF.Cleared {
				action := locate.ActionMatch
				switch f.Plane {
				case "block":
					action = locate.ActionBlock
				case "challenge":
					action = locate.ActionChallenge
				}
				found.Locations = append(found.Locations, locate.Location{
					Source: string(unblock.SrcWAF),
					List:   f.Plane,
					Action: action,
					Match:  ipStr,
					Reason: f.Detail,
				})
			}
		}
	}

	// Confirm back to API (always success=true, to avoid stuck queue)
	logging.LogfAPI("[unblock] Confirming unblock to API id=%d ip=%s ...", id, ipStr)
	if err := c.ConfirmUnblock(id, ipStr, true, found); err != nil {
		logging.LogfAPI("[api] unblock-confirm FAILED id=%d ip=%s: %v", id, ipStr, err)
		return
	}
	logging.LogfAPI("[api] unblock-confirm OK id=%d ip=%s", id, ipStr)
}
