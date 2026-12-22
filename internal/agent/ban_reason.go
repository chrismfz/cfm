package agent

import (
	"context"
	"net"
	"slices"
	"strings"
	"time"

	"cfm/internal/alerts"
	"cfm/internal/locate"
	"cfm/internal/logging"
	"cfm/internal/ttlban"
)

// nameOwnBans fills the empty Reason of the findings that are this node's own
// bans (ttlban.Sets) with what the alert log recorded when the ban was made,
// "WEB/BOT | webdetector". An nft element carries no reason, so cfm-web's
// "Found On" said where an address was banned and never why. A finding in a
// fleet feed's set is left alone: its reason is the feed's, not this node's.
//
// Best effort: with no alert log, no record or a failed read the finding goes
// out as before. False means the log could not be read (the caller stops
// asking for the rest of the batch).
func nameOwnBans(ctx context.Context, store *alerts.Store, ipStr string, locs []locate.Location, now time.Time) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if store == nil || ip == nil {
		return true
	}
	own := func(l locate.Location) bool {
		return l.Source == "nft" && l.Action == locate.ActionBlock && l.Reason == "" && slices.Contains(ttlban.Sets, l.List)
	}
	if !slices.ContainsFunc(locs, own) {
		return true
	}
	ban, ok, err := store.LastBan(ctx, ip.String(), now)
	if err != nil {
		logging.LogfAPI("[unblock] ban reason of %s: alert log: %v", ip, err)
		return false
	}
	if !ok {
		return true
	}
	reason := ban.Kind
	if ban.Section != "" {
		reason += " | " + ban.Section
	}
	for i := range locs {
		if own(locs[i]) {
			locs[i].Reason = reason
		}
	}
	return true
}
