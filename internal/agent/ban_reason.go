package agent

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"cfm/internal/alerts"
	"cfm/internal/firewall"
	"cfm/internal/firewall/setprobe"
	"cfm/internal/locate"
	"cfm/internal/logging"
	"cfm/internal/ttlban"
)

// banReasonTimeout bounds the reasons of one batch of unblock requests. It is
// apart from the search's own budget, which a slow imunify can use up, and
// short: the unblock itself waits for it. A read already running ends on its
// own timeout (setprobe.Timeout, or the engine's), so one can overrun it.
const banReasonTimeout = 2 * time.Second

// banExpiryTolerance is how far a live ban's end may be from the one its
// alert row says and still be that ban: the row is stamped after the write,
// and a restart restores a ban with whole seconds left.
const banExpiryTolerance = time.Minute

// banReasons names this node's own bans (ttlban.Sets) from the alert log,
// "WEB/BOT | webdetector": an nft element carries no reason, so cfm-web's
// "Found On" said where an address was banned and never why.
//
// The log does not know that a ban was lifted, nor of a manual one, so a row
// counts only when the live element ends when the row says it does: a reason
// is never taken from an earlier ban. Without such a row, or when the log or
// the element cannot be read, the finding goes out with no reason, as before.
type banReasons struct {
	store *alerts.Store
	// left is the time a banned element has left (0 = permanent); ok is false
	// when the set does not hold it.
	left func(set, elem string) (d time.Duration, ok bool, err error)
}

// name fills the empty Reason of l's findings that are this node's own bans.
// A finding in a fleet feed's set is left alone (its reason is the feed's),
// and so is an address cfm.deny holds: that line has the reason of the
// permanent ban in nft. An error means the rest of the batch would fail too.
func (b banReasons) name(ctx context.Context, ipStr string, locs []locate.Location, now time.Time) error {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if b.store == nil || ip == nil {
		return nil
	}
	if slices.ContainsFunc(locs, func(l locate.Location) bool { return l.Source == "cfm.deny" }) {
		return nil
	}
	for i, l := range locs {
		if l.Source != "nft" || l.Action != locate.ActionBlock || l.Reason != "" || !slices.Contains(ttlban.Sets, l.List) {
			continue
		}
		elem := ip.String()
		if l.List == firewall.BlockV6Clients {
			p, ok := firewall.ClientNet(ip)
			if !ok {
				continue
			}
			elem = p.String()
		}
		reason, err := b.of(ctx, l.List, elem, now)
		if err != nil {
			return err
		}
		locs[i].Reason = reason
	}
	return nil
}

// of is the recorded reason of the ban that elem in set is, or "".
func (b banReasons) of(ctx context.Context, set, elem string, now time.Time) (string, error) {
	rows, err := b.store.BansOf(ctx, elem, now)
	if err != nil || len(rows) == 0 {
		return "", err
	}
	left, ok, err := b.left(set, elem)
	if err != nil || !ok {
		return "", err
	}
	for _, r := range rows {
		until := r.Until()
		if until.IsZero() != (left == 0) || (left != 0 && now.Add(left).Sub(until).Abs() > banExpiryTolerance) {
			continue
		}
		if r.Section == "" {
			return r.Kind, nil
		}
		return r.Kind + " | " + r.Section, nil
	}
	return "", nil
}

// banLeft reads the time a banned element has left from the kernel: one get
// for an address. A /64 needs the (small) set's dump, because a 4.18 kernel
// answers an interval get without the timeout (setprobe.IntervalHas).
func banLeft(be firewall.Backend) func(set, elem string) (time.Duration, bool, error) {
	return func(set, elem string) (time.Duration, bool, error) {
		if set != firewall.BlockV6Clients {
			found, left, err := setprobe.HostProbe(set, []net.IP{net.ParseIP(elem)})
			if err != nil {
				return 0, false, err
			}
			return left[0], found[0], nil
		}
		p, err := netip.ParsePrefix(elem)
		if err != nil || be == nil {
			return 0, false, err
		}
		elems, err := be.ListSetElementsTimed(set)
		if err != nil {
			return 0, false, err
		}
		from, to := firewall.PrefixRange(p)
		for _, e := range elems {
			if lo, hi, ok := firewall.ElemRange(e.Elem); ok && lo == from && hi == to {
				return e.Expires, true, nil
			}
		}
		return 0, false, nil
	}
}

// nameBans is name for a whole batch, under its own budget; the first failure
// ends it, logged once.
func (b banReasons) nameBans(ctx context.Context, reqs []PendingUnblock, found map[int]*locate.Result) {
	ctx, cancel := context.WithTimeout(ctx, banReasonTimeout)
	defer cancel()
	for _, it := range reqs {
		r := found[it.ID]
		if r == nil {
			continue
		}
		err := ctx.Err()
		if err == nil {
			err = b.name(ctx, it.IP, r.Locations, time.Now())
		}
		if err != nil {
			logging.LogfAPI("[unblock] ban reasons: stopped at %s, the rest go without: %v", it.IP, err)
			return
		}
	}
}
