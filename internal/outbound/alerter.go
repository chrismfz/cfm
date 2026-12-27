package outbound

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"cfm/internal/logging"
	"cfm/internal/notify"
)

// Alerter renders verdicts as forensic log lines (cfm.smtp.log) and emits an
// admin notification. It owns no goroutines; Emit is called inline from the
// collector worker so log ordering matches event ordering.
type Alerter struct {
	rt      Runtime
	notifyT time.Duration // notify dedup TTL hint; reused as Event.TTL
}

// NewAlerter builds an alerter. The Runtime is captured by value.
func NewAlerter(rt Runtime) *Alerter {
	return &Alerter{
		rt:      rt,
		notifyT: rt.DedupCooldown,
	}
}

// Emit logs and notifies. ctx is used for the (short) exim queue snapshot only.
func (a *Alerter) Emit(ctx context.Context, v Verdict, ac alertContext) {
	// Resolve uid/gid to names.
	uname := ac.um.User(v.UID)
	gname := ac.um.Group(v.GID)
	reqs := readSiteRequests(uname, v.When.Add(-v.Window), ac.isSelf)
	if uname == "" {
		uname = strconv.FormatUint(uint64(v.UID), 10)
	}
	if gname == "" {
		gname = strconv.FormatUint(uint64(v.GID), 10)
	}
	c := newCause(v, reqs)

	// Optional: enrichment of the destinations. The PTR (a DNS query) only
	// for the busiest one: this runs in the collector's worker.
	var enrInfo EnrichInfo
	if ac.en != nil {
		for i, d := range v.Dsts {
			if i == 0 {
				info := ac.en.Lookup(d.IP.String())
				enrInfo = EnrichInfo{
					ASN:     info.ASN,
					ASNName: info.ASNName,
					Country: info.Country,
					City:    info.City,
					PTR:     info.PTR,
				}
				c.networks = append(c.networks, networkName(info.ASN, info.ASNName))
				continue
			}
			info := ac.en.LookupGeoFast(d.IP.String())
			c.networks = append(c.networks, networkName(info.ASN, info.ASNName))
		}
	}

	// Optional: per-user exim queue snapshot for SMTP signals.
	var queueSnap EximSnap
	if v.Signal == SignalSMTP && uname != "" {
		queueSnap = EximQueueForUser(ctx, uname, a.rt.QueueSampleLimit, 4*time.Second)
	}

	// Build the forensic log line. Single line so cfm.smtp.log stays grep-friendly.
	var b strings.Builder
	fmt.Fprintf(&b, "outbound signal=%s uid=%d (user:%s) gid=%d (group:%s) count=%d threshold=%d window=%s uniq_dst=%d",
		v.Signal, v.UID, uname, v.GID, gname,
		v.Count, v.Threshold, v.Window, v.UniqueDsts,
	)
	if p := c.opener; p != nil {
		fmt.Fprintf(&b, " proc=%s pid=%d", printable(p.Comm, 40), p.PID)
		if p.CWD != "" {
			fmt.Fprintf(&b, " cwd=%q", p.CWD)
		}
		if p.Cmdline != "" {
			// Truncate cmdline aggressively — long PHP CLI invocations dominate logs.
			fmt.Fprintf(&b, " cmd=%q", printable(p.Cmdline, 200))
		}
	}
	if c.openedBy != "" {
		fmt.Fprintf(&b, " opened_by=%q", c.openedBy)
	}
	if c.running != "" {
		fmt.Fprintf(&b, " running=%q", c.running)
	}
	if len(v.Dsts) > 0 {
		fmt.Fprintf(&b, " dsts=%s", renderDsts(v.Dsts))
	}
	if c.requests != "" {
		fmt.Fprintf(&b, " requests=%q", c.requests)
	}
	if c.ownFetches != "" {
		fmt.Fprintf(&b, " own_fetches=%q", c.ownFetches)
	}
	if enrInfo.ASN != 0 || enrInfo.Country != "" || enrInfo.PTR != "" {
		fmt.Fprintf(&b, " | dst_asn=AS%d (%s) cc=%s city=%s ptr=%s",
			enrInfo.ASN, enrInfo.ASNName, enrInfo.Country, enrInfo.City, enrInfo.PTR)
	}
	if v.Signal == SignalSMTP {
		if queueSnap.SourceOK {
			fmt.Fprintf(&b, " | exim_queue total=%d frozen=%d", queueSnap.Total, queueSnap.Frozen)
			if len(queueSnap.MsgIDs) > 0 {
				fmt.Fprintf(&b, " msgids=%s", strings.Join(queueSnap.MsgIDs, ","))
			}
			if len(queueSnap.Senders) > 0 {
				fmt.Fprintf(&b, " senders=%s", strings.Join(queueSnap.Senders, ","))
			}
		} else {
			b.WriteString(" | exim_queue=unavailable")
		}
	}
	logging.LogfSMTP("%s", b.String())

	// Traffic that never left the server is no outbound abuse: the log line
	// is its record.
	if v.Signal == SignalHTTPSelf {
		return
	}

	// Notify channel — best-effort, never blocks.
	ev := a.buildNotifyEvent(v, uname, gname, c, enrInfo, queueSnap)
	go func() { _ = notify.Emit(ev) }()
}

// cause is what the alert says about where a burst comes from.
type cause struct {
	opener     *procInfo // the latest process seen holding a connection
	openedBy   string    // the processes seen holding the connections
	by         string    // the one seen most often
	running    string    // no such process: what ran as the user meanwhile
	requests   string    // what the account's sites were asked meanwhile
	ownFetches string    // http_self: what the node asked them for
	networks   []string  // of v.Dsts, in order; "" when unknown
}

func newCause(v Verdict, reqs *siteRequests) cause {
	var c cause
	for _, s := range v.Procs {
		if s.opener != nil {
			c.opener = s.opener
		}
	}
	text, by, exact := openedBy(v.Procs)
	if exact {
		c.openedBy, c.by = text, by
	} else {
		c.running = text
	}
	c.requests = reqs.visitors()
	if v.Signal == SignalHTTPSelf {
		c.ownFetches = reqs.ownFetches()
	}
	return c
}

// lines are the notification's detail lines: at most five, the cause first,
// because the alert store keeps no more (internal/alerts maxSamples). Every
// destination of the verdict is in Extra["destinations"].
func (c cause) lines(dsts []DstCount) []string {
	out := make([]string, 0, 5)
	if c.openedBy != "" {
		out = append(out, "opened by "+c.openedBy)
	}
	if c.running != "" {
		out = append(out, "opener not seen; running as the user: "+c.running)
	}
	if c.requests != "" {
		out = append(out, "visits to its sites meanwhile: "+c.requests)
	}
	for i, d := range dsts[:min(len(dsts), 3)] {
		l := fmt.Sprintf("to %s x%d", d.endpoint(), d.Count)
		if i < len(c.networks) && c.networks[i] != "" {
			l += " (" + c.networks[i] + ")"
		}
		out = append(out, l)
	}
	for i := range out {
		out[i] = notAVhost.Replace(out[i])
	}
	return out
}

// notAVhost breaks the forms the alert log reads an event's website from
// (internal/alerts vhostOf): these lines carry visitors' URLs and tenants'
// process titles, which could name any site.
var notAVhost = strings.NewReplacer("host=", "host:", "[hostname ", "(hostname ")

func networkName(asn uint, name string) string {
	if asn == 0 {
		return ""
	}
	return strings.TrimSpace(fmt.Sprintf("AS%d %s", asn, name))
}

func (a *Alerter) buildNotifyEvent(
	v Verdict,
	uname, gname string,
	c cause,
	enrInfo EnrichInfo,
	queueSnap EximSnap,
) notify.Event {
	extra := map[string]string{
		"signal":    string(v.Signal),
		"uid":       strconv.FormatUint(uint64(v.UID), 10),
		"user":      uname,
		"gid":       strconv.FormatUint(uint64(v.GID), 10),
		"group":     gname,
		"count":     strconv.Itoa(v.Count),
		"threshold": strconv.Itoa(v.Threshold),
		"window":    v.Window.String(),
		"uniq_dst":  strconv.Itoa(v.UniqueDsts),
	}
	if len(v.Dsts) > 0 { // the busiest
		d := v.Dsts[0]
		extra["dst_ip"] = d.IP.String()
		extra["dst_port"] = strconv.Itoa(int(d.Port))
		extra["dst_endpoint"] = d.endpoint()
		extra["destinations"] = renderDsts(v.Dsts)
	}
	if p := c.opener; p != nil {
		extra["proc"] = printable(p.Comm, 40)
		extra["pid"] = strconv.Itoa(p.PID)
		if p.CWD != "" {
			extra["cwd"] = printable(p.CWD, 200)
		}
		if p.Cmdline != "" {
			extra["cmd"] = printable(p.Cmdline, 200)
		}
	}
	for k, s := range map[string]string{"opened_by": c.openedBy, "running": c.running, "requests": c.requests} {
		if s != "" {
			extra[k] = s
		}
	}
	if v.Signal == SignalSMTP && queueSnap.SourceOK {
		extra["exim_total"] = strconv.Itoa(queueSnap.Total)
		extra["exim_frozen"] = strconv.Itoa(queueSnap.Frozen)
		if len(queueSnap.Senders) > 0 {
			extra["exim_senders"] = strings.Join(queueSnap.Senders, ",")
		}
	}

	severity := v.Severity
	if severity == "" {
		severity = a.rt.NotifySeverity
	}
	if severity == "" {
		severity = "warning"
	}
	reason := fmt.Sprintf("uid=%s (%s) %s burst: %d in %s (threshold %d)", extra["uid"], uname, v.Signal, v.Count, v.Window, v.Threshold)
	if endpoint := extra["dst_endpoint"]; endpoint != "" {
		reason += " outbound_dst=" + endpoint
	}
	if c.by != "" {
		reason += " by=" + c.by
	}
	ev := notify.Event{
		Kind:     "outbound_abuse",
		Section:  "outbound",
		When:     v.When,
		Reason:   reason,
		Count:    v.Count,
		Severity: severity,
		Extra:    extra,
		TTL:      a.notifyT,
		Samples:  c.lines(v.Dsts),
	}
	if enrInfo.ASN != 0 {
		ev.ASN = fmt.Sprintf("AS%d %s", enrInfo.ASN, enrInfo.ASNName)
	}
	ev.Country = enrInfo.Country
	ev.PTR = enrInfo.PTR
	return ev
}

func (d DstCount) endpoint() string {
	return net.JoinHostPort(d.IP.String(), strconv.Itoa(int(d.Port)))
}

// renderDsts is the log form, "192.0.2.1:443*180,[2001:db8::1]:443*20".
func renderDsts(ds []DstCount) string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = d.endpoint() + "*" + strconv.Itoa(d.Count)
	}
	return strings.Join(out, ",")
}
