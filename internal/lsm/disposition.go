package lsm

import "fmt"

// Detection disposition: an event is either logged and notified (the
// default) or logged only. A log-only event still goes to lsm.log, kmsg
// and the alert log (as "muted", never mailed), and still feeds the
// operator's reads (lsm_detections, cfm_log_tail): it is never dropped.
//
// The log-only shape is a CFML-OBS-004 READ of a process of the caller's
// own uid. Reading /proc/<pid>/{stat,status,cmdline,…} goes through
// ptrace_may_access, so every process lister and supervisor fires it once
// per target: ps, pgrep, top, killall, w, ss, LiteSpeed's lsphp checking
// its parent, CloudLinux's cloudlinux-top and redis_reloader, an IDE's
// keeper (Google Antigravity's agy-keeper: ~11 000 a day from one titan
// account). The fleet's 2026-11/12 month had ~180 000 OBS-004 events and
// every one was this shape: not one attach, not one cross-uid read. A
// per-tool comm allowlist could not keep up (a new one every week), so the
// rule changed instead: such a read is logged, never mailed.
//
// It is never dropped: the cmdline on exactly such an event
// (lsphp:/home/…/sag.php) is how a web shell on rigel was found in 2026-11.
//
// Each condition below is required; a miss keeps the event notified:
//   - CFML-OBS-004 with the read bit and no attach bit: an attach (the
//     sibling-injection shape OBS-004 exists for, and /proc/<pid>/mem)
//     always notifies, and so does an event carrying neither bit;
//   - same uid: a read of another tenant's or root's process always
//     notifies.
//
// A log-only event still notifies when its caller looks like an attacker's
// (suspicion.go, detectDisposition.escalate).

// logOnlyDisposition reports whether ev is logged without a notification.
func logOnlyDisposition(ev Event) bool {
	if ev.PolicyID != PolicyPtraceAccess {
		return false
	}
	if ev.Flags&EventFlagPtraceAttach != 0 || ev.Flags&EventFlagPtraceRead == 0 {
		return false
	}
	return ev.PtraceSameUid()
}

// logOnlyRateKey is the rate-cap bucket a log-only event counts against:
// its own per policy AND per caller uid. Apart from the policy's notified
// bucket, so quiet events can never use up the cap and suppress a notified
// event; per uid, so one account's flood (an IDE keeper's thousands a day)
// can never use up the log budget and hide another account's single event
// (the one read that names a web shell). Accounts are a bounded set.
func logOnlyRateKey(id PolicyID, uid uint32) PolicyID {
	return PolicyID(fmt.Sprintf("%s/log-only/uid=%d", id, uid))
}

// detectDisposition is everything emitNotify does differently for one
// event: which rate bucket it counts against, whether its alert (and its
// bucket's suppression summary) is muted, and what it adds to the log line
// and the alert's Extra. One function so the wiring is tested in one place.
type detectDisposition struct {
	rateKey    PolicyID
	mute       bool
	logSuffix  string
	extraValue string
}

func dispositionFor(ev Event) detectDisposition {
	if !logOnlyDisposition(ev) {
		return detectDisposition{rateKey: ev.PolicyID}
	}
	return detectDisposition{
		rateKey:    logOnlyRateKey(ev.PolicyID, ev.UID),
		mute:       true,
		logSuffix:  " disposition=log_only",
		extraValue: "log_only",
	}
}

// escalate turns a muted event into a notified one when its caller has a
// suspicion; the reason goes to the log line and the alert. It counts
// against a bucket of its own, so the account's other reads, which can fill
// the log-only one within seconds, never hide it.
func (d detectDisposition) escalate(suspicion string) detectDisposition {
	if !d.mute || suspicion == "" {
		return d
	}
	d.rateKey += "/suspicious"
	d.mute = false
	d.logSuffix = " suspicious=" + suspicion
	d.extraValue = ""
	return d
}
