package lsm

// Detection disposition: an event is either logged and notified (the
// default) or logged only. A log-only event still goes to lsm.log, kmsg
// and the alert log (as "muted", never mailed), and still feeds the
// operator's reads (lsm_detections, cfm_log_tail): it is never dropped.
//
// The one log-only shape today is an LSAPI PHP worker reading its own
// parent. LiteSpeed's lsphp children read /proc/<ppid>/… of the lsphp that
// spawned them on every request, which routes through ptrace_may_access, so
// every busy PHP site raised CFML-OBS-004 (titan stoixima ~4 200 a week). It
// is not the threat OBS-004 exists for (a worker ATTACHING to a SIBLING), and
// it must not be dropped either: the cmdline on exactly such an event
// (lsphp:/home/…/sag.php) is how a web shell on rigel was found in 2026-11.
//
// Each condition below is required; a miss keeps the event notified:
//   - CFML-OBS-004, read mode only: an attach always notifies;
//   - same uid: a cross-tenant read always notifies;
//   - the target is the caller's parent (the BPF-captured real_parent tgid):
//     a sibling or any other process always notifies;
//   - both caller and target comm are "lsphp". comm is spoofable, but
//     spoofing it only hides a READ of the caller's own parent.

// lsphpParentReadComm is the comm LiteSpeed's PHP SAPI runs under (the
// cagefs variant's exe, lsphp.cagefs, runs as "lsphp" too).
const lsphpParentReadComm = "lsphp"

// logOnlyDisposition reports whether ev is logged without a notification.
func logOnlyDisposition(ev Event) bool {
	if ev.PolicyID != PolicyPtraceAccess {
		return false
	}
	if ev.Flags&EventFlagPtraceAttach != 0 || ev.Flags&EventFlagPtraceRead == 0 {
		return false
	}
	if !ev.PtraceSameUid() {
		return false
	}
	target, _, ok := ev.PtraceTarget()
	if !ok || ev.PPid == 0 || target != ev.PPid {
		return false
	}
	return ev.Comm == lsphpParentReadComm && ev.Filename == lsphpParentReadComm
}

// logOnlyRateKey is the rate-cap bucket a log-only event counts against.
// Kept apart from its policy's own bucket so thousands of quiet events a
// minute (a busy LSAPI site) can never use up the cap and suppress a
// notified event of the same policy.
func logOnlyRateKey(id PolicyID) PolicyID {
	return PolicyID(string(id) + "/log-only")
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
		rateKey:    logOnlyRateKey(ev.PolicyID),
		mute:       true,
		logSuffix:  " disposition=log_only",
		extraValue: "log_only",
	}
}
