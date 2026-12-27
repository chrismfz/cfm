package lsm

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// Detection disposition: an event is either logged and notified (the
// default) or logged only. A log-only event still goes to lsm.log, kmsg
// and the alert log (as "muted", never mailed), and still feeds the
// operator's reads (lsm_detections, cfm_log_tail): it is never dropped.
//
// There are two log-only shapes. The second is a user's own `systemd --user`
// probing BPF (userManagerBPF). The first is a CFML-OBS-004 READ of a process of the caller's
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
	if userManagerBPF(ev) {
		return true
	}
	if ev.PolicyID != PolicyPtraceAccess {
		return false
	}
	if ev.Flags&EventFlagPtraceAttach != 0 || ev.Flags&EventFlagPtraceRead == 0 {
		return false
	}
	return ev.PtraceSameUid()
}

// userManagerBPF: CFML-BPF-001 from a user's own systemd manager. Every
// `systemd --user` loads one BPF program as it starts, to see whether it
// can (refused; measured with cfm-lsm on EL9 5.14 / systemd 252 and EL10
// 6.12 / systemd 257, 2026-12-27), so every ssh login and every cron
// session of a site user would send a mail.
//
// The comm alone proves nothing, so the process must also run systemd's
// binary inside the manager's own cgroup, user@<its uid>.service. A web
// worker cannot move itself there; a user who already has a manager can,
// which is why the event is logged without a mail and never dropped.
func userManagerBPF(ev Event) bool {
	if ev.PolicyID != PolicyUnexpectedBPF || ev.Op != BPFOpProgLoad || ev.Comm != "systemd" || ev.UID == 0 {
		return false
	}
	base := filepath.Join(procRoot, strconv.FormatUint(uint64(ev.PID), 10))
	switch exe, _ := procReadlink(filepath.Join(base, "exe")); exe {
	case "/usr/lib/systemd/systemd", "/lib/systemd/systemd":
	default:
		return false
	}
	unit := fmt.Sprintf("/user@%d.service", ev.UID)
	for _, line := range strings.Split(readProcFile(filepath.Join(base, "cgroup"), 4096), "\n") {
		// "0::<path>" (v2) or "1:name=systemd:<path>" (v1).
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 || (f[1] != "" && f[1] != "name=systemd") {
			continue
		}
		return strings.HasSuffix(strings.TrimSuffix(f[2], "/init.scope"), unit)
	}
	return false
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
