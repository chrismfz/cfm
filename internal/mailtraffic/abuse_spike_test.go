package mailtraffic

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var spikeT = time.Date(2026, 10, 13, 12, 0, 0, 0, time.Local)

// spikeStore: a mailbox that sends 4 an hour, 3 hours a day, for 5 days.
func spikeStore(t *testing.T, addr string) *Store {
	t.Helper()
	st := openTemp(t)
	for d := 1; d <= 5; d++ {
		for h := 0; h < 3; h++ {
			if err := st.AddReport(spikeT.Add(-time.Duration(d)*24*time.Hour+time.Duration(h)*time.Hour), outboundReport(addr, 4)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return st
}

func addOut(t *testing.T, st *Store, addr string, at time.Time, n int) {
	t.Helper()
	if err := st.AddReport(at, outboundReport(addr, n)); err != nil {
		t.Fatal(err)
	}
}

// sendAs logs n authenticated messages of mailbox, sent "as" from.
func sendAs(tr *tracker, mailbox, from string, n int) {
	ts := spikeT.Add(-30 * time.Minute).Format("2006-01-02 15:04:05")
	for i := 0; i < n; i++ {
		tr.observeExim(fmt.Sprintf("%s 1abc <= %s H=(x) [1.1.1.1]:1 P=esmtpsa A=dovecot_login:%s S=1 T=\"Order %d\" for c%d@gmail.com", ts, from, mailbox, i, i), spikeT)
	}
}

func outFinding(t *testing.T, fs []abuseFinding) *abuseFinding {
	t.Helper()
	var got *abuseFinding
	for i := range fs {
		if fs[i].Type == TypeOutboundSpike {
			if got != nil {
				t.Fatalf("want at most one spike: %+v", fs)
			}
			got = &fs[i]
		}
	}
	return got
}

// The peak is the largest sum over three consecutive hourly buckets (the
// recent window's span), before the recent window and its 6 h gap.
func TestPeakWindows(t *testing.T) {
	st := openTemp(t)
	day := spikeT.Add(-3 * 24 * time.Hour)
	for h, n := range []int{5, 100, 70, 0, 60, 1} {
		if n > 0 {
			addOut(t, st, "a@x.gr", day.Add(time.Duration(h)*time.Hour), n)
		}
	}
	addOut(t, st, "a@x.gr", spikeT.Add(-time.Hour), 999) // the recent window itself
	addOut(t, st, "a@x.gr", spikeT.Add(-40*24*time.Hour), 999)
	got, err := st.peakWindows("outbound", []string{"a@x.gr", "none@x.gr"}, spikeT)
	if err != nil {
		t.Fatal(err)
	}
	if got["a@x.gr"] != 175 || got["none@x.gr"] != 0 {
		t.Fatalf("want 5+100+70, ignoring the recent window and >28 days: %+v", got)
	}
}

// titan, Oct 2026: itadmin@pantelos.gr sent its "Order production start" run
// of 177 one morning and 176 the next, paged at 3× its usual both days. A
// burst no larger than its own peak is not an alert; past it, it is.
func TestSpikeDoneBeforeIsNotAnAlert(t *testing.T) {
	st := spikeStore(t, "itadmin@x.gr")
	addOut(t, st, "itadmin@x.gr", spikeT.Add(-24*time.Hour+time.Hour), 177)
	addOut(t, st, "itadmin@x.gr", spikeT.Add(-time.Hour), 176)
	tr := newTracker()
	fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f != nil {
		t.Fatalf("176 after 177 the day before is its usual run: %+v", f)
	}
	if fs, _, _, _ := tr.evaluateWith(st, spikeT, map[string]bool{"mail:out:itadmin@x.gr": true}, nil); outFinding(t, fs) == nil {
		t.Fatal("an open spike is judged as before (its own incident is in the peak)")
	}
	addOut(t, st, "itadmin@x.gr", spikeT.Add(-30*time.Minute), 60)
	fs, _, _, _ = tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f == nil || !strings.Contains(f.Message, "236 authenticated") {
		t.Fatalf("past its peak it is a finding again: %+v", fs)
	}
}

// A spike with no tell of abuse is info (listed, never paged); a foreign
// sender, another domain, or bounces of its own keep it a warning. Another
// address of its own domain is the same owner, not a tell.
func TestSpikeNeedsATellOfAbuse(t *testing.T) {
	withLocalDomains(t, "shop.gr", "pantelos.gr")
	for _, tc := range []struct {
		name, mailbox, from, sev, has, not string
	}{
		{"volume only", "info@shop.gr", "info@shop.gr", "info", "· volume only", ""},
		{"own domain alias", "mail@pantelos.gr", "claim@pantelos.gr", "info", "· as claim@pantelos.gr", "(another domain)"},
		{"another domain", "info@shop.gr", "info@pantelos.gr", "warning", "(another domain)", "volume only"},
		{"foreign sender", "info@shop.gr", "x@gmail.com", "warning", "(not a domain here)", "volume only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := spikeStore(t, tc.mailbox)
			addOut(t, st, tc.mailbox, spikeT.Add(-time.Hour), 60)
			tr := newTracker()
			sendAs(tr, tc.mailbox, tc.from, 10)
			fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
			f := outFinding(t, fs)
			if f == nil || f.Severity != tc.sev || !strings.Contains(f.Message, tc.has) || (tc.not != "" && strings.Contains(f.Message, tc.not)) {
				t.Fatalf("want %s with %q: %+v", tc.sev, tc.has, f)
			}
		})
	}
}

// A small spike of a mailbox sending as another address of its own domain is
// no longer kept as an alert below the floor (it was the spoofing tell):
// titan's mail@pantelos.gr at 20–23 in 2 h, paged twice a day.
func TestOwnDomainAliasIsNotKeptBelowTheFloor(t *testing.T) {
	withLocalDomains(t, "pantelos.gr")
	st := spikeStore(t, "mail@pantelos.gr")
	addOut(t, st, "mail@pantelos.gr", spikeT.Add(-time.Hour), 25)
	tr := newTracker()
	sendAs(tr, "mail@pantelos.gr", "claim@pantelos.gr", 10)
	fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f != nil {
		t.Fatalf("25 at 3× as its own claim@ is not an alert: %+v", f)
	}
}

// An extreme spike stays a warning on volume alone (one step down from
// critical); bounces of its own, or logins from many countries, make a
// volume spike a warning again.
func TestVolumeOnlyStepsDownOneLevel(t *testing.T) {
	st := spikeStore(t, "payroll@x.gr")
	addOut(t, st, "payroll@x.gr", spikeT.Add(-time.Hour), 136)
	tr := newTracker()
	fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f == nil || f.Severity != "warning" || !strings.Contains(f.Message, "volume only") {
		t.Fatalf("an extreme volume-only spike is a warning: %+v", f)
	}

	stubGeo(t, threeCountries)
	st = spikeStore(t, "info@shop.gr")
	addOut(t, st, "info@shop.gr", spikeT.Add(-time.Hour), 60)
	tr = newTracker()
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		dovecotLogin(tr, "info@shop.gr", "imap", ip, spikeT)
	}
	fs, _, _, _ = tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f == nil || f.Severity != "info" {
		t.Fatalf("the hijack candidate is not a tell of the spike: volume only: %+v", fs)
	}
	if h := onlyHijack(t, fs); h.Severity != "critical" {
		t.Fatalf("a volume-only spike five times its record confirms the hijack: %+v", h)
	}

	// a run a little over its record (yesterday 4+120+4 = 128, today 135)
	st = spikeStore(t, "info@shop.gr")
	addOut(t, st, "info@shop.gr", spikeT.Add(-24*time.Hour+time.Hour), 120)
	addOut(t, st, "info@shop.gr", spikeT.Add(-time.Hour), 135)
	fs, _, _, _ = tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f == nil || f.Severity != "info" {
		t.Fatalf("a little over its record: volume only: %+v", fs)
	}
	if h := onlyHijack(t, fs); h.Severity != "warning" {
		t.Fatalf("an owner's run a little over its record does not confirm the hijack: %+v", h)
	}
}

// Review of PR #1599: a SENDING address takes the place of the oldest
// read-only one when a mailbox's sources are full.
func TestSMTPLoginEvictsTheOldestReader(t *testing.T) {
	tr := newTracker()
	T := spikeT
	for i := 0; i < maxTrackedIPs; i++ {
		dovecotLogin(tr, "a@x.gr", "imap", fmt.Sprintf("2a02:1:%x::1", i), T.Add(time.Duration(i)*time.Second))
	}
	smtpLogin(tr, "a@x.gr", "9.9.9.9", T.Add(time.Hour))
	if _, ok := tr.authIPs["a@x.gr"]["9.9.9.9"]; !ok || len(tr.authIPs["a@x.gr"]) != maxTrackedIPs {
		t.Fatalf("the SMTP login is kept, the cap holds: %d", len(tr.authIPs["a@x.gr"]))
	}
	if _, ok := tr.authIPs["a@x.gr"]["2a02:1:0::1"]; ok {
		t.Fatal("the oldest reader was the one dropped")
	}
	dovecotLogin(tr, "a@x.gr", "imap", "8.8.8.8", T.Add(time.Hour))
	if _, ok := tr.authIPs["a@x.gr"]["8.8.8.8"]; ok {
		t.Fatal("a new reader still waits for room")
	}
}

// Review of the change: a tell of abuse is judged before "done before" — the
// peak can be the same thief's earlier run.
func TestATellBeatsDoneBefore(t *testing.T) {
	withLocalDomains(t, "shop.gr")
	st := spikeStore(t, "info@shop.gr")
	addOut(t, st, "info@shop.gr", spikeT.Add(-10*24*time.Hour), 300) // the first run, long resolved
	addOut(t, st, "info@shop.gr", spikeT.Add(-time.Hour), 150)
	tr := newTracker()
	sendAs(tr, "info@shop.gr", "x@gmail.com", 10)
	fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f == nil || f.Severity != "critical" {
		t.Fatalf("back under its old peak but as a foreign sender: still paged: %+v", fs)
	}
}

// Review of PR #1598 / #1599: UnderPeak is AT or under (a fixed-size run sent
// the same way every day equals its peak), over the recent window's three
// buckets, and the hours just before the recent window are not in the peak,
// so a falling incident cannot hide behind its own first hours.
func TestUnderPeakAndAFallingIncidentIsNotItsOwnPeak(t *testing.T) {
	st := spikeStore(t, "a@x.gr")
	addOut(t, st, "a@x.gr", spikeT.Add(-24*time.Hour+time.Hour), 92) // yesterday: 4+96+4 = 104 over three hours
	addOut(t, st, "a@x.gr", spikeT.Add(-time.Hour), 104)
	an, _, err := st.anomalyScan(spikeT, nil, "outbound")
	if err != nil || len(an) != 1 || an[0].Peak != 104 || !an[0].UnderPeak {
		t.Fatalf("equal to its peak: a run it has sent before: %+v %v", an, err)
	}
	st = spikeStore(t, "a@x.gr")
	addOut(t, st, "a@x.gr", spikeT.Add(-24*time.Hour+time.Hour), 92)
	addOut(t, st, "a@x.gr", spikeT.Add(-time.Hour), 105)
	if an, _, _ = st.anomalyScan(spikeT, nil, "outbound"); len(an) != 1 || an[0].UnderPeak {
		t.Fatalf("over its peak: not under it: %+v", an)
	}

	st = openTemp(t) // never opened: 150, 100, 50 in the three hours before now
	for i, n := range []int{150, 100, 50} {
		addOut(t, st, "b@x.gr", spikeT.Add(-time.Duration(3-i)*time.Hour), n)
	}
	if peaks, _ := st.peakWindows("outbound", []string{"b@x.gr"}, spikeT); peaks["b@x.gr"] != 0 {
		t.Fatalf("the incident's own first hours are not its peak: %+v", peaks)
	}
}

// Review of PR #1598: a sender alerted on (warning or critical) within the
// peak's days is never "done before" — its peak may be the thief's first
// wave. An info spike (volume only) is not remembered: a usual run that once
// set a record would otherwise be listed every day.
func TestAlertedSpikeIsNeverDoneBefore(t *testing.T) {
	recordAbuse(t)
	T := spikeT
	p := &publisher{}
	w := abuseFinding{Type: TypeOutboundSpike, Severity: "warning", Key: "mail:out:a@x.gr", Message: "m", Expected: 8}
	i := abuseFinding{Type: TypeOutboundSpike, Severity: "info", Key: "mail:out:b@x.gr", Message: "m", Expected: 8}
	p.apply([]abuseFinding{w, i}, nil, T)
	if got := p.alertedSpikes(T); !got["mail:out:a@x.gr"] || got["mail:out:b@x.gr"] {
		t.Fatalf("an open warning is alerted, an info is not: %+v", got)
	}
	p.apply(nil, nil, T.Add(time.Hour)) // both resolved
	if got := p.alertedSpikes(T.Add(10 * 24 * time.Hour)); !got["mail:out:a@x.gr"] || got["mail:out:b@x.gr"] {
		t.Fatalf("remembered after it closed: %+v", got)
	}
	if got := p.alertedSpikes(T.Add(time.Hour + anomalyPeakDays*24*time.Hour)); got["mail:out:a@x.gr"] {
		t.Fatalf("forgotten after anomalyPeakDays: %+v", got)
	}

	tr := newTracker()
	tr.setAlerted(map[string]bool{"mail:out:a@x.gr": true})
	a := Anomaly{Addr: "a@x.gr", Kind: "spike", Recent: 100, Peak: 300, UnderPeak: true}
	if tr.doneBefore(a, "mail:out:a@x.gr", false) || !tr.doneBefore(a, "mail:out:c@x.gr", false) {
		t.Fatal("only the alerted sender loses done-before")
	}
}

// Review of PR #1598 / #1599: a spike SENT from many addresses at once (a
// botnet with the password) is not volume only — an office's phones reading
// it are not counted — and a hijack candidate is not a tell of the spike: its
// small, mild spike is no finding and confirms nothing.
func TestManySendersIsATellAHijackCandidateIsNot(t *testing.T) {
	stubGeo(t, func(string) (string, uint) { return "GR", 3 })
	st := spikeStore(t, "info@shop.gr")
	addOut(t, st, "info@shop.gr", spikeT.Add(-time.Hour), 60)
	tr := newTracker()
	for i := 0; i < spikeManyIPs; i++ { // an office's phones only READ: no tell
		dovecotLogin(tr, "info@shop.gr", "imap", fmt.Sprintf("62.1.1.%d", i), spikeT)
	}
	fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f == nil || f.Severity != "info" {
		t.Fatalf("read from %d addresses: still volume only: %+v", spikeManyIPs, fs)
	}
	for i := 0; i < spikeManyIPs; i++ {
		smtpLogin(tr, "info@shop.gr", fmt.Sprintf("62.1.2.%d", i), spikeT)
	}
	fs, _, _, _ = tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f == nil || f.Severity != "warning" || strings.Contains(f.Message, "volume only") {
		t.Fatalf("sent from %d addresses: a warning: %+v", spikeManyIPs, fs)
	}

	stubGeo(t, threeCountries)
	st = spikeStore(t, "info@shop.gr")
	addOut(t, st, "info@shop.gr", spikeT.Add(-time.Hour), 30) // under the floor
	tr = newTracker()
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		dovecotLogin(tr, "info@shop.gr", "imap", ip, spikeT)
	}
	fs, _, _, _ = tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f != nil {
		t.Fatalf("a small, mild spike of a hijack candidate is no finding: %+v", f)
	}
	if h := onlyHijack(t, fs); h.Severity != "warning" {
		t.Fatalf("and confirms nothing: %+v", h)
	}
}

// Review of PR #1598: findings keep their order — spikes, then bounces /
// queue / blocklists, then hijacks.
func TestFindingOrder(t *testing.T) {
	stubGeo(t, threeCountries)
	st := spikeStore(t, "info@shop.gr")
	addOut(t, st, "info@shop.gr", spikeT.Add(-time.Hour), 60)
	tr := newTracker()
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		dovecotLogin(tr, "info@shop.gr", "imap", ip, spikeT)
	}
	for i := 0; i < 40; i++ {
		tr.outcomes["auth:info@shop.gr"] = append(tr.outcomes["auth:info@shop.gr"], outcome{at: spikeT, bounced: true})
	}
	fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
	var types []string
	for _, f := range fs {
		types = append(types, f.Type)
	}
	if strings.Join(types, ",") != TypeOutboundSpike+","+TypeBounceSpike+","+TypeHijack {
		t.Fatalf("order: %v", types)
	}
}

// A sender with no history is not stepped down: a dormant mailbox blasting
// is the strongest signal there is.
func TestNewSenderIsNotSteppedDown(t *testing.T) {
	st := openTemp(t)
	addOut(t, st, "old@shop.gr", spikeT.Add(-time.Hour), 120)
	tr := newTracker()
	fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f == nil || f.Severity != "warning" || strings.Contains(f.Message, "volume only") {
		t.Fatalf("a new sender at 120 is a warning: %+v", fs)
	}
}

// Review of PR #1598 / #1599: a mailbox read from three countries sending its
// usual run (under its own peak, no tell of its own) is no spike finding, so
// it does not confirm the hijack — on the first check or any later one.
func TestUsualRunDoesNotConfirmAHijack(t *testing.T) {
	stubGeo(t, threeCountries)
	st := spikeStore(t, "info@shop.gr")
	addOut(t, st, "info@shop.gr", spikeT.Add(-24*time.Hour+time.Hour), 120) // yesterday's run
	addOut(t, st, "info@shop.gr", spikeT.Add(-time.Hour), 80)               // over 3× its average, under its run
	tr := newTracker()
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		dovecotLogin(tr, "info@shop.gr", "imap", ip, spikeT)
	}
	open := map[string]bool{}
	for check := 0; check < 3; check++ {
		fs, _, _, _ := tr.evaluateWith(st, spikeT.Add(time.Duration(check)*5*time.Minute), open, nil)
		if f := outFinding(t, fs); f != nil {
			t.Fatalf("check %d: its usual run is no finding: %+v", check, f)
		}
		h := onlyHijack(t, fs)
		if h.Severity != "warning" {
			t.Fatalf("check %d: its usual run does not confirm the hijack: %+v", check, h)
		}
		for _, f := range fs {
			open[f.Key] = true // what the publisher holds open after it
		}
	}
}

// ... but the same run with another tell of abuse (sending as a foreign
// domain) does confirm it: the password is being used.
func TestUsualRunWithATellConfirmsAHijack(t *testing.T) {
	withLocalDomains(t, "shop.gr")
	stubGeo(t, threeCountries)
	st := spikeStore(t, "info@shop.gr")
	addOut(t, st, "info@shop.gr", spikeT.Add(-24*time.Hour+time.Hour), 120)
	addOut(t, st, "info@shop.gr", spikeT.Add(-time.Hour), 80)
	tr := newTracker()
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		dovecotLogin(tr, "info@shop.gr", "imap", ip, spikeT)
	}
	sendAs(tr, "info@shop.gr", "x@gmail.com", 10)
	fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
	if h := onlyHijack(t, fs); h.Severity != "critical" {
		t.Fatalf("a spike with a tell of its own confirms the hijack: %+v", h)
	}
}

// Review of PR #1599: the anomalies list puts runs under their peak last —
// the API cuts it at its limit, and usual runs must not push a real spike off.
func TestUnderPeakRunsSortLast(t *testing.T) {
	st := openTemp(t)
	for _, who := range []string{"run1@x.gr", "run2@x.gr", "real@x.gr"} {
		for d := 1; d <= 5; d++ {
			for h := 0; h < 3; h++ {
				addOut(t, st, who, spikeT.Add(-time.Duration(d)*24*time.Hour+time.Duration(h)*time.Hour), 4)
			}
		}
	}
	for _, who := range []string{"run1@x.gr", "run2@x.gr"} {
		addOut(t, st, who, spikeT.Add(-24*time.Hour+time.Hour), 200) // yesterday's run
		addOut(t, st, who, spikeT.Add(-time.Hour), 150)              // 150 at a high ratio, under its run
	}
	addOut(t, st, "real@x.gr", spikeT.Add(-time.Hour), 40) // a lower ratio, over its peak
	an, _, err := st.anomalyScan(spikeT, nil, "outbound")
	if err != nil || len(an) != 3 || an[0].Addr != "real@x.gr" || an[0].UnderPeak || !an[2].UnderPeak {
		t.Fatalf("the real spike first: %+v %v", an, err)
	}
}

// withDomainOwners writes a userdomains ("dom: account") as both the served
// domains and their owners.
func withDomainOwners(t *testing.T, lines ...string) {
	t.Helper()
	withLocalDomains(t, lines...)
	orig := domainOwnerFiles
	domainOwnerFiles = localDomainFiles
	t.Cleanup(func() { domainOwnerFiles = orig })
}

// Dec 2026: 22 warnings named a tell that was none: a mailbox sending as
// itself whose domain receives mail elsewhere, read receipts (the empty
// sender), a customer's other domain or subdomain.
func TestSenderTellsAreAboutAnotherOwner(t *testing.T) {
	withDomainOwners(t, "*: nobody", "shop.gr: shopuser", "shop.edu.gr: shopuser", "host.gr: host", "tenant.host.gr: tenant", "other.gr: other")
	for _, tc := range []struct {
		name, mailbox, from string
		foreign, other      bool
	}{
		{"itself, domain not listed", "info@workspace.gr", "info@workspace.gr", false, false},
		{"empty sender", "info@shop.gr", "<>", false, false},
		{"another domain of the account", "info@shop.gr", "info@shop.edu.gr", false, false},
		{"its own subdomain", "info@shop.gr", "noreply@news.shop.gr", false, false},
		{"another account", "info@shop.gr", "info@other.gr", false, true},
		{"the host's parent domain", "info@tenant.host.gr", "billing@host.gr", false, true},
		{"a subdomain of another account", "info@host.gr", "info@tenant.host.gr", false, true},
		{"not here", "info@shop.gr", "ceo@bank.example", true, true},
	} {
		tr := newTracker()
		sendAs(tr, tc.mailbox, tc.from, 6)
		c := tr.context("auth:"+tc.mailbox, tc.mailbox)
		if c.ForeignFrom != tc.foreign || c.OtherFrom != tc.other || c.abusive() != (tc.foreign || tc.other) {
			t.Errorf("%s: %+v", tc.name, c)
		}
	}
	if foreignSender("a@www.shop.gr") || !foreignSender("a@gmail.com") {
		t.Error("a served domain's subdomain is served, gmail.com is not")
	}
}

// evafeiadis, lpr (Dec 2026): an e-shop's busy day at 3–4× is listed, not
// paged; the hacked sites ran at 11–45× and still warn, tell or no tell.
func TestMildScriptSpikeIsVolumeOnly(t *testing.T) {
	for _, tc := range []struct {
		a    Anomaly
		mild bool
	}{
		{Anomaly{Kind: "spike", Recent: 121, Ratio: 3.3}, true},
		{Anomaly{Kind: "spike", Recent: 37, Ratio: 11}, false},
		{Anomaly{Kind: "spike", Recent: 400, Ratio: 4}, false},
		{Anomaly{Kind: "new-sender", Recent: 60}, false},
	} {
		if got := mildScriptSpike(tc.a); got != tc.mild {
			t.Errorf("%+v: %v", tc.a, got)
		}
	}
	st := openTemp(t)
	for d := 1; d <= 5; d++ {
		if err := st.AddReport(spikeT.Add(-time.Duration(d)*24*time.Hour), localReport("shop", 9)); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AddReport(spikeT.Add(-time.Hour), localReport("shop", 60)); err != nil {
		t.Fatal(err)
	}
	tr := newTracker()
	seeLocal(tr, spikeT, "shop", "shop@shop.gr", 40)
	fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
	if len(fs) != 1 || fs[0].Severity != "info" || !strings.Contains(fs[0].Message, "usual 9.0/h) · volume only") {
		t.Fatalf("a busy shop: %+v", fs)
	}
	// restarted mid-spike: the counters remember it, its messages are gone.
	// Nothing seen is not nothing abusive; an open finding does not rise
	for _, seen := range []int{0, 5} {
		tr = newTracker()
		tr.started = spikeT.Add(-time.Minute)
		seeLocal(tr, spikeT, "shop", "shop@shop.gr", seen)
		fs, _, _, _ = tr.evaluateWith(st, spikeT, nil, nil)
		if len(fs) != 1 || fs[0].Severity != "warning" || strings.Contains(fs[0].Message, "volume only") {
			t.Fatalf("%d of 60 messages seen: %+v", seen, fs)
		}
		fs, _, _, _ = tr.evaluateWith(st, spikeT, map[string]bool{"mail:script:shop": true}, nil)
		if len(fs) != 1 || fs[0].Severity != "info" {
			t.Fatalf("open, %d of 60 messages seen: %+v", seen, fs)
		}
	}
	tr = newTracker() // the same volume, bouncing: a tell
	for i := 0; i < 40; i++ {
		tr.outcomes["local:shop"] = append(tr.outcomes["local:shop"], outcome{at: spikeT, bounced: true})
	}
	fs, _, _, _ = tr.evaluateWith(st, spikeT, nil, nil)
	if len(fs) != 2 || fs[0].Severity != "warning" {
		t.Fatalf("bouncing: a warning: %+v", fs)
	}
}

// oionei (Dec 2026): a mailbox that rarely sends, writing its greetings from
// one Greek address with nothing bouncing, is listed, not paged. Any one of
// the conditions missing keeps the warning.
func TestGreetingsFromHomeAreNotAnAlert(t *testing.T) {
	withDomainOwners(t, "oio.gr: oio", "oio.edu.gr: oio")
	stubGeo(t, func(ip string) (string, uint) {
		if strings.HasPrefix(ip, "9.") {
			return "NL", 1
		}
		return "GR", 3
	})
	run := func(n int, from string, bounced int, ip func(int) string) (*tracker, *Store, []abuseFinding) {
		st := openTemp(t)
		addOut(t, st, "info@oio.gr", spikeT.Add(-time.Hour), n)
		tr := newTracker()
		tr.started = spikeT.Add(-3 * time.Hour)
		ts := spikeT.Add(-30 * time.Minute).Format("2006-01-02 15:04:05")
		for i := 0; i < 40; i++ {
			tr.observeExim(fmt.Sprintf("%s 1abc <= %s H=(x) [%s]:1 P=esmtpsa A=dovecot_login:info@oio.gr S=1 for c%d@gmail.com", ts, from, ip(i), i), spikeT)
			tr.outcomes["auth:info@oio.gr"] = append(tr.outcomes["auth:info@oio.gr"], outcome{at: spikeT.Add(-20 * time.Minute), bounced: i < bounced})
		}
		fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
		return tr, st, fs
	}
	home := func(int) string { return "79.1.1.1" }
	tr, st, fs := run(79, "info@oio.edu.gr", 1, home)
	if f := outFinding(t, fs); f == nil || f.Severity != "info" || !strings.Contains(f.Message, "(it rarely sends mail) · volume only · from one address in GR") {
		t.Fatalf("greetings from the office: %+v", fs)
	}
	// two hours on the messages are out of the context, not of the counters:
	// the open finding must not rise to a warning by itself
	later := spikeT.Add(100 * time.Minute)
	fs, _, _, _ = tr.evaluateWith(st, later, map[string]bool{"mail:out:info@oio.gr": true}, nil)
	if f := outFinding(t, fs); f != nil && f.Severity != "info" {
		t.Fatalf("no new evidence, no rise: %+v", f)
	}
	// some of the run as somebody else: the most common sender does not vouch
	// for the rest (read receipts, the empty sender, are no one else)
	for from, sev := range map[string]string{"x@gmail.com": "warning", "<>": "info"} {
		tr, st, _ := run(79, "info@oio.gr", 0, home)
		for i := 0; i < 10; i++ {
			tr.samples["auth:info@oio.gr"][i].from = from
		}
		fs, _, _, _ := tr.evaluateWith(st, spikeT, nil, nil)
		if f := outFinding(t, fs); f == nil || f.Severity != sev {
			t.Errorf("10 of 40 as %s: want %s: %+v", from, sev, fs)
		}
	}
	tr.started = spikeT.Add(-time.Hour) // restarted mid-run: part of it was never seen
	fs, _, _, _ = tr.evaluateWith(st, spikeT, nil, nil)
	if f := outFinding(t, fs); f == nil || f.Severity != "warning" {
		t.Fatalf("a run only partly seen is not judged: %+v", fs)
	}
	for name, tc := range map[string]struct {
		n, bounced int
		from       string
		ip         func(int) string
		sev        string
	}{
		"abroad":         {79, 0, "info@oio.gr", func(int) string { return "9.1.1.1" }, "warning"},
		"two addresses":  {79, 0, "info@oio.gr", func(i int) string { return fmt.Sprintf("79.1.1.%d", i%2+1) }, "warning"},
		"bouncing":       {79, 5, "info@oio.gr", home, "warning"},
		"another sender": {79, 0, "x@gmail.com", home, "warning"},
		"empty sender":   {79, 0, "<>", home, "warning"},
		"200 and more":   {200, 0, "info@oio.gr", home, "critical"},
	} {
		_, _, fs := run(tc.n, tc.from, tc.bounced, tc.ip)
		if f := outFinding(t, fs); f == nil || f.Severity != tc.sev {
			t.Errorf("%s: want %s: %+v", name, tc.sev, fs)
		}
	}
}

// seeLocal has the tracker read n messages of a site's scripts.
func seeLocal(tr *tracker, now time.Time, user, from string, n int) {
	ts := now.Add(-30 * time.Minute).Format("2006-01-02 15:04:05")
	for i := 0; i < n; i++ {
		tr.observeExim(fmt.Sprintf("%s 1abc%02d-0000000AAAA-0001 <= %s U=%s P=local S=1 for c%d@gmail.com", ts, i, from, user, i), now)
	}
}

// The HELO is the client's own words: an address in it is never the sender's.
func TestAuthedAddressIsNotTheHelo(t *testing.T) {
	for h, want := range map[string]string{
		"H=([79.1.1.1]) [9.1.1.1]:5":                "9.1.1.1",
		"H=ppp1.isp.gr ([192.168.1.5]) [9.1.1.1]:5": "9.1.1.1",
		"H=([IPv6:2a02:587::1]) [9.1.1.1]:5":        "9.1.1.1",
		"H=(pc) [9.1.1.1]:5":                        "9.1.1.1",
		"H=mx.isp.gr [9.1.1.1]:5":                   "9.1.1.1",
		"H=mx.isp.gr (pc) [2a02:587::1]:5":          "2a02:587::1",
		"H=[9.1.1.1]:5":                             "9.1.1.1",
	} {
		tr := newTracker()
		tr.observeExim(spikeT.Format("2006-01-02 15:04:05")+" 1abc <= a@x.gr "+h+" P=esmtpsa A=dovecot_login:a@x.gr S=1 for c@gmail.com", spikeT)
		if ss := tr.samples["auth:a@x.gr"]; len(ss) != 1 || ss[0].ip != want {
			t.Errorf("%s: want %s, got %+v", h, want, ss)
		}
	}
}
