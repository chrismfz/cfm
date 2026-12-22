package mailtraffic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/mailmeter"
	"cfm/internal/mailqueue"
)

// feedRep polls lines through the collector's exim path with reputation on.
func feedRep(t *testing.T, c *Collector, now time.Time, log string, lines ...string) {
	t.Helper()
	appendFile(t, log, strings.Join(lines, "\n")+"\n")
	c.pollFile(now, log, mailmeter.ParseEximLine, mailmeter.ParseEximDelivery, nil, eximRep)
}

func repSetup(t *testing.T) (*Collector, string, time.Time) {
	t.Helper()
	st := openTemp(t)
	log := filepath.Join(t.TempDir(), "exim_mainlog")
	writeFile(t, log, "")
	c := newCollector(st, "")
	now := time.Date(2026, 12, 10, 21, 30, 0, 0, time.UTC)
	c.pollFile(now, log, mailmeter.ParseEximLine, mailmeter.ParseEximDelivery, nil, eximRep) // EOF
	return c, log, now
}

func findView(vs []AbuseView, key string) *AbuseView {
	for i := range vs {
		if vs[i].Key == key {
			return &vs[i]
		}
	}
	return nil
}

func TestReputation_BlockedForwarderAttributed(t *testing.T) {
	c, log, now := repSetup(t)
	spam := `2026-12-10 21:20:50 1xbjhB-00000009rt2-1bo4 H=mail.spam.example [59.153.151.201]:50809 Warning: "SpamAssassin as vasiliki detected message as spam (40.3)"`
	arr := `2026-12-10 21:20:51 1xbjhB-00000009rt2-1bo4 <= spammer@spam.example H=mail.spam.example [59.153.151.201]:50809 P=esmtps S=5000`
	blk := `2026-12-10 21:20:55 1xbjhB-00000009rt2-1bo4 ** viki.kontogiorgi@hotmail.com (info@vasilikimedium.gr) <info@vasilikimedium.gr> R=dkim_lookuphost T=dkim_remote_forwarded_smtp H=hotmail-com.olc.protection.outlook.com [52.101.60.184] : SMTP error from remote mail server after RCPT TO:<viki.kontogiorgi@hotmail.com>: 550 5.7.1 Unfortunately, messages from [84.54.49.205] weren't sent. Please contact your Internet service provider since part of their network is on our block list (S3150).`
	feedRep(t, c, now, log, spam, arr, blk)

	vs := repFindings(c.st, c.rep, now, map[string]bool{}, map[string]bool{})
	v := findView(vs, "mail:blocked:microsoft_consumer")
	if v == nil || v.Type != TypeProviderBlocked || v.Severity != "critical" {
		t.Fatalf("want a critical blocked finding, got %+v", vs)
	}
	for _, want := range []string{"1 forwarded, 0 direct", "info@vasilikimedium.gr (forward) [vasiliki]", "S3150"} {
		if !strings.Contains(v.Message, want) {
			t.Errorf("message lacks %q: %s", want, v.Message)
		}
	}
	if strings.Contains(v.Message, "viki.kontogiorgi") {
		t.Errorf("the recipient's address must be redacted: %s", v.Message)
	}
	top, _ := c.st.repTop(bucketOf(now.Add(-time.Hour)), mailmeter.ProvMicrosoftConsumer, nil, 5)
	if len(top) != 1 || top[0].Score != 40.3 {
		t.Errorf("spam score not carried: %+v", top)
	}
}

// 300 retries of the same 5 messages are 300 attempts and 5 messages: no
// finding on retries alone; 10 messages are one finding, not one per retry.
func TestReputation_RetriesAreOneMessage(t *testing.T) {
	c, log, now := repSetup(t)
	var lines []string
	for i := 0; i < 300; i++ {
		id := fmt.Sprintf("1xbAAA-0000000AAAA-000%d", i%5)
		lines = append(lines, fmt.Sprintf(`2026-12-10 21:%02d:00 %s == someone%d@gmail.com R=dkim_lookuphost T=dkim_remote_smtp defer (-44) H=gmail-smtp-in.l.google.com [172.253.143.26]: SMTP error from remote mail server after end of data: 421-4.7.28 Gmail has detected an unusual rate of unsolicited mail.`, i%60, id, i%5))
	}
	feedRep(t, c, now, log, lines...)
	cnt, err := c.st.repCounts(bucketOf(now.Add(-time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	got := cnt[mailmeter.ProvGoogle][mailmeter.ClassThrottle]
	if got == nil || got.Attempts != 300 || got.Msgs != 5 {
		t.Fatalf("want 300 attempts / 5 msgs, got %+v", got)
	}
	if vs := repFindings(c.st, c.rep, now, map[string]bool{}, map[string]bool{}); len(vs) != 0 {
		t.Fatalf("5 messages retried 300 times are 5 messages: %+v", vs)
	}
	lines = lines[:0]
	for i := 5; i < 10; i++ {
		lines = append(lines, fmt.Sprintf(`2026-12-10 21:29:00 1xbAAA-0000000AAAA-000%d == someone%d@gmail.com R=dkim_lookuphost T=dkim_remote_smtp defer (-44) H=gmail-smtp-in.l.google.com [172.253.143.26]: SMTP error from remote mail server after end of data: 421-4.7.28 Gmail has detected an unusual rate of unsolicited mail.`, i, i))
	}
	feedRep(t, c, now, log, lines...)
	vs := repFindings(c.st, c.rep, now, map[string]bool{}, map[string]bool{})
	n := 0
	for _, v := range vs {
		if v.Type == TypeProviderThrottled {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want one throttled finding, got %d: %+v", n, vs)
	}
}

func TestReputation_ThrottleBelowThresholdIsQuiet(t *testing.T) {
	c, log, now := repSetup(t)
	var lines []string
	for i := 0; i < 4; i++ {
		lines = append(lines, fmt.Sprintf(`2026-12-10 21:20:%02d 1xbCCC-0000000CCCC-00%02d == y@yahoo.gr R=dkim_lookuphost T=dkim_remote_smtp defer (-46) H=mx-aol.mail.gm0.yahoodns.net [67.195.228.86]: SMTP error from remote mail server after pipelined MAIL FROM:<x@earth.myip.gr> SIZE=8937: 421 4.7.0 [TSS04] Messages from 84.54.49.203 temporarily deferred due to unexpected volume or user complaints`, i, i))
	}
	feedRep(t, c, now, log, lines...)
	if vs := repFindings(c.st, c.rep, now, map[string]bool{}, map[string]bool{}); len(vs) != 0 {
		t.Fatalf("4 messages are under the threshold: %+v", vs)
	}
	// an OPEN finding stays open down to half
	if vs := repFindings(c.st, c.rep, now, map[string]bool{"mail:throttled:yahoo_aol": true}, map[string]bool{}); findView(vs, "mail:throttled:yahoo_aol") != nil {
		t.Fatalf("4 messages are under half of 10 / 20 too: %+v", vs)
	}
	SetRepConfig(RepConfig{ThrottlePerHour: 4})
	defer SetRepConfig(RepConfig{})
	if vs := repFindings(c.st, c.rep, now, map[string]bool{}, map[string]bool{}); findView(vs, "mail:throttled:yahoo_aol") == nil {
		t.Fatalf("a lowered threshold opens it: %+v", vs)
	}
}

func TestReputation_OtherProvidersNeverAlert(t *testing.T) {
	c, log, now := repSetup(t)
	feedRep(t, c, now, log, `2026-12-10 21:20:00 1xbDDD-0000000DDDD-0001 ** a@small.gr R=dkim_lookuphost T=dkim_remote_smtp H=mx.small.gr [1.2.3.4]: SMTP error from remote mail server after RCPT TO:<a@small.gr>: 554 5.7.1 Service unavailable; Client host [84.54.49.205] blocked using zen.spamhaus.org`)
	if vs := repFindings(c.st, c.rep, now, map[string]bool{}, map[string]bool{}); len(vs) != 0 {
		t.Fatalf("a small receiver's block is counted, not alerted: %+v", vs)
	}
	rep, err := c.st.ReputationView(now, 24, 10)
	if err != nil || len(rep.Providers) != 1 || rep.Providers[0].Provider != mailmeter.ProvOther {
		t.Fatalf("view: %+v %v", rep, err)
	}
}

func TestReputation_BlockedStaysOpenThenCloses(t *testing.T) {
	c, log, now := repSetup(t)
	feedRep(t, c, now, log, `2026-12-10 21:20:00 1xbEEE-0000000EEEE-0001 ** z@bigpond.com R=dkim_lookuphost T=dkim_remote_smtp H=extmail.bigpond.com [203.42.40.138] : SMTP error from remote mail server after initial connection: 550-5.7.1 Connection refused - IB115. 84.54.49.200 is blacklisted.`)
	open := map[string]bool{"mail:blocked:telstra": true}
	if v := findView(repFindings(c.st, c.rep, now.Add(3*time.Hour), open, map[string]bool{}), "mail:blocked:telstra"); v == nil {
		t.Fatal("an open block stays open while one came within 6h")
	}
	if v := findView(repFindings(c.st, c.rep, now.Add(8*time.Hour), open, map[string]bool{}), "mail:blocked:telstra"); v != nil {
		t.Fatalf("no block for over 6h: resolved, got %+v", v)
	}
}

func TestBackscatterFindings(t *testing.T) {
	now := time.Now()
	defer func(f func() (mailqueue.Report, bool)) { queueReport = f }(queueReport)
	set := func(stuck int) {
		queueReport = func() (mailqueue.Report, bool) {
			return mailqueue.Report{MTA: "exim", MeasuredAt: now, Total: 200, Parsed: 200,
				Bounces: mailqueue.BounceStat{Total: stuck + 40, Frozen: 40, Stuck: stuck,
					TopDomains: []mailqueue.DomCount{{Domain: "h-server.shop", Count: 12}}}}, true
		}
	}
	set(31)
	vs := backscatterFindings(now, map[string]bool{}, map[string]bool{})
	if len(vs) != 1 || vs[0].Type != TypeBackscatter || !strings.Contains(vs[0].Message, "h-server.shop ×12") || !strings.Contains(vs[0].Message, "(not run)") {
		t.Fatalf("want a backscatter finding: %+v", vs)
	}
	set(20)
	if vs := backscatterFindings(now, map[string]bool{}, map[string]bool{}); len(vs) != 0 {
		t.Fatalf("20 is under 30: %+v", vs)
	}
	if vs := backscatterFindings(now, map[string]bool{"mail:backscatter": true}, map[string]bool{}); len(vs) != 1 {
		t.Fatalf("an open one stays down to 15: %+v", vs)
	}
	// 40 frozen bounces alone (cPanel's normal state) are no finding
	set(0)
	if vs := backscatterFindings(now, map[string]bool{}, map[string]bool{}); len(vs) != 0 {
		t.Fatalf("frozen bounces alone: %+v", vs)
	}
}

// One provider's flood of identities never folds another provider's into
// "(other)": the cap is per (provider, class).
func TestRepIdentCapIsPerProviderClass(t *testing.T) {
	d := newRepDelta()
	for i := 0; i < repMaxIdentsPerPoll+10; i++ {
		d.addIdent(identKey{"google", "throttle", IdentSender, fmt.Sprintf("s%d@x.gr", i)}, "", 0, true)
	}
	d.addIdent(identKey{"microsoft_consumer", "block", IdentForwarder, "info@shop.gr"}, "shop", 0, true)
	if d.Idents[identKey{"microsoft_consumer", "block", IdentForwarder, "info@shop.gr"}] == nil {
		t.Fatal("hotmail forwarder folded into (other) by google's flood")
	}
	if c := d.Idents[identKey{"google", "throttle", IdentSender, "(other)"}]; c == nil || c.Attempts != 10 {
		t.Fatalf("google overflow: %+v", c)
	}
}

// A full map loses its oldest entries, never all of them.
func TestEvictOldest(t *testing.T) {
	T := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	m := map[string]time.Time{}
	for i := 0; i < 8; i++ {
		m[fmt.Sprint(i)] = T.Add(time.Duration(i) * time.Minute)
	}
	evictOldest(m, 2, func(t time.Time) time.Time { return t })
	if len(m) != 6 || m["0"] != (time.Time{}) || m["1"] != (time.Time{}) {
		t.Fatalf("evicted wrong entries: %v", m)
	}
	if _, ok := m["7"]; !ok {
		t.Fatal("newest entry evicted")
	}
}

const alignDefer = `2026-12-10 21:2%d:00 %s == shop@gmail.com R=dkim_lookuphost T=dkim_remote_smtp defer (-46) H=gmail-smtp-in.l.google.com [172.253.143.26]: SMTP error from remote mail server after end of data: 421-4.7.32 Your email has been rate limited because the From: header (RFC5322)\\n421-4.7.32 in this message isn't aligned with either the authenticated SPF or\\n421-4.7.32 DKIM organizational domain.`

// rigel, 22 Dec 2026: the alert named "(unknown)" and an attempt count. It
// must say who sends with a wrong From:, whose forwarder is limited and who
// writes to the provider most, and still know them after a restart.
func TestReputation_ThrottledSaysWhoAndSurvivesARestart(t *testing.T) {
	c, log, now := repSetup(t)
	orig := eximSpoolInput
	eximSpoolInput = t.TempDir()
	t.Cleanup(func() { eximSpoolInput = orig })
	const bad = "1xfAAA-0000000AAAA-0001"
	if err := os.MkdirAll(filepath.Join(eximSpoolInput, "A"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(eximSpoolInput, "A", bad+"-H"), bad+"-H\nshopuser 1001 1001\n\n031T To: shop@gmail.com\n062F From: \"a@decoy.example\"\n\t<Parts@Gmail.com>\n020  Subject: From: no@no.no\n")
	lines := []string{
		`2026-12-10 21:20:00 ` + bad + ` <= shopuser@host.example U=shopuser P=local S=1 for shop@gmail.com`,
		fmt.Sprintf(alignDefer, 0, bad),
	}
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("1xfBBB-0000000BBBB-00%02d", i)
		lines = append(lines, `2026-12-10 21:21:00 `+id+` <= x@out.example H=mx.out.example [59.153.151.201]:5 P=esmtps S=5`,
			`2026-12-10 21:21:05 `+id+` == me@gmail.com (info@shop.gr) <info@shop.gr> R=dkim_lookuphost T=dkim_remote_forwarded_smtp defer (-44) H=gmail-smtp-in.l.google.com [172.253.143.26]: SMTP error from remote mail server after end of data: 421-4.7.28 Gmail has detected an unusual rate of unsolicited mail.`)
	}
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("1xfCCC-0000000CCCC-00%02d", i)
		lines = append(lines, `2026-12-10 21:22:00 `+id+` <= news@big.gr H=(x) [1.1.1.1]:1 P=esmtpsa A=dovecot_login:news@big.gr S=1 for c@gmail.com`,
			`2026-12-10 21:22:05 `+id+` => c@gmail.com R=dkim_lookuphost T=dkim_remote_smtp H=gmail-smtp-in.l.google.com [172.253.143.26] C="250 2.0.0 OK"`)
	}
	feedRep(t, c, now, log, lines...)
	v := findView(repFindings(c.st, c.rep, now, nil, map[string]bool{}), "mail:throttled:google")
	if v == nil {
		t.Fatal("11 messages held back in the last 2h is a finding")
	}
	for _, want := range []string{"11 messages in 24h", "wrong From/SPF/DKIM (1): shopuser as parts@gmail.com ×1", "rate limited: 10", "forwarders: info@shop.gr ×10", "most mail to google: news@big.gr ×3"} {
		if !strings.Contains(v.Message, want) {
			t.Errorf("message lacks %q: %s", want, v.Message)
		}
	}

	// a new collector on the same store: the retry is no new message, its sender known
	c2 := newCollector(c.st, "")
	c2.rep = newRepTracker()
	if err := c.st.loadRepMsgs(c2.rep, now); err != nil {
		t.Fatal(err)
	}
	feedRep(t, c2, now, log, fmt.Sprintf(alignDefer, 9, bad))
	cnt, _ := c.st.repCounts(bucketOf(now.Add(-time.Hour)))
	if got := cnt[mailmeter.ProvGoogle][mailmeter.ClassAuth]; got == nil || got.Attempts != 2 || got.Msgs != 1 {
		t.Fatalf("a retry after a restart is the same message: %+v", got)
	}
	top, _ := c.st.repTop(0, mailmeter.ProvGoogle, []string{mailmeter.ClassAuth}, 9)
	for _, i := range top {
		if i.Ident == identUnknown {
			t.Fatalf("its sender is known after a restart: %+v", top)
		}
	}
}

// A database from before messages were counted per identity opens and counts.
func TestOpenMigratesAnOlderReputationTable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mt.db")
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`ALTER TABLE mail_rep_ident DROP COLUMN msgs; DROP TABLE mail_rep_msg;
		INSERT INTO mail_rep_ident(bucket,grp,class,kind,ident,attempts) VALUES(1,'google','throttle','sender','old@x.gr',7)`); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if st, err = Open(p); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	top, err := st.repTop(0, "google", nil, 5)
	if err != nil || len(top) != 1 || identLabel(top[0]) != "old@x.gr ×7" {
		t.Fatalf("%+v %v", top, err)
	}
}

func TestSpoolFromRefusesOddIDs(t *testing.T) {
	for _, id := range []string{"", "../../etc/passwd", "1xfAAA-0000000AAAA-0009"} {
		if got := spoolFrom(id); got != "" {
			t.Errorf("%q: %q", id, got)
		}
	}
}

// The same message rate limited on one try and refused for its From: on the
// next is one message held back, in the threshold and in the headline.
func TestReputation_AMessageRefusedInTwoWaysIsOne(t *testing.T) {
	c, log, now := repSetup(t)
	var lines []string
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("1xfDDD-0000000DDDD-00%02d", i)
		lines = append(lines, `2026-12-10 21:20:00 `+id+` == me@gmail.com R=dkim_lookuphost T=dkim_remote_smtp defer (-44) H=gmail-smtp-in.l.google.com [172.253.143.26]: SMTP error from remote mail server after end of data: 421-4.7.28 Gmail has detected an unusual rate of unsolicited mail.`,
			fmt.Sprintf(alignDefer, 5, id))
	}
	feedRep(t, c, now, log, lines...)
	if v := findView(repFindings(c.st, c.rep, now, nil, map[string]bool{}), "mail:throttled:google"); v != nil {
		t.Fatalf("6 messages are under 10: %s", v.Message)
	}
	SetRepConfig(RepConfig{ThrottlePerHour: 6})
	defer SetRepConfig(RepConfig{})
	v := findView(repFindings(c.st, c.rep, now, nil, map[string]bool{}), "mail:throttled:google")
	if v == nil || !strings.Contains(v.Message, "6 messages in 24h, 6 of them in the last 2h") {
		t.Fatalf("want 6 messages: %+v", v)
	}
	rep, err := c.st.ReputationView(now, 24, 5)
	if err != nil || len(rep.Providers) != 1 || rep.Providers[0].Status != "throttled" {
		t.Fatalf("the view judges the same count: %+v %v", rep, err)
	}
}
