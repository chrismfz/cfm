package mailmeter

import "testing"

// Lines from the fleet's mainlogs, 2026-12-08..10 (docs/mail-deliverability.md).
const (
	fxS3150Forward = `2026-12-10 21:20:55 1xbjhB-00000009rt2-1bo4 ** viki.kontogiorgi@hotmail.com (info@vasilikimedium.gr) <info@vasilikimedium.gr> R=dkim_lookuphost T=dkim_remote_forwarded_smtp H=hotmail-com.olc.protection.outlook.com [52.101.60.184] X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=yes : SMTP error from remote mail server after RCPT TO:<viki.kontogiorgi@hotmail.com>: 550 5.7.1 Unfortunately, messages from [84.54.49.205] weren't sent. Please contact your Internet service provider since part of their network is on our block list (S3150). You can also refer your provider to http://mail.live.com/mail/troubleshooting.aspx#errors. [Name=Protocol Filter Agent][AGT=PFA][MxId=11BA7DF8C1D3C9C9] [AM2PEPF0001C711.eurprd05.prod.outlook.com 2026-12-10T19:20:55.123Z 08DE36C0E1A2B3C4]`
	fxGmailRate    = `2026-12-09 10:01:02 1xbAAA-0000000AAAA-0001 == someone@gmail.com R=dkim_lookuphost T=dkim_remote_smtp defer (-44) H=gmail-smtp-in.l.google.com [172.253.143.26]: SMTP error from remote mail server after end of data: 421-4.7.28 Gmail has detected an unusual rate of unsolicited mail. To protect\n421-4.7.28 our users from spam, mail has been temporarily rate limited. For more\n421 4.7.28 information, go to https://support.google.com/mail/answer/188131 - gsmtp`
	fxGmailDKIM    = `2026-12-09 10:02:03 1xbBBB-0000000BBBB-0002 == x@gmail.com (all@stereotiki.gr) <all@stereotiki.gr> R=dkim_lookuphost T=dkim_remote_forwarded_smtp defer (-44) H=alt4.gmail-smtp-in.l.google.com [192.178.158.27]: SMTP error from remote mail server after end of data: 421-4.7.28 Gmail has detected an unusual rate of mail originating from your DKIM\n421-4.7.28 domain [dewesoft-cn.com      36]. To protect our users from spam, mail\n421 4.7.28 has been temporarily rate limited. - gsmtp`
	fxYahoo        = `2026-12-09 11:00:00 1xbCCC-0000000CCCC-0003 == y@yahoo.gr R=dkim_lookuphost T=dkim_remote_smtp defer (-46) H=mx-aol.mail.gm0.yahoodns.net [67.195.228.86]: SMTP error from remote mail server after pipelined MAIL FROM:<x@earth.myip.gr> SIZE=8937: 421 4.7.0 [TSS04] Messages from 84.54.49.203 temporarily deferred due to unexpected volume or user complaints - 4.16.55.1; see https://postmaster.yahooinc.com/error-codes`
	fxTelstra      = `2026-12-09 12:00:00 1xbDDD-0000000DDDD-0004 ** z@bigpond.com R=dkim_lookuphost T=dkim_remote_smtp H=extmail.bigpond.com [203.42.40.138] : SMTP error from remote mail server after initial connection: 550-5.7.1 Connection refused - IB115. 84.54.49.200 is blacklisted.`
	fxM365OK       = `2026-12-10 14:35:11 1xbdMV-00000005qZf-06sY => a@company.gr R=dkim_lookuphost T=dkim_remote_smtp H=company-gr.mail.protection.outlook.com [52.101.1.1] X=TLS1.3:TLS_AES_256_GCM_SHA384:256 CV=yes C="250 2.6.0 <x@y> [InternalId=1] Queued mail for delivery"`
	fxIPv6Gmail    = `2026-12-10 14:32:52 1xbdKN-00000005pJ8-0nm2 => rodonadv@gmail.com R=dkim_lookuphost T=dkim_remote_smtp H=gmail-smtp-in.l.google.com [2a00:1450:4013:c00::1a] TFO X=TLS1.3:TLS_AES_256_GCM_SHA384:256:x25519 CV=yes C="250 2.0.0 OK  1796905972 - gsmtp"`
	fxUnknownUser  = `2026-12-10 15:00:00 1xbEEE-0000000EEEE-0005 ** nobody@gmail.com R=dkim_lookuphost T=dkim_remote_smtp H=gmail-smtp-in.l.google.com [142.251.127.27]: SMTP error from remote mail server after RCPT TO:<nobody@gmail.com>: 550-5.1.1 The email account that you tried to reach does not exist.`
	fxDMARC        = `2026-12-10 15:01:00 1xbFFF-0000000FFFF-0006 ** a@gmail.com R=dkim_lookuphost T=dkim_remote_smtp H=gmail-smtp-in.l.google.com [142.251.127.27]: SMTP error from remote mail server after end of data: 550-5.7.26 Unauthenticated email from shop.gr is not accepted due to domain's DMARC policy.`
	fxRetryWait    = `2026-12-10 15:02:00 1xbGGG-0000000GGGG-0007 == a@gmail.com R=dkim_lookuphost T=dkim_remote_smtp defer (-54): retry time not reached for any host for 'gmail.com'`
)

func TestParseEximAttempt(t *testing.T) {
	cases := []struct {
		name, line          string
		group, class        string
		fwd                 bool
		forwarder, dkim, id string
	}{
		{"S3150 via a forwarder", fxS3150Forward, ProvMicrosoftConsumer, ClassBlock, true, "info@vasilikimedium.gr", "", "1xbjhB-00000009rt2-1bo4"},
		{"Gmail 4.7.28 multi-line", fxGmailRate, ProvGoogle, ClassThrottle, false, "", "", "1xbAAA-0000000AAAA-0001"},
		{"Gmail per-DKIM-domain", fxGmailDKIM, ProvGoogle, ClassThrottle, true, "all@stereotiki.gr", "dewesoft-cn.com", "1xbBBB-0000000BBBB-0002"},
		{"Yahoo TSS04", fxYahoo, ProvYahooAOL, ClassThrottle, false, "", "", "1xbCCC-0000000CCCC-0003"},
		{"Telstra IB115", fxTelstra, ProvTelstra, ClassBlock, false, "", "", "1xbDDD-0000000DDDD-0004"},
		{"M365 delivered", fxM365OK, ProvMicrosoft365, ClassDelivered, false, "", "", "1xbdMV-00000005qZf-06sY"},
		{"IPv6 host delivered", fxIPv6Gmail, ProvGoogle, ClassDelivered, false, "", "", "1xbdKN-00000005pJ8-0nm2"},
		{"unknown user", fxUnknownUser, ProvGoogle, ClassRecipient, false, "", "", "1xbEEE-0000000EEEE-0005"},
		{"DMARC 5.7.26", fxDMARC, ProvGoogle, ClassAuth, false, "", "", "1xbFFF-0000000FFFF-0006"},
	}
	for _, c := range cases {
		a, ok := ParseEximAttempt(c.line)
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		if a.Group != c.group || a.Class != c.class || a.Forwarded != c.fwd || a.Forwarder != c.forwarder || a.DKIMDomain != c.dkim || a.MsgID != c.id {
			t.Errorf("%s: got group=%q class=%q fwd=%v forwarder=%q dkim=%q id=%q", c.name, a.Group, a.Class, a.Forwarded, a.Forwarder, a.DKIMDomain, a.MsgID)
		}
	}
	if _, ok := ParseEximAttempt(fxRetryWait); ok {
		t.Error("a retry-wait defer is no attempt")
	}
}

func TestReputationProvider(t *testing.T) {
	for host, want := range map[string]string{
		"hotmail-com.olc.protection.outlook.com": ProvMicrosoftConsumer,
		"hotmail.com":                            ProvMicrosoftConsumer, // no host answered: recipient domain
		"acme-gr.mail.protection.outlook.com":    ProvMicrosoft365,
		"acme.mx.microsoft":                      ProvMicrosoft365,
		"aspmx.l.google.com":                     ProvGoogle,
		"mta5.am0.yahoodns.net":                  ProvYahooAOL,
		"mtaproxy1.yahoo.cloud":                  ProvYahooAOL,
		"mx01.mail.icloud.com":                   ProvApple,
		"extmail.bigpond.com":                    ProvTelstra,
		"mx.otenet.gr":                           ProvOther,
		"notgoogle.com.evil.net":                 ProvOther,
		"":                                       ProvOther,
	} {
		if got := ReputationProvider(host); got != want {
			t.Errorf("%q: got %q want %q", host, got, want)
		}
	}
}

func TestReasonClass(t *testing.T) {
	for reason, want := range map[string]string{
		"550 5.7.1 Service unavailable, Client host [1.2.3.4] blocked using Spamhaus":                  ClassBlock,
		"554 5.7.1 1.2.3.4 listed at b.barracudacentral.org":                                           ClassBlock,
		"550 5.7.511 Access denied, banned sending IP [1.2.3.4]":                                       ClassBlock,
		"451 4.7.650 The mail server [1.2.3.4] has been temporarily rate limited":                      ClassThrottle,
		"421 4.7.0 [TSS09] All messages from 1.2.3.4 will be permanently deferred":                     ClassThrottle,
		"550 5.7.1 Email rejected per DMARC policy for shop.gr":                                        ClassAuth,
		"421-4.7.32 Your email has been rate limited because the From: header (RFC5322) isn't aligned": ClassAuth,
		"421-4.7.27 Your email has been rate limited because SPF authentication didn't pass":           ClassAuth,
		"421-4.7.28 mail sent from your domain has been temporarily rate limited":                      ClassThrottle,
		"550 5.7.27 sender not authorized to send":                                                     ClassAuth,
		"550 5.1.1 <a@b>: Recipient address rejected: User unknown in virtual mailbox":                 ClassRecipient,
		"452 4.2.2 The email account that you tried to reach is over quota":                            ClassOther,
		"Connection timed out": ClassOther,
		// a domain in the message on a domain list: the sender's content, not our IP
		"554 5.7.1 Rejected: domain present in the Spamhaus DBL, see https://www.spamhaus.org/query/dbl?domain=x.gr": ClassOther,
		"550 5.7.1 blocked using multi.uribl.com": ClassOther,
	} {
		if got := ReasonClass(reason); got != want {
			t.Errorf("%q: got %q want %q", reason, got, want)
		}
	}
}

func TestParsePostfixAttempt(t *testing.T) {
	// mailer1's maillog (Debian 13 Postfix, maillog_file)
	def := `Dec 10 21:30:01 mailer1 postfix/smtp[1234]: 4F1A2B3C4D: to=<x@gmail.com>, relay=gmail-smtp-in.l.google.com[142.251.127.27]:25, delay=1.2, delays=0.1/0/0.5/0.6, dsn=4.7.28, status=deferred (host gmail-smtp-in.l.google.com[142.251.127.27] said: 421-4.7.28 Gmail has detected an unusual rate of unsolicited mail (in reply to end of DATA command))`
	bnc := `Dec 10 21:31:01 mailer1 postfix/smtp[1235]: 5A1A2B3C4D: to=<x@hotmail.com>, relay=hotmail-com.olc.protection.outlook.com[52.101.60.184]:25, delay=1, delays=0/0/0.5/0.5, dsn=5.7.1, status=bounced (host hotmail-com.olc.protection.outlook.com[52.101.60.184] said: 550 5.7.1 Unfortunately, messages from [5.222.70.76] weren't sent. (S3150) (in reply to RCPT TO command))`
	snt := `Dec 10 21:32:01 mailer1 postfix/smtp[1236]: 6A1A2B3C4D: to=<x@hotmail.com>, relay=hotmail-com.olc.protection.outlook.com[52.101.60.184]:25, delay=1, delays=0/0/0.5/0.5, dsn=2.6.0, status=sent (250 2.6.0 <id@x> [InternalId=1] Queued mail for delivery)`
	for _, c := range []struct {
		line, id, group, class string
	}{
		{def, "4F1A2B3C4D", ProvGoogle, ClassThrottle},
		{bnc, "5A1A2B3C4D", ProvMicrosoftConsumer, ClassBlock},
		{snt, "6A1A2B3C4D", ProvMicrosoftConsumer, ClassDelivered},
	} {
		a, ok := ParsePostfixAttempt(c.line)
		if !ok || a.MsgID != c.id || a.Group != c.group || a.Class != c.class || a.Forwarded {
			t.Errorf("%s: ok=%v got %+v", c.id, ok, a)
		}
	}
	o, ok := ParsePostfixOrigin(`Dec 10 21:29:59 mailer1 postfix/qmgr[99]: 4F1A2B3C4D: from=<Shop@Example.GR>, size=1234, nrcpt=1 (queue active)`)
	if !ok || o.MsgID != "4F1A2B3C4D" || o.Sender != "shop@example.gr" {
		t.Errorf("postfix origin: %+v %v", o, ok)
	}
}

func TestParseEximOrigin(t *testing.T) {
	arr := `2026-12-10 14:32:50 1xbdKN-00000005pJ8-0nm2 <= sales@vol2.gr H=localhost (vol2.gr) [127.0.0.1]:41234 P=esmtpa A=dovecot_login:sales@vol2.gr S=2345 id=x@vol2.gr T="Order 123" for a@gmail.com`
	loc := `2026-12-10 14:33:00 1xbdKO-00000005pJ9-0aaa <= eshop@romylos.gr U=romylos P=local S=999 T="Your order" for b@gmail.com`
	bnc := `2026-12-10 21:21:00 1xbjhC-00000009rt3-2aaa <= <> R=1xbjhB-00000009rt2-1bo4 U=mailnull P=local S=3000 T="Mail delivery failed: returning message to sender"`
	spam := `2026-12-10 14:34:24 1xbdLq-00000005pmU-3oU1 H=mail.verginabeer.cam [59.153.151.201]:50809 Warning: "SpamAssassin as taurus detected message as spam (21.2)"`
	for _, c := range []struct {
		line                    string
		id, sender, user, score string
	}{
		{arr, "1xbdKN-00000005pJ8-0nm2", "sales@vol2.gr", "", ""},
		{loc, "1xbdKO-00000005pJ9-0aaa", "eshop@romylos.gr", "romylos", ""},
		{bnc, "1xbjhC-00000009rt3-2aaa", "", "mailnull", ""},
		{spam, "1xbdLq-00000005pmU-3oU1", "", "taurus", "21.2"},
	} {
		o, ok := ParseEximOrigin(c.line)
		if !ok || o.MsgID != c.id || o.Sender != c.sender || o.User != c.user || o.SpamScore != c.score {
			t.Errorf("%s: ok=%v got %+v", c.id, ok, o)
		}
	}
	if _, ok := ParseEximOrigin(fxGmailRate); ok {
		t.Error("a delivery line is no origin")
	}
}
