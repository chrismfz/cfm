package firewall

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"cfm/internal/config"
)

func smtpState(chains, sets, counters []string) SMTPBlockState {
	m := func(l []string) map[string]bool {
		out := map[string]bool{}
		for _, s := range l {
			out[s] = true
		}
		return out
	}
	return SMTPBlockState{Chains: m(chains), Sets: m(sets), Counters: m(counters)}
}

func TestSMTPBlockScript_OnMatchesOnlySMTPPorts(t *testing.T) {
	cfg := &config.SMTPBlockConfig{Enabled: true, AllowLocal: true, AllowUIDs: []uint32{47, 1001, 47}, AllowGIDs: []uint32{12}}
	s := SMTPBlockScript(cfg, smtpState(nil, nil, nil))
	for _, want := range []string{
		"add chain inet cfm smtpblock { type filter hook output priority -100; policy accept; }",
		"flush chain inet cfm smtpblock",
		"add element inet cfm smtp_ports { 25, 465, 587 }",
		"add element inet cfm smtp_allow_uids { 0, 47, 1001 }",
		"add element inet cfm smtp_allow_gids { 12 }",
		"add rule inet cfm smtpblock ip daddr @self_v4 tcp dport @smtp_ports accept",
		"add rule inet cfm smtpblock ip6 daddr @self_v6 tcp dport @smtp_ports accept",
		"add rule inet cfm smtpblock ct state new tcp dport @smtp_ports counter name smtpblock_denied reject with tcp reset",
	} {
		if !strings.Contains(s, want+"\n") {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	// Every rule of the chain matches the SMTP ports: never a bare drop
	// (the nftlib engine's old rule dropped every outgoing packet).
	for _, ln := range strings.Split(s, "\n") {
		if strings.HasPrefix(ln, "add rule ") && !strings.Contains(ln, "tcp dport @smtp_ports") {
			t.Errorf("rule without the SMTP port match: %q", ln)
		}
		if strings.Contains(ln, "@cfm:") {
			t.Errorf("rule names a set as @cfm:… (nft refuses it): %q", ln)
		}
	}
	if strings.Contains(s, "smtp_redir") {
		t.Errorf("block mode touches smtp_redir with no such chain:\n%s", s)
	}
}

func TestSMTPBlockScript_AllowLocalOffHasNoSelfAccept(t *testing.T) {
	s := SMTPBlockScript(&config.SMTPBlockConfig{Enabled: true}, smtpState(nil, nil, nil))
	if strings.Contains(s, "@self_v4") || strings.Contains(s, "127.0.0.0/8") {
		t.Errorf("SMTP_ALLOWLOCAL = 0 still accepts local destinations:\n%s", s)
	}
	if strings.Contains(s, "add element inet cfm smtp_allow_gids") {
		t.Errorf("no gids, yet an empty element add:\n%s", s)
	}
}

func TestSMTPBlockScript_ExistingChainIsNotRedeclared(t *testing.T) {
	s := SMTPBlockScript(&config.SMTPBlockConfig{Enabled: true}, smtpState([]string{"smtpblock"}, nil, nil))
	if strings.Contains(s, "add chain inet cfm smtpblock") {
		t.Errorf("existing chain declared again:\n%s", s)
	}
	if !strings.Contains(s, "flush chain inet cfm smtpblock\n") {
		t.Errorf("existing chain not flushed before its rules:\n%s", s)
	}
}

func TestSMTPBlockScript_RedirectReplacesBlock(t *testing.T) {
	cfg := &config.SMTPBlockConfig{Enabled: true, Redirect: true, RedirectPort: 2525}
	s := SMTPBlockScript(cfg, smtpState([]string{"smtpblock", "input"}, nil, nil))
	for _, want := range []string{
		"flush chain inet cfm smtpblock",
		"delete chain inet cfm smtpblock",
		"add chain inet cfm smtp_redir { type nat hook output priority 0; policy accept; }",
		"add rule inet cfm smtp_redir ct state new tcp dport @smtp_ports counter name smtpblock_denied redirect to :2525",
	} {
		if !strings.Contains(s, want+"\n") {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	if strings.Index(s, "delete chain inet cfm smtpblock") > strings.Index(s, "add chain inet cfm smtp_redir") {
		t.Errorf("the old chain should go first:\n%s", s)
	}
	if strings.Contains(s, "reject") {
		t.Errorf("redirect mode rejects:\n%s", s)
	}
}

func TestSMTPBlockScript_OffRemovesOnlyWhatIsThere(t *testing.T) {
	if s := SMTPBlockScript(&config.SMTPBlockConfig{}, smtpState([]string{"input"}, []string{"self_v4"}, []string{"synrate_v4"})); s != "" {
		t.Fatalf("nothing of the block present, yet a script:\n%s", s)
	}
	if s := SMTPBlockScript(nil, smtpState(nil, nil, nil)); s != "" {
		t.Fatalf("nil config, nothing present, yet a script:\n%s", s)
	}
	st := smtpState([]string{"smtpblock", "input"}, []string{"smtp_ports", "smtp_allow_uids", "self_v4"}, []string{"smtpblock_denied"})
	s := SMTPBlockScript(&config.SMTPBlockConfig{}, st)
	want := "flush chain inet cfm smtpblock\n" +
		"delete chain inet cfm smtpblock\n" +
		"delete set inet cfm smtp_ports\n" +
		"delete set inet cfm smtp_allow_uids\n" +
		"delete counter inet cfm smtpblock_denied\n"
	if s != want {
		t.Fatalf("off script:\n%s\nwant:\n%s", s, want)
	}
}

func TestApplySMTPBlockScript_UnknownStateWritesNothing(t *testing.T) {
	ran := 0
	exec := func(string) error { ran++; return nil }
	ok := func() (map[string]bool, bool) { return map[string]bool{"smtpblock": true}, true }
	read := func(time.Duration, ...string) (string, error) { return "", nil }
	counters := func() (map[string]bool, error) { return map[string]bool{}, nil }

	for name, r := range map[string]SMTPBlockReads{
		"chains":   {Chains: func() (map[string]bool, bool) { return nil, false }, Read: read, Counters: counters},
		"sets":     {Chains: ok, Read: func(time.Duration, ...string) (string, error) { return "", errors.New("boom") }, Counters: counters},
		"counters": {Chains: ok, Read: read, Counters: func() (map[string]bool, error) { return nil, errors.New("boom") }},
	} {
		if err := ApplySMTPBlockScript(&config.SMTPBlockConfig{}, r, exec); err == nil {
			t.Errorf("%s unreadable: no error", name)
		}
	}
	if ran != 0 {
		t.Fatalf("an unread state ran %d scripts", ran)
	}
}

func TestApplySMTPBlockScript_RetriesOnceFromAFreshRead(t *testing.T) {
	reads := 0
	r := SMTPBlockReads{
		Chains:   func() (map[string]bool, bool) { reads++; return map[string]bool{}, true },
		Read:     func(time.Duration, ...string) (string, error) { return "", nil },
		Counters: func() (map[string]bool, error) { return map[string]bool{}, nil },
	}
	calls := 0
	err := ApplySMTPBlockScript(&config.SMTPBlockConfig{Enabled: true}, r, func(string) error {
		calls++
		if calls == 1 {
			return errors.New("refused")
		}
		return nil
	})
	if err != nil || calls != 2 || reads != 2 {
		t.Fatalf("err=%v calls=%d reads=%d, want nil 2 2", err, calls, reads)
	}
	calls = 0
	err = ApplySMTPBlockScript(&config.SMTPBlockConfig{Enabled: true}, r, func(string) error { calls++; return errors.New("refused") })
	if err == nil || calls != 2 {
		t.Fatalf("always refused: err=%v calls=%d, want an error after 2", err, calls)
	}
	// Out of time: no second 30 s wait on the config load's path.
	calls = 0
	err = ApplySMTPBlockScript(&config.SMTPBlockConfig{Enabled: true}, r, func(string) error {
		calls++
		return fmt.Errorf("nft -f: signal: killed: %w", context.DeadlineExceeded)
	})
	if !errors.Is(err, context.DeadlineExceeded) || calls != 1 {
		t.Fatalf("timed out: err=%v calls=%d, want the deadline after 1", err, calls)
	}
}

func TestSelfSetTracker(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	tr := SelfSetTracker{now: func() time.Time { return clock }}
	writes := 0
	ok := true
	w := func([]string) bool { writes++; return ok }

	if !tr.Write([]string{"192.0.2.1"}, true, w) || writes != 1 {
		t.Fatal("forced first write did not run")
	}
	if tr.Write([]string{"192.0.2.1"}, false, w) || writes != 1 {
		t.Fatal("unchanged addresses wrote again")
	}
	// Order and duplicates do not count as a change.
	if tr.Write([]string{"192.0.2.1", "192.0.2.1"}, false, w) {
		t.Fatal("a duplicate counted as a change")
	}
	// A new address (the power cut: the NIC got its IP after the start).
	ok = false
	if !tr.Write([]string{"192.0.2.1", "192.0.2.200"}, false, w) || writes != 2 {
		t.Fatal("a new address did not write")
	}
	// The write failed: the same addresses are not retried every minute
	// (the table is gone after `cfm disable`; each failure logs)...
	ok = true
	clock = clock.Add(SelfSetSyncInterval)
	if tr.Write([]string{"192.0.2.200", "192.0.2.1"}, false, w) || writes != 2 {
		t.Fatal("a failed write was retried a minute later")
	}
	// ...but EnsureBase's forced write runs,
	ok = false
	if !tr.Write([]string{"192.0.2.200", "192.0.2.1"}, true, w) || writes != 3 {
		t.Fatal("a forced write did not run after a failure")
	}
	// a change of addresses is written at once,
	if !tr.Write([]string{"192.0.2.1", "192.0.2.201"}, false, w) || writes != 4 {
		t.Fatal("new addresses after a failure were not written")
	}
	// and the same ones are retried after SelfSetRetryInterval.
	ok = true
	clock = clock.Add(SelfSetRetryInterval)
	if !tr.Write([]string{"192.0.2.201", "192.0.2.1"}, false, w) || writes != 5 {
		t.Fatal("a failed write was not retried after the retry interval")
	}
	if tr.Write([]string{"192.0.2.201", "192.0.2.1"}, false, w) {
		t.Fatal("after a good write, an unchanged sync wrote")
	}
	if SelfSetKey(nil) == "" {
		t.Fatal(`SelfSetKey(nil) is "" (reads as "nothing written yet")`)
	}
}
