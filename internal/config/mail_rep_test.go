package config

import (
	"strings"
	"testing"
)

func TestParseCFMConf_MailRep(t *testing.T) {
	cfg, err := ParseCFMConf(strings.NewReader(`
MAIL_REP_BLOCK_MIN         = 2   # two answers
MAIL_REP_THROTTLE_PER_HOUR = 40
MAIL_REP_THROTTLE_MSGS_24H = 80
MAIL_REP_BACKSCATTER_STUCK = 100
`))
	if err != nil {
		t.Fatal(err)
	}
	want := MailRepConfig{BlockMin: 2, ThrottlePerHour: 40, ThrottleMsgs24h: 80, BackscatterStuck: 100}
	if cfg.MailRep != want {
		t.Fatalf("MailRep = %+v, want %+v", cfg.MailRep, want)
	}
	unset, err := ParseCFMConf(strings.NewReader("MAIL_ABUSE_ALERT = 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if unset.MailRep != (MailRepConfig{}) {
		t.Fatalf("unset MailRep = %+v, want zero (built-in defaults)", unset.MailRep)
	}
}
