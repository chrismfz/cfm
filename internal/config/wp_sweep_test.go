package config

import (
	"os"
	"strings"
	"testing"
)

func TestParseCFMConf_WPSweep(t *testing.T) {
	for in, want := range map[string]struct {
		on   bool
		hour int // -1: unset
	}{
		"PERSIST_AUDIT = 1\n":                {false, -1},
		"WP_SWEEP = 1 # canary\n":            {true, -1},
		"WP_SWEEP = 1\nWP_SWEEP_HOUR = 0\n":  {true, 0},
		"WP_SWEEP = 1\nWP_SWEEP_HOUR = 24\n": {true, -1},
		"WP_SWEEP = 0\nWP_SWEEP_HOUR = x\n":  {false, -1},
	} {
		cfg, err := ParseCFMConf(strings.NewReader(in))
		if err != nil {
			t.Fatal(err)
		}
		hour := -1
		if cfg.WPSweepHour != nil {
			hour = *cfg.WPSweepHour
		}
		if cfg.WPSweep != want.on || hour != want.hour {
			t.Errorf("%q: on=%v hour=%d, want %+v", in, cfg.WPSweep, hour, want)
		}
	}
	// The packaged file: known, and off.
	raw, err := os.ReadFile("../../configs/cfm.conf")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseCFMConf(strings.NewReader(string(raw)))
	if err != nil || cfg.WPSweep || cfg.WPSweepHour == nil || *cfg.WPSweepHour != 5 || !IsKnownKey("WP_SWEEP") || !IsKnownKey("WP_SWEEP_HOUR") {
		t.Errorf("stock: %v on=%v hour=%v", err, cfg.WPSweep, cfg.WPSweepHour)
	}
}
