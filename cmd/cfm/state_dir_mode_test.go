package main

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

// The unit's StateDirectoryMode= is what /var/lib/cfm has between systemd's
// start of the daemon and the daemon's own chmod: it must be the same mode.
func TestUnitStateDirectoryModeIsTheDaemons(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm.service")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^StateDirectoryMode=([0-7]+)$`).FindAllSubmatch(b, -1)
	if len(m) != 1 {
		t.Fatalf("cfm.service has %d StateDirectoryMode= lines, want 1", len(m))
	}
	mode, err := strconv.ParseUint(string(m[0][1]), 8, 32)
	if err != nil {
		t.Fatal(err)
	}
	if os.FileMode(mode) != stateDirMode {
		t.Fatalf("StateDirectoryMode=%04o, but the daemon sets %04o", mode, uint32(stateDirMode))
	}
}
