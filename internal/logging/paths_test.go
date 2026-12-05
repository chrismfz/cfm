package logging

import (
	"testing"

	"cfm/internal/config"
)

// ResolvedPaths is what Init opens: a side log without its own key goes next
// to LOG_FILE, and the WAF / ClamAV / LSM logs always have a path.
func TestResolvedPaths(t *testing.T) {
	got := ResolvedPaths(config.LoggingConfig{File: "/var/log/cfm/cfm.log", MYSQLFile: "/tmp/my.log"})
	want := map[string]string{
		"api": "/var/log/cfm/cfm.api.log", "clam": "/var/log/cfm/cfm.clam.log", "lsm": "/var/log/cfm/lsm.log",
		"smtp": "/var/log/cfm/cfm.smtp.log", "challenges": "/var/log/cfm/cfm.challenges.log",
		"socket": "/var/log/cfm/cfm.socket.log", "waf": "/var/log/cfm/cfm.waf.log",
		"mysql": "/tmp/my.log", "detector": "/var/log/cfm/cfm.detector.log",
	}
	have := map[string]string{
		"api": got.APIFile, "clam": got.CLAMFile, "lsm": got.LSMFile, "smtp": got.SMTPFile,
		"challenges": got.CHALLENGESFile, "socket": got.SOCKETFile, "waf": got.WAFFile,
		"mysql": got.MYSQLFile, "detector": got.DETECTORFile,
	}
	for k, w := range want {
		if have[k] != w {
			t.Errorf("%s = %q, want %q", k, have[k], w)
		}
	}

	none := ResolvedPaths(config.LoggingConfig{File: "/var/log/cfm"})
	if none.WAFFile != "/var/log/cfm.waf" {
		t.Errorf("no extension: WAFFile = %q, want /var/log/cfm.waf", none.WAFFile)
	}
	empty := ResolvedPaths(config.LoggingConfig{})
	if empty.SMTPFile != "" || empty.WAFFile != "/var/log/cfm/cfm.waf.log" || empty.CLAMFile != "/var/log/cfm/cfm.clam.log" {
		t.Errorf("no LOG_FILE: smtp=%q waf=%q clam=%q", empty.SMTPFile, empty.WAFFile, empty.CLAMFile)
	}
}
