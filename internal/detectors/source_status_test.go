package detectors

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/detectors/srcresolve"
)

// A section that reads no log answers ok, whatever its keys say: before, every
// one read "log path not configured" and the cfm-admin dot showed it amber
// although it ran (titan, 2026-12-04).
func TestSectionSourceStatus_SourcelessTypesAreOK(t *testing.T) {
	for typ := range sourcelessTypes {
		ok, msg := sectionSourceStatus(typ+"_test_section", typ, KV{})
		if !ok || !strings.HasPrefix(msg, "no log source") {
			t.Errorf("%s: got (%v, %q), want ok with a 'no log source' message", typ, ok, msg)
		}
	}
}

// Every registered type that tails no log must be in sourcelessTypes, and no
// log-tailing type may be: the list is checked against the registry so a new
// detector has to decide.
func TestSourcelessTypes_CoverTheRegistry(t *testing.T) {
	tails := map[string]bool{
		"ssh_auth": true, "dovecot_auth": true, "exim_security": true, "exim_relays": true,
		"postfix_security": true, "postfix_relays": true, "modsec": true, "ftpd": true,
		"mysql": true, "webdetector": true, "cpanel": true, "ngm_auth": true,
		"proxmox_auth": true, "custom": true,
	}
	for _, typ := range RegisteredTypes() {
		_, sourceless := sourcelessTypes[typ]
		if tails[typ] == sourceless {
			t.Errorf("type %q: tails a log=%v but sourcelessTypes=%v; decide which it is", typ, tails[typ], sourceless)
		}
	}
	for typ := range sourcelessTypes {
		if tails[typ] {
			t.Errorf("type %q is both sourceless and log-tailing", typ)
		}
	}
}

func TestSectionSourceStatus_ResolvedSource(t *testing.T) {
	dir := t.TempDir()
	logf := filepath.Join(dir, "mainlog")
	if err := os.WriteFile(logf, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const sec = "exim_security_status_test"
	t.Cleanup(func() { forgetResolvedSource(sec) })

	// No record, no keys: the old check.
	if ok, msg := sectionSourceStatus(sec, "exim_security", KV{}); ok || msg != "log path not configured" {
		t.Fatalf("no record: got (%v, %q)", ok, msg)
	}

	// The planner found the mainlog: ok while it opens, not ok once it is gone.
	noteSourcePlan(sec, sourcePlan{res: srcresolve.Result{Kind: srcresolve.KindFile, Path: logf}})
	if ok, msg := sectionSourceStatus(sec, "exim_security", KV{}); !ok || !strings.Contains(msg, logf) {
		t.Fatalf("resolved file: got (%v, %q)", ok, msg)
	}
	if err := os.Remove(logf); err != nil {
		t.Fatal(err)
	}
	if ok, msg := sectionSourceStatus(sec, "exim_security", KV{}); ok || !strings.HasPrefix(msg, "log file unreadable") {
		t.Fatalf("removed file: got (%v, %q)", ok, msg)
	}

	cases := []struct {
		name   string
		plan   sourcePlan
		ok     bool
		prefix string
	}{
		{"journal", sourcePlan{res: srcresolve.Result{Kind: srcresolve.KindJournal, Unit: "sshd.service"}}, true, "journal unit sshd.service"},
		{"docker", sourcePlan{res: srcresolve.Result{Kind: srcresolve.KindDocker, Container: "postfix-mailcow"}}, true, "docker container postfix-mailcow"},
		{"provisional", sourcePlan{res: srcresolve.Result{Kind: srcresolve.KindFile, Path: "/var/log/maillog"}, provisional: true, note: "nothing confirmed"}, false, "provisional source"},
		{"provisional passthrough", sourcePlan{passthrough: true, provisional: true, note: "deferring"}, false, "no log source found"},
		{"disabled", sourcePlan{disable: true, note: "exim not present"}, false, "self-disabled on this host"},
	}
	for _, c := range cases {
		noteSourcePlan(sec, c.plan)
		ok, msg := sectionSourceStatus(sec, "exim_security", KV{})
		if ok != c.ok || !strings.HasPrefix(msg, c.prefix) {
			t.Errorf("%s: got (%v, %q), want (%v, %q…)", c.name, ok, msg, c.ok, c.prefix)
		}
	}

	// An explicit config used verbatim drops the record: the keys answer.
	noteSourcePlan(sec, sourcePlan{passthrough: true})
	if ok, msg := sectionSourceStatus(sec, "exim_security", KV{"MODE": "journal"}); !ok || msg != "journal source configured" {
		t.Fatalf("passthrough: got (%v, %q)", ok, msg)
	}
}
