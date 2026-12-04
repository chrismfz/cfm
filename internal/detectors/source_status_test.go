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

// Every registered type is classified exactly once: a source planner
// (planSection), modsec's own resolution, legacyAutoTypes (tails a log by its
// own autodetect) or sourcelessTypes (tails none). The source-resolution
// report and the status dot read these same lists, so a new detector has to
// decide, and the two cannot disagree.
func TestSourcelessTypes_CoverTheRegistry(t *testing.T) {
	swapPresence(t, false, false, false)
	probes := planProbes(nil, nil, nil, nil)
	for _, typ := range RegisteredTypes() {
		n := 0
		_, planned := planSection(typ, typ, KV{}, probes)
		_, sourceless := sourcelessTypes[typ]
		// A queue section has a planner (it decides the commands and the
		// self-disable) and tails no log: one classification, not two.
		if planned || sourceless {
			n++
		}
		if typ == "modsec" {
			n++
		}
		if _, ok := legacyAutoTypes[typ]; ok {
			n++
		}
		if n != 1 {
			t.Errorf("type %q is classified %d times (planner / modsec / legacyAutoTypes / sourcelessTypes); want exactly once", typ, n)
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

	if err := os.WriteFile(logf, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		plan   sourcePlan
		ok     bool
		prefix string
	}{
		{"journal", sourcePlan{res: srcresolve.Result{Kind: srcresolve.KindJournal, Unit: "sshd.service"}}, true, "journal unit sshd.service"},
		{"docker", sourcePlan{res: srcresolve.Result{Kind: srcresolve.KindDocker, Container: "postfix-mailcow"}}, true, "docker container postfix-mailcow"},
		{"provisional journal", sourcePlan{res: srcresolve.Result{Kind: srcresolve.KindJournal, Unit: "sshd.service"}, provisional: true, note: "nothing confirmed"}, false, "provisional source"},
		{"provisional file, container may come up", sourcePlan{res: srcresolve.Result{Kind: srcresolve.KindFile, Path: logf}, provisional: true, bootRace: true}, false, "provisional source"},
		{"provisional file, nothing to wait for", sourcePlan{res: srcresolve.Result{Kind: srcresolve.KindFile, Path: logf}, provisional: true}, true, "log file readable (default"},
		{"provisional file missing", sourcePlan{res: srcresolve.Result{Kind: srcresolve.KindFile, Path: logf + ".gone"}, provisional: true}, false, "log file unreadable"},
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

	// A queue section that self-disabled says so, although it reads no log.
	const q = "exim_queues_status_test"
	t.Cleanup(func() { forgetResolvedSource(q) })
	noteSourcePlan(q, planEximQueuesWith(false))
	if ok, msg := sectionSourceStatus(q, "exim_queues", KV{}); ok || !strings.HasPrefix(msg, "self-disabled") {
		t.Fatalf("disabled queue section: got (%v, %q)", ok, msg)
	}
	noteSourcePlan(q, planEximQueuesWith(true))
	if ok, msg := sectionSourceStatus(q, "exim_queues", KV{}); !ok || !strings.HasPrefix(msg, "no log source") {
		t.Fatalf("running queue section: got (%v, %q)", ok, msg)
	}

	// An explicit config used verbatim drops the record: the keys answer.
	noteSourcePlan(sec, sourcePlan{passthrough: true})
	if ok, msg := sectionSourceStatus(sec, "exim_security", KV{"MODE": "journal"}); !ok || msg != "journal source configured" {
		t.Fatalf("passthrough: got (%v, %q)", ok, msg)
	}
}

func planEximQueuesWith(exim bool) sourcePlan {
	orig := eximPresentFn
	defer func() { eximPresentFn = orig }()
	eximPresentFn = func() bool { return exim }
	return planEximQueues("exim_queues", KV{})
}
