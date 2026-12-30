package edgecli

import (
	"bytes"
	"cfm/internal/clihelp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// cfm edge body on|off|default|status: cfm-edge's request-body facts
// (ngx_cfm's `cfm_body`, cfm-edge modules/ngx_cfm/README.md). `on` writes the
// drop-in cfm-edge.conf includes as /etc/cfm-edge/cfm-body.con[f], `off`
// writes the OFF marker there (a drop-in with no directive); each tests the
// config and reloads a running edge. `default` (the package deploy,
// scripts/package-proxy-config-deploy.sh) turns it on where nothing was
// decided yet: no file at all. The facts feed rules 418 to 420, the parts of
// a body every rule of cfm-edge's WAF engine on a file or a field, and the shadow log.
//
// The drop-in is the state, the operator's "off" included: absent = not
// decided (the deploy turns it on), the OFF marker = off and kept off. There
// is no cfm.conf key: nothing else would read one, and a key beside the file
// is a second copy that can disagree with it.

// bodyDropIn is the drop-in cfm-edge.conf includes (a glob: absent = off).
var bodyDropIn = "/etc/cfm-edge/cfm-body.conf"

// bodyEdgeBin is the cfm-edge binary: `-V` says whether ngx_cfm is built in,
// `-t` tests the config with the drop-in.
var bodyEdgeBin = "/usr/sbin/cfm-edge"

// bodyUnit is the unit a running edge is reloaded through: its ExecReload
// tests the config again and a failed reload is reported by systemd.
const bodyUnit = "cfm-edge.service"

// bodyLog is where the facts go (cfm-edge's package rotates /var/log/cfm-edge).
const bodyLog = "/var/log/cfm-edge/body_facts.log"

// bodyMarker opens the drop-in CFM writes; a file without it is the
// operator's own (the virgo / titan canaries, 2026-12-14).
const bodyMarker = "# Written by `cfm edge body on`"

// bodyOffMarker opens the OFF marker `cfm edge body off` writes: the
// operator's decision, which the package deploy's default keeps.
const bodyOffMarker = "# Written by `cfm edge body off`"

// bodyOffText holds no directive: an include of it changes nothing, so a
// cfm-edge without ngx_cfm accepts it too.
const bodyOffText = bodyOffMarker + ` (CFM, docs/edge-body-facts.md).
# cfm-edge's request-body facts are OFF on this node by the operator's choice:
# the package deploy (cfm edge body default) leaves them off.
# On again: cfm edge body on. This file holds no directive.
`

// bodyOffMeans: what the WAF does not do without the module's reading of a body.
const bodyOffMeans = "the WAF rules on uploaded files and form fields do not run"

// bodyDropInText is the drop-in: the facts of every whole request body, one
// line each, nothing for a request without one. It holds only the directive,
// its log_format, a map for its own `if=` and the access_log (cfm-edge.conf's
// note at the include: no server, location, cache rail or header goes in).
const bodyDropInText = bodyMarker + ` (CFM, docs/edge-body-facts.md).
# cfm-edge's ngx_cfm reads each request body whole and logs its facts. Shadow:
# rules 418 / 419 read them. Off: cfm edge body off (replaces this file with
# an OFF marker the package deploy keeps, reloads). A cfm-edge without
# ngx_cfm refuses cfm_body: run cfm edge body off BEFORE installing one.
cfm_body on;
log_format cfm_body '$time_iso8601 $remote_addr $host $request_method $request_uri $cfm_body_facts';
map $cfm_body_facts $cfm_body_log { "" 0; default 1; }
access_log ` + bodyLog + ` cfm_body if=$cfm_body_log;
`

// bodyCmdTimeout bounds one `cfm-edge -V`, `-t` or reload.
var bodyCmdTimeout = 2 * time.Minute

// bodyRun runs a command and returns its combined output; a seam for tests.
var bodyRun = func(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), bodyCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed binaries, fixed args
	cmd.WaitDelay = 5 * time.Second
	return cmd.CombinedOutput()
}

// bodyFile is what the drop-in path holds.
type bodyFile int

const (
	bodyFileNone   bodyFile = iota
	bodyFileCFM             // CFM's, current
	bodyFileCFMOld          // CFM's, an older text (`on` rewrites it)
	bodyFileOther           // the operator's own
	bodyFileUnreadable
	bodyFileOff // the OFF marker (`cfm edge body off`)
)

// bodyModule is whether the installed cfm-edge has ngx_cfm.
type bodyModule int

const (
	bodyModuleUnknown bodyModule = iota // no binary, or `-V` failed
	bodyModuleYes
	bodyModuleNo
)

type bodyState struct {
	file    bodyFile
	fileErr error
	module  bodyModule
	modErr  error
	active  bool // cfm-edge.service is active (or activating / reloading)
}

func readBodyState() bodyState {
	var s bodyState
	b, err := os.ReadFile(bodyDropIn)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.file = bodyFileNone
	case err != nil:
		s.file, s.fileErr = bodyFileUnreadable, err
	case strings.HasPrefix(string(b), bodyOffMarker) && !hasDirective(string(b)):
		// a marker someone added a directive to is no longer "off"
		s.file = bodyFileOff
	case string(b) == bodyDropInText:
		s.file = bodyFileCFM
	case strings.HasPrefix(string(b), bodyMarker):
		s.file = bodyFileCFMOld
	default:
		s.file = bodyFileOther
	}
	s.module, s.modErr = edgeModule()
	s.active = edgeActive()
	return s
}

// edgeModule reads `cfm-edge -V`: every build since 2026-12-15 is configured
// with --add-module=…/modules/ngx_cfm (cfm-edge tests/smoke.sh reads the same).
func edgeModule() (bodyModule, error) {
	if _, err := os.Stat(bodyEdgeBin); err != nil {
		return bodyModuleUnknown, fmt.Errorf("no %s", bodyEdgeBin)
	}
	out, err := bodyRun(bodyEdgeBin, "-V")
	if err != nil {
		return bodyModuleUnknown, fmt.Errorf("%s -V: %v", bodyEdgeBin, err)
	}
	if !bytes.Contains(out, []byte("configure arguments:")) {
		return bodyModuleUnknown, fmt.Errorf("%s -V printed no configure arguments", bodyEdgeBin)
	}
	if bytes.Contains(out, []byte("modules/ngx_cfm")) {
		return bodyModuleYes, nil
	}
	return bodyModuleNo, nil
}

// edgeActive: cfm-edge.service is not plainly down. `activating` and
// `reloading` count as running (a reload then must not be skipped).
func edgeActive() bool {
	out, _ := bodyRun("systemctl", "is-active", bodyUnit)
	switch strings.TrimSpace(string(out)) {
	case "inactive", "failed", "unknown", "":
		return false
	}
	return true
}

// bodySummary is the one-line state for `cfm edge` and `cfm edge body`.
// "not reported" is an unknown, never "off".
func bodySummary(s bodyState) (line string, bad bool) {
	switch {
	case s.file == bodyFileUnreadable:
		return fmt.Sprintf("UNKNOWN (%s: %v)", bodyDropIn, s.fileErr), true
	case s.file == bodyFileOff:
		return "off (cfm edge body off; the package deploy keeps it off): " + bodyOffMeans, false
	case s.file != bodyFileNone && s.module == bodyModuleNo:
		return "BROKEN: " + bodyDropIn + " is there but this cfm-edge has no ngx_cfm, so its config test fails: run cfm edge body off", true
	case s.file == bodyFileNone && s.module == bodyModuleUnknown:
		return fmt.Sprintf("not reported (%v)", s.modErr), false
	case s.file == bodyFileNone && s.module == bodyModuleNo:
		return "not reported (this cfm-edge has no ngx_cfm)", false
	case s.file == bodyFileNone:
		return "off (not decided: the next cfm package deploy turns it on while cfm-edge runs): " + bodyOffMeans, false
	}
	where := ""
	switch s.file {
	case bodyFileCFMOld:
		where = ", an older text: the next package deploy (or cfm edge body on) rewrites it"
	case bodyFileOther:
		where = ", the operator's own drop-in: cfm edge body on replaces it with CFM's"
	}
	if s.module == bodyModuleUnknown {
		return fmt.Sprintf("on (shadow, %s%s); the module is UNKNOWN (%v)", bodyLog, where, s.modErr), true
	}
	return fmt.Sprintf("on (shadow, %s%s)", bodyLog, where), false
}

const bodyUsage = `Usage: cfm edge body [status]
       cfm edge body on|off|default
  status    are cfm-edge's request-body facts on (changes nothing)
  on        write /etc/cfm-edge/cfm-body.conf (cfm_body on, facts to
            /var/log/cfm-edge/body_facts.log), test the config and RELOAD the
            running edge; refused without ngx_cfm in cfm-edge or with
            cfm-edge not running. A failed test puts the old file back.
  off       write the OFF marker there (no directive), test the config and
            RELOAD the running edge; the package deploy keeps it off
  default   what the package deploy runs: turn it on only where nothing was
            decided (no file), cfm-edge has ngx_cfm and runs; test the config,
            never reload (the package reloads the edge after the deploy)
The WAF rules on uploaded files and form fields need them (412, 415, 418 to 420, 426, 427, 441,
443, 417 on a multipart body, parts of 401 and 402): off, those do not run (docs/edge-body-facts.md).
Before installing a cfm-edge older than 2026-12-15 (no ngx_cfm), run off.
`

func runBody(args []string, d deps) int {
	if clihelp.Any(args) {
		fmt.Fprint(d.out, bodyUsage)
		return 0
	}
	sub := "status"
	if len(args) > 0 {
		sub = args[0]
	}
	if len(args) > 1 {
		fmt.Fprintf(d.errOut, "edge body: %s takes no arguments\n", sub)
		return 2
	}
	switch sub {
	case "status":
		line, bad := bodySummary(d.body())
		fmt.Fprintln(d.out, "Body facts: "+line)
		if bad {
			return 1
		}
		return 0
	case "on", "off":
		return d.setBody(sub == "on")
	case "default":
		return setBodyDefault(d)
	default:
		fmt.Fprintf(d.errOut, "edge body: unknown subcommand %q\n\n%s", sub, bodyUsage)
		return 2
	}
}

// setBody writes or removes the drop-in, tests the config (putting the old
// file back when `on`'s test fails) and reloads a running edge.
func setBody(d deps, on bool) int {
	s := d.body()
	if s.file == bodyFileUnreadable {
		fmt.Fprintf(d.errOut, "edge body: cannot read %s: %v\n", bodyDropIn, s.fileErr)
		return 1
	}
	if on {
		switch s.module {
		case bodyModuleNo:
			fmt.Fprintf(d.errOut, "edge body: this cfm-edge has no ngx_cfm (a build older than 2026-12-15): upgrade cfm-edge first\n")
			return 1
		case bodyModuleUnknown:
			fmt.Fprintf(d.errOut, "edge body: cannot tell whether cfm-edge has ngx_cfm (%v)\n", s.modErr)
			return 1
		}
		if !s.active {
			// Body facts are for the live edge; and a config test on a node
			// whose edge is not cfm-edge yet leaves empty logs behind.
			fmt.Fprintf(d.errOut, "edge body: %s is not running: nothing to log body facts\n", bodyUnit)
			return 1
		}
		if s.file == bodyFileCFM {
			fmt.Fprintf(d.out, "Body facts: already on (%s)\n", bodyDropIn)
			return 0
		}
	} else if s.file == bodyFileOff {
		fmt.Fprintln(d.out, "Body facts: already off")
		return 0
	} else if s.file == bodyFileNone {
		// Nothing to unload: only record the decision, so the package
		// deploy's default does not turn it on.
		if err := writeFileAtomic(bodyDropIn, []byte(bodyOffText), 0o644); err != nil {
			fmt.Fprintf(d.errOut, "edge body: %v\n", err)
			return 1
		}
		fmt.Fprintln(d.out, "Body facts: off (recorded in "+bodyDropIn+": the package deploy keeps it off)")
		return 0
	}

	old, hadOld := []byte(nil), s.file != bodyFileNone
	if hadOld {
		b, err := os.ReadFile(bodyDropIn)
		if err != nil {
			fmt.Fprintf(d.errOut, "edge body: cannot read %s: %v\n", bodyDropIn, err)
			return 1
		}
		old = b
	}
	var err error
	if on {
		err = writeFileAtomic(bodyDropIn, []byte(bodyDropInText), 0o644)
	} else {
		err = writeFileAtomic(bodyDropIn, []byte(bodyOffText), 0o644)
	}
	if err != nil {
		fmt.Fprintf(d.errOut, "edge body: %v\n", err)
		return 1
	}
	restore := func() {
		var rerr error
		if hadOld {
			rerr = writeFileAtomic(bodyDropIn, old, 0o644)
		} else {
			rerr = os.Remove(bodyDropIn)
		}
		if rerr != nil {
			fmt.Fprintf(d.errOut, "edge body: COULD NOT PUT BACK %s: %v; check it by hand before the next reload\n", bodyDropIn, rerr)
		} else {
			fmt.Fprintf(d.errOut, "edge body: put %s back as it was\n", bodyDropIn)
		}
	}

	// Without the binary (off on a node without cfm-edge) there is nothing to
	// test or reload.
	if _, statErr := os.Stat(bodyEdgeBin); statErr == nil {
		if out, terr := bodyRun(bodyEdgeBin, "-t"); terr != nil {
			fmt.Fprintf(d.errOut, "edge body: %s -t failed: %v\n%s", bodyEdgeBin, terr, out)
			if on {
				restore()
				return 1
			}
			// Turning the directive off cannot be what fails the test, and
			// putting it back could keep a binary without ngx_cfm failing.
			fmt.Fprintln(d.errOut, "edge body: the drop-in is the OFF marker now; the config fails its test for another reason: the edge was NOT reloaded")
			return 1
		}
	}
	if s.active {
		if out, rerr := bodyRun("systemctl", "reload", bodyUnit); rerr != nil {
			fmt.Fprintf(d.errOut, "edge body: systemctl reload %s FAILED: %v\n%s", bodyUnit, rerr, out)
			fmt.Fprintln(d.errOut, "edge body: the drop-in is written but the running edge did not take it: see journalctl -u "+bodyUnit)
			return 1
		}
	}
	line, bad := bodySummary(d.body())
	fmt.Fprintln(d.out, "Body facts: "+line)
	if !s.active {
		fmt.Fprintf(d.out, "(%s is not running: nothing reloaded)\n", bodyUnit)
	}
	if bad {
		return 1
	}
	return 0
}

// setBodyDefault is the package deploy's step: on where nothing was decided.
// It writes CFM's drop-in only when there is no file at all (an OFF marker,
// CFM's text or the operator's own is a decision and is left as it is),
// cfm-edge has ngx_cfm and runs (a config test on a node whose edge is not
// cfm-edge yet leaves empty logs behind, and body facts are for the live
// edge). It tests the config with it and takes it out again on a failure. It
// never reloads: the package reloads a running edge after the deploy. A
// skipped case is rc 0; rc 1 only when it tried and failed.
func setBodyDefault(d deps) int {
	s := d.body()
	switch {
	case s.file == bodyFileUnreadable:
		fmt.Fprintf(d.errOut, "edge body default: cannot read %s: %v; left as it is\n", bodyDropIn, s.fileErr)
		return 1
	case (s.file == bodyFileCFM || s.file == bodyFileCFMOld) && s.module == bodyModuleNo:
		// CFM's drop-in on a cfm-edge without ngx_cfm (a downgrade to a build
		// older than 2026-12-15): its config test fails, so the next reload
		// or restart would. Take CFM's own file out (back to "not decided",
		// on again once cfm-edge has the module), as cfm-edge-waf-guard.sh
		// does for its directives; an operator's own file is left to them.
		if err := os.Remove(bodyDropIn); err != nil {
			fmt.Fprintf(d.errOut, "WARNING: edge body default: this cfm-edge has no ngx_cfm and %s could not be removed: %v; its config test fails until it goes\n", bodyDropIn, err)
			return 1
		}
		fmt.Fprintf(d.errOut, "WARNING: edge body default: this cfm-edge has no ngx_cfm (a build older than 2026-12-15): removed CFM's %s, whose cfm_body it refuses; body facts are off until cfm-edge has the module again\n", bodyDropIn)
		return 0
	case s.file == bodyFileCFMOld && s.module == bodyModuleYes && s.active:
		return refreshBodyDropIn(d)
	case s.file != bodyFileNone:
		line, _ := bodySummary(s)
		fmt.Fprintln(d.out, "Body facts: "+line+" (decided; the default leaves it)")
		return 0
	case s.module == bodyModuleNo:
		fmt.Fprintln(d.out, "Body facts: not turned on (this cfm-edge has no ngx_cfm)")
		return 0
	case s.module != bodyModuleYes:
		fmt.Fprintf(d.out, "Body facts: not turned on (cannot tell whether cfm-edge has ngx_cfm: %v)\n", s.modErr)
		return 0
	case !s.active:
		fmt.Fprintf(d.out, "Body facts: not turned on (%s is not running; a deploy with it running does)\n", bodyUnit)
		return 0
	}
	// Created only if still absent (a link fails on an existing file): an
	// operator's `cfm edge body off` written since the read above wins.
	if err := createFileExclusive(bodyDropIn, []byte(bodyDropInText), 0o644); err != nil {
		if errors.Is(err, fs.ErrExist) {
			fmt.Fprintf(d.out, "Body facts: %s appeared meanwhile; the default leaves it\n", bodyDropIn)
			return 0
		}
		fmt.Fprintf(d.errOut, "edge body default: %v\n", err)
		return 1
	}
	if out, terr := bodyRun(bodyEdgeBin, "-t"); terr != nil {
		fmt.Fprintf(d.errOut, "WARNING: edge body default: %s -t failed with the drop-in: %v\n%s", bodyEdgeBin, terr, out)
		if rerr := os.Remove(bodyDropIn); rerr != nil {
			fmt.Fprintf(d.errOut, "WARNING: edge body default: COULD NOT REMOVE %s: %v; remove it before the next reload\n", bodyDropIn, rerr)
		} else {
			fmt.Fprintf(d.errOut, "edge body default: took %s out again; body facts stay off\n", bodyDropIn)
		}
		return 1
	}
	fmt.Fprintf(d.out, "Body facts: turned on by default (%s; applies at the edge reload that follows; off: cfm edge body off)\n", bodyDropIn)
	return 0
}

// refreshBodyDropIn: CFM's own drop-in in an older text (its marker line,
// another body: CFM changed its comments or its lines since) is rewritten to
// the current one, so `cfm edge body` stops reporting "an older text"; it was
// on and stays on. Only if the file still holds the text just read (an
// operator's `off` or own file written meanwhile wins); tested with -t, put
// back on a failure; never reloaded (the package reloads the edge after the
// deploy, and a reload with only new comments changes nothing anyway).
func refreshBodyDropIn(d deps) int {
	old, err := os.ReadFile(bodyDropIn)
	if err != nil {
		fmt.Fprintf(d.errOut, "edge body default: cannot read %s: %v; left as it is\n", bodyDropIn, err)
		return 1
	}
	if !strings.HasPrefix(string(old), bodyMarker) || string(old) == bodyDropInText {
		fmt.Fprintf(d.out, "Body facts: %s changed meanwhile; the default leaves it\n", bodyDropIn)
		return 0
	}
	if err := writeFileAtomic(bodyDropIn, []byte(bodyDropInText), 0o644); err != nil {
		fmt.Fprintf(d.errOut, "edge body default: %v\n", err)
		return 1
	}
	if out, terr := bodyRun(bodyEdgeBin, "-t"); terr != nil {
		fmt.Fprintf(d.errOut, "WARNING: edge body default: %s -t failed with the current drop-in: %v\n%s", bodyEdgeBin, terr, out)
		if rerr := writeFileAtomic(bodyDropIn, old, 0o644); rerr != nil {
			fmt.Fprintf(d.errOut, "WARNING: edge body default: COULD NOT PUT BACK %s: %v; check it before the next reload\n", bodyDropIn, rerr)
		} else {
			fmt.Fprintf(d.errOut, "edge body default: put the older %s back\n", bodyDropIn)
		}
		return 1
	}
	fmt.Fprintf(d.out, "Body facts: on; CFM's %s refreshed to the current text (applies at the edge reload that follows)\n", bodyDropIn)
	return 0
}

// hasDirective: any line that is neither blank nor a comment.
func hasDirective(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			return true
		}
	}
	return false
}

// createFileExclusive writes data to a temp file in path's directory and
// links it in as path only if path does not exist yet (fs.ErrExist then): a
// whole file or none, and never over one written meanwhile.
func createFileExclusive(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Link(tmpName, path)
}

// writeFileAtomic replaces path with data (mode perm, owner root as the
// writer), through a rename in the same directory: a reload never reads a
// half-written drop-in.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
