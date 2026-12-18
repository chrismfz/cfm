// Package edgecerts reads and edits the drop-in of cfm-edge's native
// certificate store (`cfm_certs_shadow`, cfm-edge ROADMAP §4) and tells
// whether a cfm-edge binary can read its `serve=` parameter (phase 3b,
// docs/ssl-collector.md "Phase 3b").
//
// The drop-in is the state: cfm-edge.conf includes it as
// /etc/cfm-edge/cfm-certs.con[f]. On the canaries it is the operator's own
// file (one directive line and comments), so it is edited in place, never
// rewritten from a template: only the `serve=` parameter of that line
// changes. `serve=off` is never written: a cfm-edge without phase 3b refuses
// `serve=off` as much as `serve=on`, so off removes the parameter.
//
// scripts/cfm-edge-certs-guard.sh removes `serve=` before an edge start when
// the binary lacks ServeSymbol (a downgrade); its sed and SetServe(…, false)
// make the same line (TestGuardScriptMatchesSetServeOff).
package edgecerts

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"strings"
)

// DropIn is the drop-in cfm-edge.conf includes (a glob: absent = no store).
var DropIn = "/etc/cfm-edge/cfm-certs.conf"

// EdgeBin is the installed cfm-edge binary.
var EdgeBin = "/usr/sbin/cfm-edge"

// ServeSymbol is what a cfm-edge that reads `serve=` exports (cfm-edge #75).
const ServeSymbol = "cfm_certs_serve_v1"

// Directive is the store's directive name.
const Directive = "cfm_certs_shadow"

// Parsed is the drop-in's one directive.
type Parsed struct {
	Line  int      // its index in the file's lines
	Args  []string // its parameters after the directive name, without the ";"
	Serve string   // "on", "off" or "" (no serve=)
}

// ServeOn: the drop-in asks the store to serve.
func (p Parsed) ServeOn() bool { return p.Serve == "on" }

// Path is the dump the store reads (its first parameter).
func (p Parsed) Path() string {
	if len(p.Args) == 0 {
		return ""
	}
	return p.Args[0]
}

// ErrShape is a drop-in this package will not edit: it says what to do.
var ErrShape = errors.New("not one `cfm_certs_shadow <path> [params];` line")

// Parse reads the drop-in's text. It accepts comments, blank lines and
// exactly one directive statement on one line: `cfm_certs_shadow <path>
// [k=v ...];` (an optional trailing comment). Anything else (a second
// statement, a statement over lines, quotes, an include) is refused, so an
// edit can never change what nginx reads in a way this code did not mean.
func Parse(text string) (Parsed, error) {
	var p Parsed
	found := false
	for i, raw := range strings.Split(text, "\n") {
		line := raw
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if found {
			return Parsed{}, fmt.Errorf("%w: a second statement on line %d", ErrShape, i+1)
		}
		if strings.ContainsAny(line, "'\"{}\\$") {
			return Parsed{}, fmt.Errorf("%w: line %d has quotes, braces, a backslash or a variable", ErrShape, i+1)
		}
		if !strings.HasSuffix(line, ";") || strings.Count(line, ";") != 1 {
			return Parsed{}, fmt.Errorf("%w: line %d is not one statement ending in ';'", ErrShape, i+1)
		}
		f := strings.Fields(strings.TrimSuffix(line, ";"))
		if len(f) < 2 || f[0] != Directive {
			return Parsed{}, fmt.Errorf("%w: line %d is not %s <path> …", ErrShape, i+1, Directive)
		}
		p.Line, p.Args = i, f[1:]
		for _, a := range p.Args {
			if v, ok := strings.CutPrefix(a, "serve="); ok {
				if v != "on" && v != "off" {
					return Parsed{}, fmt.Errorf("%w: line %d has serve=%s", ErrShape, i+1, v)
				}
				if p.Serve != "" {
					return Parsed{}, fmt.Errorf("%w: line %d has serve= twice", ErrShape, i+1)
				}
				p.Serve = v
			}
		}
		found = true
	}
	if !found {
		return Parsed{}, fmt.Errorf("%w: no %s line", ErrShape, Directive)
	}
	return p, nil
}

// SetServe returns text with the directive's serve= set: on appends
// `serve=on`, off removes every serve= (never writes serve=off). Every other
// line, and every other parameter in its order, stays as it is; the edited
// line keeps its indentation and any trailing comment.
func SetServe(text string, on bool) (string, error) {
	p, err := Parse(text)
	if err != nil {
		return "", err
	}
	lines := strings.Split(text, "\n")
	raw := lines[p.Line]
	indent := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
	comment := ""
	if j := strings.IndexByte(raw, '#'); j >= 0 {
		comment = " " + raw[j:]
	}
	args := make([]string, 0, len(p.Args)+1)
	for _, a := range p.Args {
		if !strings.HasPrefix(a, "serve=") {
			args = append(args, a)
		}
	}
	if on {
		args = append(args, "serve=on")
	}
	lines[p.Line] = indent + Directive + " " + strings.Join(args, " ") + ";" + comment
	return strings.Join(lines, "\n"), nil
}

// HasServe reports whether the ELF file at path exports ServeSymbol. A path
// under /proc/<pid>/exe reads the running binary, even one replaced on disk.
func HasServe(path string) (bool, error) {
	f, err := elf.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	syms, err := f.DynamicSymbols()
	if err != nil {
		return false, fmt.Errorf("%s: dynamic symbols: %w", path, err)
	}
	for _, s := range syms {
		if s.Name == ServeSymbol && s.Section != elf.SHN_UNDEF {
			return true, nil
		}
	}
	return false, nil
}

// State is the drop-in and the binaries, as `cfm edge certs` and
// edge_health read them. Each Err means unknown, never "no".
type State struct {
	Exists  bool
	Parsed  Parsed
	FileErr error // unreadable, or a shape Parse refuses

	BinServe bool // the installed binary exports ServeSymbol
	BinErr   error

	MasterPID   int // 0: no running master (or unknown: MasterErr)
	MasterErr   error
	MasterServe bool // the running master's binary exports ServeSymbol
	MasterExe   string
	MasterExErr error
}

// ReadFile reads the drop-in into s.
func (s *State) ReadFile() {
	b, err := os.ReadFile(DropIn)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return
	case err != nil:
		s.Exists, s.FileErr = true, err
		return
	}
	s.Exists = true
	s.Parsed, s.FileErr = Parse(string(b))
}

// ReadBinaries reads the installed binary and, when pid > 0, the running
// master's (/proc/<pid>/exe).
func (s *State) ReadBinaries(pid int) {
	if _, err := os.Stat(EdgeBin); err != nil {
		s.BinErr = err
	} else {
		s.BinServe, s.BinErr = HasServe(EdgeBin)
	}
	s.MasterPID = pid
	if pid <= 0 {
		return
	}
	exe := fmt.Sprintf("%s/%d/exe", procRoot, pid)
	if t, err := os.Readlink(exe); err == nil {
		s.MasterExe = t
	}
	s.MasterServe, s.MasterExErr = HasServe(exe)
}

// procRoot is /proc (a seam for tests).
var procRoot = "/proc"

// Mismatch says why a drop-in with serve=on cannot be read by a binary that
// would load it (the installed one at the next start or test, the running
// master at the next reload), or "" when there is none or it is unknown.
func (s State) Mismatch() string {
	if !s.Exists || s.FileErr != nil || s.Parsed.Serve == "" {
		return ""
	}
	var why []string
	if s.BinErr == nil && !s.BinServe {
		why = append(why, "the installed "+EdgeBin+" lacks "+ServeSymbol+" (its next config test or start fails)")
	}
	if s.MasterPID > 0 && s.MasterExErr == nil && !s.MasterServe {
		why = append(why, fmt.Sprintf("the running master (pid %d) lacks %s (its next reload fails)", s.MasterPID, ServeSymbol))
	}
	return strings.Join(why, "; ")
}
