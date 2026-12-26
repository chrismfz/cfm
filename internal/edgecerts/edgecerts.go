// Package edgecerts reads the line of the edge's live configuration that
// switches cfm-edge's native certificate store on (`cfm_certs_shadow <path>
// blob=on own=on;`, docs/ssl-collector.md) and tells whether the installed and
// the running cfm-edge can read it.
//
// The line is CFM's own (configs/cfm-edge.conf) and nothing here edits it:
// there is no other certificate store to go back to. The drop-in
// /etc/cfm-edge/cfm-certs.conf and the switches of the phases before
// 2026-12-25 went with the edge's Lua store
// (edge-native/0002-certificate-store).
package edgecerts

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"strings"
)

// MainConf is the edge's live configuration.
var MainConf = "/etc/cfm-edge/nginx.conf"

// EdgeBin is the installed cfm-edge binary.
var EdgeBin = "/usr/sbin/cfm-edge"

// procRoot is /proc (a seam for tests).
var procRoot = "/proc"

// Directive is the store's directive name.
const Directive = "cfm_certs_shadow"

// params are the parameters CFM's line has, each with the name a cfm-edge that
// reads it exports. An older one refuses the parameter, and with it the whole
// configuration.
var params = []struct{ name, symbol string }{
	{"blob", "cfm_certs_blob_v1"},
	{"own", "cfm_certs_own_v1"},
}

// UpToDate is the way out where a binary cannot read the line, Deploy where
// the live configuration has none that serves.
const (
	UpToDate = "upgrade cfm-edge, or restart the edge into the installed binary out of the path (`cfm edge off`, `systemctl restart cfm-edge`, `cfm edge on`)"
	Deploy   = "deploy CFM's configuration (/usr/share/cfm/scripts/package-proxy-config-deploy.sh says why it was refused), then reload the edge"
	// WayBack: every CFM package since has this store only.
	WayBack = "the way back to the Lua store is the CFM package 2026.12.25-1.195219, the last that has it, and there `cfm edge certs own off` (edge-native/0002-certificate-store in CFM's source); until then `cfm edge off` leaves the origin serving"
)

// Line returns the directive's line in a configuration without its comment,
// and whether it has one.
func Line(conf string) (string, bool) {
	for _, raw := range strings.Split(conf, "\n") {
		code := withoutComment(raw)
		if f := fields(code); len(f) > 0 && f[0] == Directive {
			return strings.TrimSpace(code), true
		}
	}
	return "", false
}

// withoutComment cuts a line's comment as nginx reads it: a '#' at the start
// of a token. One inside a token (`/x#y`) is part of it.
func withoutComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || strings.IndexByte(" \t;", line[i-1]) >= 0) {
			return line[:i]
		}
	}
	return line
}

func fields(line string) []string {
	return strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(" \t\r;", r) })
}

// State is the line and the binaries, as `cfm edge certs` and edge_health
// read them. Each Err means unknown, never "no".
type State struct {
	Conf    bool  // there is a live configuration (or it cannot be read: ConfErr)
	ConfErr error // it cannot be read
	Line    string
	Own     bool // own=on: the store answers every handshake

	BinMissing []string // symbols the line needs and the installed binary lacks
	BinErr     error

	MasterPID     int // 0: no running master (or unknown: MasterErr)
	MasterErr     error
	MasterExe     string
	MasterMissing []string // the same for the running master's binary
	MasterExErr   error
}

// ReadConf reads MainConf into s.
func (s *State) ReadConf() {
	b, err := os.ReadFile(MainConf)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	s.Conf = true
	if err != nil {
		s.ConfErr = err
		return
	}
	s.Line, _ = Line(string(b))
	if s.Line != "" && !strings.Contains(s.Line, ";") {
		// nginx reads on over the next lines; this reader does not
		s.ConfErr = fmt.Errorf("%s goes on over the end of its line: not CFM's own", Directive)
		return
	}
	s.Own = has(s.Line, "own=on")
}

func has(line, arg string) bool {
	for _, f := range fields(line) {
		if f == arg {
			return true
		}
	}
	return false
}

// Shipped reports whether the live configuration has cfm-edge's own store
// answering (own=on). An error (the file is there and cannot be read) is
// unknown, never "no".
func Shipped() (bool, error) {
	var s State
	s.ReadConf()
	return s.Own, s.ConfErr
}

// ReadBinaries reads the installed binary and, when pid > 0, the running
// master's (/proc/<pid>/exe, which is right even when it was replaced on
// disk).
func (s *State) ReadBinaries(pid int) {
	s.BinMissing, s.BinErr = missing(EdgeBin, s.Line)
	s.MasterPID = pid
	if pid <= 0 {
		return
	}
	exe := fmt.Sprintf("%s/%d/exe", procRoot, pid)
	if t, err := os.Readlink(exe); err == nil {
		s.MasterExe = t
	}
	s.MasterMissing, s.MasterExErr = missing(exe, s.Line)
}

// missing are the symbols line needs that the ELF file at path lacks.
func missing(path, line string) ([]string, error) {
	var out []string
	for _, p := range params {
		if !strings.Contains(line, p.name+"=") {
			continue
		}
		ok, err := HasSymbol(path, p.symbol)
		if err != nil {
			return nil, err
		}
		if !ok {
			out = append(out, p.symbol)
		}
	}
	return out, nil
}

// Mismatch says why the line cannot be read by a binary that would load it
// (the installed one at the next test or start, the running master at the next
// reload), or "" when both can or it is unknown.
func (s State) Mismatch() string {
	var why []string
	if s.BinErr == nil && len(s.BinMissing) > 0 {
		why = append(why, "the installed "+EdgeBin+" lacks "+strings.Join(s.BinMissing, " and ")+" (every config test fails, so every reload and the next start)")
	}
	if s.MasterPID > 0 && s.MasterExErr == nil && len(s.MasterMissing) > 0 {
		why = append(why, fmt.Sprintf("the running master (pid %d) lacks %s (a reload does not take: it refuses the config and keeps its old one)", s.MasterPID, strings.Join(s.MasterMissing, " and ")))
	}
	return strings.Join(why, "; ")
}

// Unknown says what of the binaries could not be read, or "".
func (s State) Unknown() string {
	var u []string
	if s.BinErr != nil {
		u = append(u, fmt.Sprintf("the installed binary is unknown (%v)", s.BinErr))
	}
	if s.MasterErr != nil {
		u = append(u, fmt.Sprintf("the running master is unknown (%v)", s.MasterErr))
	} else if s.MasterPID > 0 && s.MasterExErr != nil {
		u = append(u, fmt.Sprintf("the running master's binary is unknown (%v)", s.MasterExErr))
	}
	return strings.Join(u, "; ")
}

// HasSymbol reports whether the ELF file at path exports sym.
func HasSymbol(path, sym string) (bool, error) {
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
		if s.Name == sym && s.Section != elf.SHN_UNDEF {
			return true, nil
		}
	}
	return false, nil
}
