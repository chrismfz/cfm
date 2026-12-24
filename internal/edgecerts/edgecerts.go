// Package edgecerts reads and edits the drop-in of cfm-edge's native
// certificate store (`cfm_certs_shadow`, cfm-edge ROADMAP §4) and tells
// whether a cfm-edge binary can read its `serve=` parameter (phase 3b,
// docs/ssl-collector.md "Phase 3b"), its `blob=` (phase 3c step 3), its
// `parse=` (every pair parsed with OpenSSL at load, a phase 4 prerequisite)
// and its `callback=` (phase 4a: the native store answers a handshake first).
//
// Since phase 4c's step B the directive is a line of CFM's own cfm-edge.conf
// (MainConf, State.Shipped) and nothing here edits it. What follows is about
// a node whose live configuration is older: there
// the drop-in is the state, included as
// /etc/cfm-edge/cfm-certs.con[f]. On the canaries it is the operator's own
// file (one directive line and comments), so it is edited in place, never
// rewritten from a template: only the one parameter asked for (serve=,
// blob=, parse=, callback=) changes. `<param>=off` is never written: a cfm-edge that
// does not know the parameter refuses `=off` as much as `=on`, so off
// removes it.
//
// scripts/cfm-edge-certs-guard.sh removes each of them before an edge start
// when the binary lacks its symbol (a downgrade); its awk and StripParam make
// the same file, byte for byte (TestGuardScriptMatchesStripServe, ...Blob,
// ...Parse, ...Callback).
package edgecerts

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// DropIn is the drop-in cfm-edge.conf includes (a glob: absent = no store).
var DropIn = "/etc/cfm-edge/cfm-certs.conf"

// MainConf is the edge's live configuration. Since phase 4c's step B CFM's
// own holds the directive itself (own=on, no Lua behind it) and does not
// include DropIn, which then nobody reads: State reads the line there first.
var MainConf = "/etc/cfm-edge/nginx.conf"

// ShippedWayBack is what replaces `cfm edge certs ... off` where the
// directive is CFM's own configuration.
const ShippedWayBack = "the way back is the previous CFM package, whose configuration brings the edge's Lua store back"

// ShippedLine is the directive's line in a main configuration (outside a
// comment), and whether it has one.
func ShippedLine(conf string) (string, bool) {
	for _, raw := range strings.Split(conf, "\n") {
		code, _ := codeAndComment(raw)
		f := strings.Fields(code)
		if len(f) > 0 && f[0] == Directive {
			return code, true
		}
	}
	return "", false
}

// Shipped reports whether the live configuration has cfm-edge's own store with
// no Lua behind it: the directive itself, own=on.
// An error (the file is there and cannot be read) is unknown, never "no".
func Shipped() (bool, error) {
	b, err := os.ReadFile(MainConf)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	line, ok := ShippedLine(string(b))
	if !ok {
		return false, nil
	}
	p, err := Parse(line)
	if err != nil {
		return false, err
	}
	return p.OwnOn(), nil
}

// EdgeBin is the installed cfm-edge binary.
var EdgeBin = "/usr/sbin/cfm-edge"

// PackageGuardGlob is cfm-edge's own downgrade guard, one per build: its
// rpm preun / deb postrm removes serve= when another cfm-edge replaces it and
// the binary then installed lacks ServeSymbol. A build without it
// (20261218.150211 and older) leaves serve= behind on a downgrade, next to a
// binary that refuses it; only this package's guard before a start is left.
var PackageGuardGlob = "/usr/lib/cfm-edge/certs-serve-guard-*.sh"

// HasPackageGuard: the installed cfm-edge carries its downgrade guard: the
// executable certs-serve-guard-<V>-<R>.sh of THIS build, its version read
// from `cfm-edge -v` ("(cfm-edge-<V>-<R>)"); a guard file left behind by
// another build does not count. When the version cannot be read, any
// executable match counts.
func HasPackageGuard() bool {
	exec := func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
	}
	if vr := InstalledVersion(); vr != "" {
		return exec(strings.Replace(PackageGuardGlob, "*", vr, 1))
	}
	m, _ := filepath.Glob(PackageGuardGlob)
	for _, p := range m {
		if exec(p) {
			return true
		}
	}
	return false
}

// edgeVersionRe is cfm-edge's build in `cfm-edge -v`.
var edgeVersionRe = regexp.MustCompile(`\(cfm-edge-([0-9][0-9A-Za-z.]*-[0-9][0-9A-Za-z.]*)\)`)

// EdgeVersionOutput runs `cfm-edge -v` (a seam for tests).
var EdgeVersionOutput = func() ([]byte, error) {
	return osexec.Command(EdgeBin, "-v").CombinedOutput()
}

// InstalledVersion is the installed cfm-edge's <version>-<release>, or "".
func InstalledVersion() string {
	out, err := EdgeVersionOutput()
	if err != nil {
		return ""
	}
	if m := edgeVersionRe.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

// ServeSymbol is what a cfm-edge that reads `serve=` exports (cfm-edge #75).
const ServeSymbol = "cfm_certs_serve_v1"

// BlobSymbol is what a cfm-edge that reads `blob=` exports (phase 3c step
// 3: the store loads the daemon's dump.blob in place of parsing dump.json).
const BlobSymbol = "cfm_certs_blob_v1"

// ParseSymbol is what a cfm-edge that reads `parse=` exports (cfm-edge #96:
// every pair parsed with OpenSSL at load, as the Lua's store_pair).
const ParseSymbol = "cfm_certs_parse_v1"

// CallbackSymbol is what a cfm-edge that reads `callback=` exports (phase
// 4a, cfm-edge #105: the native store answers a handshake before the Lua).
const CallbackSymbol = "cfm_certs_callback_v1"

// AloneSymbol is what a cfm-edge that reads `alone=` exports (phase 4b: the
// Lua's certificate store sleeps while the native one answers).
const AloneSymbol = "cfm_certs_alone_v1"

// OwnSymbol is what a cfm-edge that reads `own=` exports (phase 4c: the
// certificate callback is cfm-edge's own, the Lua's is never asked).
const OwnSymbol = "cfm_certs_own_v1"

// The drop-in's parameters this package edits, each with the symbol that
// says a binary reads it. The guard (scripts/cfm-edge-certs-guard.sh) knows
// the same six.
const (
	ParamServe    = "serve"
	ParamBlob     = "blob"
	ParamParse    = "parse"
	ParamCallback = "callback"
	ParamAlone    = "alone"
	ParamOwn      = "own"
)

// Params is every parameter this package edits, in the order they are
// judged and named, with its symbol: the one list (SymbolOf, Parse, the
// regexps, State, Mismatch all read it).
//
// Command is the word of `cfm edge certs <word> on|off` that switches it.
var Params = []struct{ Name, Symbol, Command string }{
	{ParamServe, ServeSymbol, "serve"},
	{ParamBlob, BlobSymbol, "blob"},
	{ParamParse, ParseSymbol, "parse"},
	{ParamCallback, CallbackSymbol, "native"},
	{ParamAlone, AloneSymbol, "alone"},
	{ParamOwn, OwnSymbol, "own"},
}

// OffCommand is the command that removes param from the drop-in.
func OffCommand(param string) string {
	for _, p := range Params {
		if p.Name == param {
			return "cfm edge certs " + p.Command + " off"
		}
	}
	return ""
}

// SymbolOf is the exported name that says a binary reads param, "" for a
// parameter this package does not know.
func SymbolOf(param string) string {
	for _, p := range Params {
		if p.Name == param {
			return p.Symbol
		}
	}
	return ""
}

// Directive is the store's directive name.
const Directive = "cfm_certs_shadow"

// Parsed is the drop-in's one directive.
type Parsed struct {
	Line     int      // its index in the file's lines
	Args     []string // its parameters after the directive name, without the ";"
	Serve    string   // "on", "off" or "" (no serve=)
	Blob     string   // "on", "off" or "" (no blob=)
	ParseOpt string   // "on", "off" or "" (no parse=)
	Callback string   // "on", "off" or "" (no callback=)
	Alone    string   // "on", "off" or "" (no alone=)
	Own      string   // "on", "off" or "" (no own=)
}

// ServeOn: the drop-in asks the store to serve.
func (p Parsed) ServeOn() bool { return p.Serve == "on" }

// BlobOn: the drop-in asks the store to load the daemon's blob.
func (p Parsed) BlobOn() bool { return p.Blob == "on" }

// ParseOn: the drop-in asks the store to parse every pair at load.
func (p Parsed) ParseOn() bool { return p.ParseOpt == "on" }

// CallbackOn: the drop-in asks the store to answer handshakes first (own=on
// does, whatever callback= says).
func (p Parsed) CallbackOn() bool { return p.Callback == "on" || p.OwnOn() }

// AloneOn: the drop-in lets the Lua's store sleep (only with CallbackOn;
// own=on does, whatever alone= says).
func (p Parsed) AloneOn() bool { return p.Alone == "on" || p.OwnOn() }

// OwnOn: the edge answers handshakes with cfm-edge's own callback, and no
// Lua stands behind it.
func (p Parsed) OwnOn() bool { return p.Own == "on" }

// Value is param's value ("on", "off" or "").
func (p Parsed) Value(param string) string {
	if v := p.field(param); v != nil {
		return *v
	}
	return ""
}

// field is the field that holds param's value, nil for an unknown one.
func (p *Parsed) field(param string) *string {
	switch param {
	case ParamServe:
		return &p.Serve
	case ParamBlob:
		return &p.Blob
	case ParamParse:
		return &p.ParseOpt
	case ParamCallback:
		return &p.Callback
	case ParamAlone:
		return &p.Alone
	case ParamOwn:
		return &p.Own
	}
	return nil
}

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
		line, _ := codeAndComment(raw)
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if found {
			return Parsed{}, fmt.Errorf("%w: a second statement on line %d", ErrShape, i+1)
		}
		for k := 0; k < len(line); k++ {
			if line[k] >= 0x80 || (line[k] < 0x20 && line[k] != '\t' && line[k] != '\r') {
				return Parsed{}, fmt.Errorf("%w: line %d has a byte nginx would read otherwise", ErrShape, i+1)
			}
		}
		if strings.ContainsAny(line, "'\"{}\\$") {
			return Parsed{}, fmt.Errorf("%w: line %d has quotes, braces, a backslash or a variable", ErrShape, i+1)
		}
		if !strings.HasSuffix(line, ";") || strings.Count(line, ";") != 1 {
			return Parsed{}, fmt.Errorf("%w: line %d is not one statement ending in ';'", ErrShape, i+1)
		}
		// nginx splits on space, tab, CR and LF only (strings.Fields would
		// also split on a non-ASCII space, which is refused above anyway)
		f := strings.FieldsFunc(strings.TrimSuffix(line, ";"), func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\r'
		})
		if len(f) < 2 || f[0] != Directive {
			return Parsed{}, fmt.Errorf("%w: line %d is not %s <path> …", ErrShape, i+1, Directive)
		}
		p.Line, p.Args = i, f[1:]
		for _, a := range p.Args {
			for _, prm := range Params {
				k := prm.Name
				v, ok := strings.CutPrefix(a, k+"=")
				if !ok {
					continue
				}
				if v != "on" && v != "off" {
					return Parsed{}, fmt.Errorf("%w: line %d has %s=%s", ErrShape, i+1, k, v)
				}
				dst := p.field(k)
				if *dst != "" {
					return Parsed{}, fmt.Errorf("%w: line %d has %s= twice", ErrShape, i+1, k)
				}
				*dst = v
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
// `serve=on` to the one directive line Parse accepts (every other parameter
// in its order, the indentation and a trailing comment stay); off is
// StripServe (never writes serve=off), which needs no shape: the way out
// must work on any file.
func SetServe(text string, on bool) (string, error) {
	return SetParam(text, ParamServe, on)
}

// SetParam is SetServe for any parameter of Params: on appends
// `<param>=on`, off strips it (StripParam), never writing `=off`.
func SetParam(text, param string, on bool) (string, error) {
	if SymbolOf(param) == "" {
		return "", fmt.Errorf("unknown parameter %q", param)
	}
	if !on {
		return StripParam(text, param), nil
	}
	p, err := Parse(text)
	if err != nil {
		return "", err
	}
	lines := strings.Split(text, "\n")
	raw := lines[p.Line]
	indent := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
	comment := ""
	if _, c := codeAndComment(raw); c != "" {
		comment = " " + c
	}
	args := make([]string, 0, len(p.Args)+1)
	for _, a := range p.Args {
		if !strings.HasPrefix(a, param+"=") {
			args = append(args, a)
		}
	}
	args = append(args, param+"=on")
	lines[p.Line] = indent + Directive + " " + strings.Join(args, " ") + ";" + comment
	return strings.Join(lines, "\n"), nil
}

// A <param>= outside a comment: after a space or tab, or at the start of a
// line (a statement nginx reads over two lines). The guard's awk uses the
// same two expressions. One pair per parameter of Params.
var paramRe = func() map[string][2]*regexp.Regexp {
	m := map[string][2]*regexp.Regexp{}
	for _, p := range Params {
		q := regexp.QuoteMeta(p.Name)
		m[p.Name] = [2]*regexp.Regexp{regexp.MustCompile(`[ \t]+` + q + `=[^ \t;]*`), regexp.MustCompile(`^` + q + `=[^ \t;]*`)}
	}
	return m
}()

// codeAndComment splits a line where nginx starts a comment: a '#' that
// begins a token (the line's first byte, or after a space or tab). A '#'
// inside a token (`/x#y`) is part of it. The guard's awk splits the same way.
func codeAndComment(line string) (string, string) {
	j := -1
	if strings.HasPrefix(line, "#") {
		j = 0
	} else if k := strings.Index(line, " #"); k >= 0 {
		j = k + 1
	}
	if k := strings.Index(line, "\t#"); k >= 0 && (j < 0 || k+1 < j) {
		j = k + 1
	}
	if j >= 0 {
		return line[:j], line[j:]
	}
	return line, ""
}

// HasServeParam: any serve= outside a comment, on any line.
func HasServeParam(text string) bool { return HasParam(text, ParamServe) }

// HasParam: any <param>= outside a comment, on any line (false for a
// parameter not in Params).
func HasParam(text, param string) bool {
	re, ok := paramRe[param]
	if !ok {
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		code, _ := codeAndComment(line)
		if re[0].MatchString(code) || re[1].MatchString(code) {
			return true
		}
	}
	return false
}

// StripServe removes every serve= parameter outside a comment, on any line,
// with the whitespace before it; nothing else changes (scripts/
// cfm-edge-certs-guard.sh does the same with awk).
func StripServe(text string) string { return StripParam(text, ParamServe) }

// StripParam removes every <param>= outside a comment, on any line, as
// StripServe does for serve=.
func StripParam(text, param string) string {
	re, ok := paramRe[param]
	if !ok {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		code, comment := codeAndComment(line)
		code = re[0].ReplaceAllString(code, "")
		code = re[1].ReplaceAllString(code, "")
		lines[i] = code + comment
	}
	return strings.Join(lines, "\n")
}

// Resolve is the file to edit for DropIn: its target when it is a symlink
// (an edit replaces the file through a rename, which would replace the link
// itself and leave the target as it was).
func Resolve() (string, error) {
	return filepath.EvalSymlinks(DropIn)
}

// HasServe reports whether the ELF file at path exports ServeSymbol. A path
// under /proc/<pid>/exe reads the running binary, even one replaced on disk.
func HasServe(path string) (bool, error) { return HasSymbol(path, ServeSymbol) }

// HasBlob reports whether the ELF file at path exports BlobSymbol.
func HasBlob(path string) (bool, error) { return HasSymbol(path, BlobSymbol) }

// HasParse reports whether the ELF file at path exports ParseSymbol.
func HasParse(path string) (bool, error) { return HasSymbol(path, ParseSymbol) }

// HasCallback reports whether the ELF file at path exports CallbackSymbol.
func HasCallback(path string) (bool, error) { return HasSymbol(path, CallbackSymbol) }

// HasAlone reports whether the ELF file at path exports AloneSymbol.
func HasAlone(path string) (bool, error) { return HasSymbol(path, AloneSymbol) }

// HasOwn reports whether the ELF file at path exports OwnSymbol.
func HasOwn(path string) (bool, error) { return HasSymbol(path, OwnSymbol) }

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

// State is the drop-in and the binaries, as `cfm edge certs` and
// edge_health read them. Each Err means unknown, never "no".
type State struct {
	Exists bool
	// Shipped: the directive is in MainConf itself (CFM's configuration), so
	// this is its line and not DropIn's, and no switch edits it
	Shipped    bool
	Parsed     Parsed
	FileErr    error // unreadable, or a shape Parse refuses
	ServeParam bool  // a serve= outside a comment (HasServeParam), whatever the shape
	BlobParam  bool  // a blob= outside a comment (HasParam), whatever the shape
	ParseParam bool  // a parse= outside a comment (HasParam), whatever the shape
	// CallbackParam: a callback= outside a comment (HasParam), whatever the
	// shape
	CallbackParam bool
	AloneParam    bool // an alone= outside a comment (HasParam), whatever the shape
	OwnParam      bool // an own= outside a comment (HasParam), whatever the shape

	BinServe bool // the installed binary exports ServeSymbol
	BinBlob  bool // the installed binary exports BlobSymbol
	BinParse bool // the installed binary exports ParseSymbol
	// BinCallback: the installed binary exports CallbackSymbol
	BinCallback bool
	BinAlone    bool // the installed binary exports AloneSymbol
	BinOwn      bool // the installed binary exports OwnSymbol
	BinErr      error
	PkgGuard    bool // the installed cfm-edge carries its downgrade guard (HasPackageGuard)

	MasterPID   int // 0: no running master (or unknown: MasterErr)
	MasterErr   error
	MasterServe bool // the running master's binary exports ServeSymbol
	MasterBlob  bool // the running master's binary exports BlobSymbol
	MasterParse bool // the running master's binary exports ParseSymbol
	// MasterCallback: the running master's binary exports CallbackSymbol
	MasterCallback bool
	MasterAlone    bool // the running master's binary exports AloneSymbol
	MasterOwn      bool // the running master's binary exports OwnSymbol
	MasterExe      string
	MasterExErr    error
}

// File is the file s was read from.
func (s State) File() string {
	if s.Shipped {
		return MainConf
	}
	return DropIn
}

// ReadFile reads the directive into s: from MainConf where CFM's
// configuration holds it, else from the drop-in.
func (s *State) ReadFile() {
	conf, err := os.ReadFile(MainConf)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.Exists, s.FileErr = true, err
		return
	}
	if line, ok := ShippedLine(string(conf)); ok {
		s.Shipped = true
		s.setText(line)
		return
	}
	b, err := os.ReadFile(DropIn)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return
	case err != nil:
		s.Exists, s.FileErr = true, err
		return
	}
	s.setText(string(b))
}

func (s *State) setText(text string) {
	s.Exists = true
	s.ServeParam = HasServeParam(text)
	s.BlobParam = HasParam(text, ParamBlob)
	s.ParseParam = HasParam(text, ParamParse)
	s.CallbackParam = HasParam(text, ParamCallback)
	s.AloneParam = HasParam(text, ParamAlone)
	s.OwnParam = HasParam(text, ParamOwn)
	s.Parsed, s.FileErr = Parse(text)
}

// ReadBinaries reads the installed binary and, when pid > 0, the running
// master's (/proc/<pid>/exe).
func (s *State) ReadBinaries(pid int) {
	if _, err := os.Stat(EdgeBin); err != nil {
		s.BinErr = err
	} else {
		s.BinServe, s.BinErr = HasServe(EdgeBin)
		if s.BinErr == nil {
			s.BinBlob, s.BinErr = HasBlob(EdgeBin)
		}
		if s.BinErr == nil {
			s.BinParse, s.BinErr = HasParse(EdgeBin)
		}
		if s.BinErr == nil {
			s.BinCallback, s.BinErr = HasCallback(EdgeBin)
		}
		if s.BinErr == nil {
			s.BinAlone, s.BinErr = HasAlone(EdgeBin)
		}
		if s.BinErr == nil {
			s.BinOwn, s.BinErr = HasOwn(EdgeBin)
		}
	}
	s.PkgGuard = HasPackageGuard()
	s.MasterPID = pid
	if pid <= 0 {
		return
	}
	exe := fmt.Sprintf("%s/%d/exe", procRoot, pid)
	if t, err := os.Readlink(exe); err == nil {
		s.MasterExe = t
	}
	s.MasterServe, s.MasterExErr = HasServe(exe)
	if s.MasterExErr == nil {
		s.MasterBlob, s.MasterExErr = HasBlob(exe)
	}
	if s.MasterExErr == nil {
		s.MasterParse, s.MasterExErr = HasParse(exe)
	}
	if s.MasterExErr == nil {
		s.MasterCallback, s.MasterExErr = HasCallback(exe)
	}
	if s.MasterExErr == nil {
		s.MasterAlone, s.MasterExErr = HasAlone(exe)
	}
	if s.MasterExErr == nil {
		s.MasterOwn, s.MasterExErr = HasOwn(exe)
	}
}

// procRoot is /proc (a seam for tests).
var procRoot = "/proc"

// Uses is one parameter of the drop-in and who reads it.
type Uses struct {
	Param  string
	Has    bool // in the drop-in, outside a comment, whatever its shape
	Bin    bool // the installed binary exports its symbol
	Master bool // the running master's binary exports it
}

// Uses is every parameter of Params, in that order: the one place that maps
// a parameter to State's fields.
func (s State) Uses() []Uses {
	return []Uses{
		{ParamServe, s.ServeParam, s.BinServe, s.MasterServe},
		{ParamBlob, s.BlobParam, s.BinBlob, s.MasterBlob},
		{ParamParse, s.ParseParam, s.BinParse, s.MasterParse},
		{ParamCallback, s.CallbackParam, s.BinCallback, s.MasterCallback},
		{ParamAlone, s.AloneParam, s.BinAlone, s.MasterAlone},
		{ParamOwn, s.OwnParam, s.BinOwn, s.MasterOwn},
	}
}

// UsesOf is Uses' row for param (a zero row for an unknown one).
func (s State) UsesOf(param string) Uses {
	for _, u := range s.Uses() {
		if u.Param == param {
			return u
		}
	}
	return Uses{}
}

// Present are the parameters the drop-in has outside a comment.
func (s State) Present() []string {
	var ps []string
	for _, u := range s.Uses() {
		if u.Has {
			ps = append(ps, u.Param)
		}
	}
	return ps
}

// Mismatch says why a drop-in with one of Params cannot be read by a binary
// that would load it (the installed one at the next start or test, the
// running master at the next reload), or "" when there is none or it is
// unknown.
func (s State) Mismatch() string {
	if !s.Exists {
		return ""
	}
	var why []string
	for _, c := range s.Uses() {
		if !c.Has {
			continue
		}
		sym := SymbolOf(c.Param)
		if s.BinErr == nil && !c.Bin {
			why = append(why, "the installed "+EdgeBin+" lacks "+sym+" (every config test fails, so every reload and the next start, until "+c.Param+"= goes)")
		}
		if s.MasterPID > 0 && s.MasterExErr == nil && !c.Master {
			why = append(why, fmt.Sprintf("the running master (pid %d) lacks %s (a reload does not take: it refuses the config and keeps its old one)", s.MasterPID, sym))
		}
	}
	return strings.Join(why, "; ")
}

// MismatchParams are the parameters Mismatch is about, in Params' order, for
// the way out it names (every one must go).
func (s State) MismatchParams() []string {
	if !s.Exists {
		return nil
	}
	var ps []string
	for _, c := range s.Uses() {
		if c.Has && ((s.BinErr == nil && !c.Bin) || (s.MasterPID > 0 && s.MasterExErr == nil && !c.Master)) {
			ps = append(ps, c.Param)
		}
	}
	return ps
}

// MismatchParam is the first of MismatchParams, "" when there is none.
func (s State) MismatchParam() string {
	if ps := s.MismatchParams(); len(ps) > 0 {
		return ps[0]
	}
	return ""
}

// WayOut is the command(s) that remove what Mismatch is about: "cfm edge
// certs serve off", "... blob off", or all of them joined by " and ". Where
// the directive is CFM's configuration no switch removes it: "".
func (s State) WayOut() string {
	if s.Shipped {
		return ""
	}
	var w []string
	for _, p := range s.MismatchParams() {
		w = append(w, OffCommand(p))
	}
	return strings.Join(w, " and ")
}
