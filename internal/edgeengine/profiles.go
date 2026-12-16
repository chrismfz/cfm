package edgeengine

import "strings"

// Profiles: everything CFM's Go code knows about each in-path edge engine, in
// ONE place. Before this table the same facts (unit names, binaries, conf and
// log dirs, the legacy Lua token path, process aliases) were copied into a
// dozen packages, so adding or changing an edge meant finding every copy, and
// a missed one silently mis-detected the engine (CLAUDE.md §5). A caller that
// needs an edge fact reads it from here; adding an edge is one Profile.
//
// Two orders exist on purpose, and profiles_test.go pins that both name the
// same engines:
//   - Profiles is the DETECTION order (Detect: the first active unit wins;
//     `-t` probes; display order).
//   - fileOrder is the FILE-PRECEDENCE order of the lists where the first
//     readable file wins (trusted_proxies.conf, the worker `user` line, the
//     legacy Lua token, the edge logs' equal-mtime tiebreak).
//
// cfm-edge is the only engine since Angie and OpenResty support were removed
// (2026-12-13). The table and the two orders stay: code that counted engines
// counts with > 1, and a future engine is one Profile plus its place in
// fileOrder.

// Profile is one in-path edge engine as CFM installs and manages it.
type Profile struct {
	// Name is the engine's name and its systemd unit's base name.
	Name string
	// Binaries are where the engine binary lives; `-v` is read from the first
	// that exists.
	Binaries []string
	// Commands are the engine's command names in PATH (`<cmd> -t`).
	Commands []string
	// ConfDir is where CFM's edge config and its sidecars live
	// (cfm-panel-listeners.conf, trusted_proxies.conf, ...).
	ConfDir string
	// PathMarker attributes a config path to this engine (dnat's panel
	// listener files): a path containing it is the engine's. It may be wider
	// than ConfDir (OpenResty's was any "/openresty/" path).
	PathMarker string
	// MainConf is the engine's main config file.
	MainConf string
	// LogDir holds the edge's access/error logs.
	LogDir string
	// LegacyLuaDir is where CFM's Lua (and cfm_token.lua) lived before the
	// shared /var/lib/cfm/lua; still read as a fallback. Empty for an engine
	// that never had one.
	LegacyLuaDir string
	// ConfigHookPaths are files whose presence says CFM is wired into this
	// engine (health's frontend detection scores them).
	ConfigHookPaths []string
	// ProcessAliases are the process names this engine's processes show.
	ProcessAliases []string
	// LuaJIT is the engine's own LuaJIT command line (the VM its workers
	// run), for CFM's Lua selftests: a plain lua 5.x has no `bit` or `ffi`
	// and cannot load CFM's Lua at all. Empty for an engine that ships none.
	LuaJIT string
	// LuaPath and LuaCPath are the module search paths the engine compiles
	// into its workers (cjson, resty.*); its LuaJIT CLI does not know them,
	// so a selftest passes them as LUA_PATH / LUA_CPATH.
	LuaPath  string
	LuaCPath string
}

// LuaJITRuntime is an engine's LuaJIT CLI with the module paths its workers
// use.
type LuaJITRuntime struct {
	Bin   string
	Path  string
	CPath string
}

// Unit is the engine's systemd unit name.
func (p Profile) Unit() string { return p.Name + ".service" }

// ConfPath is name inside the engine's config directory.
func (p Profile) ConfPath(name string) string { return p.ConfDir + "/" + name }

// LogPath is name inside the engine's log directory.
func (p Profile) LogPath(name string) string { return p.LogDir + "/" + name }

// Profiles, in detection order (see the package comment above).
var Profiles = []Profile{
	{
		// cfm-edge: CFM's own edge package (nginx.org nginx + the edge Lua
		// set, chrismfz/cfm-edge), laid out like a distro package. CFM's Lua
		// lives in the shared /var/lib/cfm/lua from day one, so it has no
		// legacy Lua dir. Its config hook is a CFM sidecar, not nginx.conf:
		// the package ships a placeholder nginx.conf, so that file says
		// nothing about CFM being wired in.
		Name:            "cfm-edge",
		Binaries:        []string{"/usr/sbin/cfm-edge"},
		Commands:        []string{"cfm-edge"},
		ConfDir:         "/etc/cfm-edge",
		PathMarker:      "/etc/cfm-edge/",
		MainConf:        "/etc/cfm-edge/nginx.conf",
		LogDir:          "/var/log/cfm-edge",
		LegacyLuaDir:    "",
		ConfigHookPaths: []string{"/etc/cfm-edge/trusted_proxies.conf"},
		ProcessAliases:  []string{"cfm-edge", "nginx"},
		// The package installs the LuaJIT CLI next to its private library
		// ("the luajit CLI for CFM's Lua selftests", cfm-edge's spec); it is
		// not in PATH.
		LuaJIT: "/usr/lib/cfm-edge/luajit/bin/luajit",
		// The spec's LUA_DEFAULT_PATH / LUA_DEFAULT_CPATH (site lualib, then
		// lualib; cjson.so in the C lualib).
		LuaPath:  "/usr/share/cfm-edge/site/lualib/?.lua;/usr/share/cfm-edge/site/lualib/?/init.lua;/usr/share/cfm-edge/lualib/?.lua;/usr/share/cfm-edge/lualib/?/init.lua",
		LuaCPath: "/usr/lib/cfm-edge/lualib/?.so",
	},
}

// fileOrder is the file-precedence order (see the package comment above).
var fileOrder = []string{"cfm-edge"}

// CanonicalLuaToken is the shared, current location of cfm_token.lua.
const CanonicalLuaToken = "/var/lib/cfm/lua/cfm_token.lua"

// Names returns the engine names in detection order.
func Names() []string {
	out := make([]string, 0, len(Profiles))
	for _, p := range Profiles {
		out = append(out, p.Name)
	}
	return out
}

// Lookup returns the profile of the engine named EXACTLY name (the canonical,
// lowercase engine name, e.g. "cfm-edge"). Exact on purpose: the checks it
// replaced were exact, and callers go on to use the string as given (unit
// names, reload commands); a caller that wants leniency normalises first.
func Lookup(name string) (Profile, bool) {
	for _, p := range Profiles {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// NameList is the engine names joined for a message ("cfm-edge", or "a/b").
func NameList() string { return strings.Join(Names(), "/") }

// IsEdge reports whether name is exactly a CFM edge engine's name.
func IsEdge(name string) bool {
	_, ok := Lookup(name)
	return ok
}

// InFileOrder returns the profiles in file-precedence order.
func InFileOrder() []Profile {
	out := make([]Profile, 0, len(fileOrder))
	for _, n := range fileOrder {
		if p, ok := Lookup(n); ok {
			out = append(out, p)
		}
	}
	return out
}

// LuaTokenCandidates is where cfm_token.lua is looked for: the shared path
// first, then each engine's legacy Lua dir in file-precedence order.
func LuaTokenCandidates() []string {
	out := []string{CanonicalLuaToken}
	for _, p := range InFileOrder() {
		if p.LegacyLuaDir == "" {
			continue // an engine that never had a legacy Lua dir (cfm-edge)
		}
		out = append(out, p.LegacyLuaDir+"/cfm_token.lua")
	}
	return out
}

// LuaJITRuntimes is each engine's own LuaJIT CLI with its module paths, in
// detection order (engines that ship none are left out).
func LuaJITRuntimes() []LuaJITRuntime {
	out := make([]LuaJITRuntime, 0, len(Profiles))
	for _, p := range Profiles {
		if p.LuaJIT != "" {
			out = append(out, LuaJITRuntime{Bin: p.LuaJIT, Path: p.LuaPath, CPath: p.LuaCPath})
		}
	}
	return out
}

// ConfFileCandidates is name inside each engine's config dir, in
// file-precedence order.
func ConfFileCandidates(name string) []string {
	out := make([]string, 0, len(fileOrder))
	for _, p := range InFileOrder() {
		out = append(out, p.ConfPath(name))
	}
	return out
}

// LogFileCandidates is name inside each engine's log dir, in file-precedence
// order.
func LogFileCandidates(name string) []string {
	out := make([]string, 0, len(fileOrder))
	for _, p := range InFileOrder() {
		out = append(out, p.LogPath(name))
	}
	return out
}

// Units returns the engines' systemd unit names in detection order.
func Units() []string {
	out := make([]string, 0, len(Profiles))
	for _, p := range Profiles {
		out = append(out, p.Unit())
	}
	return out
}
