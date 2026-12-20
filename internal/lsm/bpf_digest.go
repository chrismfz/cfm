//go:build linux

package lsm

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// bpfLoaderGeneration names the load-time logic that shapes the pinned
// kernel state beyond the BPF object's bytes: which program each policy
// attaches (programsFor, the drift picks), the constants rewritten at load
// (rewriteConstants), the pin file names (pinLinkFiles) and the map layout
// the daemon populates. Bump it in the change that alters any of those in a
// way the pinned state must follow, or an upgrade whose BPF object did not
// change adopts the old pins (RunningBPFDigest).
const bpfLoaderGeneration = 1

// RunningBPFDigest identifies the BPF this binary would pin: a sha256 of the
// embedded BPF object plus bpfLoaderGeneration. It is stamped into the build
// marker next to the build, and an upgrade whose digest matches the pinned
// one adopts the pins instead of tearing them down (pinsReusable).
//
// Why it matters (2026-12-20): every teardown of a pinned LSM / fentry link
// costs the kernel one RCU-tasks grace period under ftrace's direct_mutex on
// EL9/EL10 kernels. Under load a grace period took 10-60 s; the refresh that
// tore down all 28 links at once left kworkers and the daemon blocked for
// minutes (qualityweb 2026-12-01 and -18, hung-task reports) and rebooted
// titan through hung_task_panic. Most releases do not touch the BPF at all,
// so most upgrades need no teardown.
func RunningBPFDigest() string {
	sum := sha256.Sum256(_CfmlsmBytes)
	return hex.EncodeToString(sum[:12]) + "-g" + strconv.Itoa(bpfLoaderGeneration)
}

// withRunningBPF returns m with its BPF digest set to this binary's, unless
// it already carries one. Every marker writer goes through it: the marker
// describes what is pinned, and what this binary pins is its own BPF.
func withRunningBPF(m BuildMarker) BuildMarker {
	if m.BPF == "" {
		m.BPF = RunningBPFDigest()
	}
	return m
}
