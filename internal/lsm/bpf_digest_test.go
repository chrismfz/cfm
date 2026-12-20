//go:build linux

package lsm

import (
	"strconv"
	"strings"
	"testing"
)

func TestRunningBPFDigest_StableAndCarriesTheGeneration(t *testing.T) {
	d := RunningBPFDigest()
	if d == "" || d != RunningBPFDigest() {
		t.Fatalf("digest empty or unstable: %q", d)
	}
	if !strings.HasSuffix(d, "-g"+strconv.Itoa(bpfLoaderGeneration)) {
		t.Fatalf("digest %q does not carry loader generation %d", d, bpfLoaderGeneration)
	}
	if strings.ContainsAny(d, "\t\n") {
		t.Fatalf("digest %q would break the marker's tab format", d)
	}
}

func TestWithRunningBPF(t *testing.T) {
	if got := withRunningBPF(BuildMarker{Version: "v"}); got.BPF != RunningBPFDigest() {
		t.Fatalf("withRunningBPF left BPF %q", got.BPF)
	}
	if got := withRunningBPF(BuildMarker{Version: "v", BPF: "x"}); got.BPF != "x" {
		t.Fatalf("withRunningBPF overwrote an explicit digest: %q", got.BPF)
	}
	if lc := NewLifecycle(BuildMarker{Version: "v"}); lc.build.BPF != RunningBPFDigest() {
		t.Fatalf("NewLifecycle did not stamp the running digest: %+v", lc.build)
	}
}
