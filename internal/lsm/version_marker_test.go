package lsm

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuildMarker_StringEqual(t *testing.T) {
	a := BuildMarker{Version: "2026.05.18-1", BuildTime: "2026-05-18T21:10Z"}
	b := BuildMarker{Version: "2026.05.18-1", BuildTime: "2026-05-18T21:10Z"}
	if !a.Equal(b) {
		t.Fatalf("equal markers reported as different")
	}
	if a.String() != "2026.05.18-1\t2026-05-18T21:10Z" {
		t.Fatalf("unexpected String(): %q", a.String())
	}

	c := BuildMarker{Version: "2026.05.18-1", BuildTime: "different"}
	if a.Equal(c) {
		t.Fatalf("markers with different BuildTime reported as equal")
	}
}

func TestWriteReadBuildMarker_Roundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "marker")

	want := BuildMarker{Version: "2026.05.18-1.180744.el10", BuildTime: "2026-05-18T21:10Z"}
	if err := WriteBuildMarker(path, want); err != nil {
		t.Fatalf("WriteBuildMarker: %v", err)
	}
	got, present, err := ReadBuildMarker(path)
	if err != nil {
		t.Fatalf("ReadBuildMarker: %v", err)
	}
	if !present {
		t.Fatal("marker not present after write")
	}
	if !got.Equal(want) {
		t.Fatalf("roundtrip mismatch: got=%+v want=%+v", got, want)
	}
}

func TestReadBuildMarker_Absent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "does-not-exist")
	_, present, err := ReadBuildMarker(path)
	if err != nil {
		t.Fatalf("absent marker returned err: %v", err)
	}
	if present {
		t.Fatal("absent marker reported as present")
	}
}

func TestReadBuildMarker_Malformed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "marker")
	if err := os.WriteFile(path, []byte("\n"), 0o644); err != nil {
		t.Fatalf("seed marker: %v", err)
	}
	_, present, err := ReadBuildMarker(path)
	if err == nil {
		t.Fatal("malformed marker should return error")
	}
	if present {
		t.Fatal("malformed marker reported as present")
	}
}

func TestWriteBuildMarker_Atomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "marker")

	// First write creates the file.
	if err := WriteBuildMarker(path, BuildMarker{Version: "v1", BuildTime: "t1"}); err != nil {
		t.Fatalf("first write: %v", err)
	}
	// Second write overwrites atomically (rename, not truncate+write).
	if err := WriteBuildMarker(path, BuildMarker{Version: "v2", BuildTime: "t2"}); err != nil {
		t.Fatalf("second write: %v", err)
	}
	got, present, err := ReadBuildMarker(path)
	if err != nil || !present {
		t.Fatalf("post-overwrite read: present=%v err=%v", present, err)
	}
	if got.Version != "v2" || got.BuildTime != "t2" {
		t.Fatalf("overwrite did not stick: %+v", got)
	}

	// No leftover temp files from CreateTemp.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		if e.Name() != "marker" {
			t.Errorf("leftover file in marker dir: %s", e.Name())
		}
	}
}

func TestBuildMarker_BPFDigestRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker")
	want := BuildMarker{Version: "2026.12.20-1.194549.el9", BuildTime: "2026-12-20T19:45:49", BPF: "0123abcd-g1"}
	if err := WriteBuildMarker(path, want); err != nil {
		t.Fatal(err)
	}
	got, present, err := ReadBuildMarker(path)
	if err != nil || !present || !got.Equal(want) {
		t.Fatalf("roundtrip: got=%+v present=%v err=%v", got, present, err)
	}
}

// A marker written before the BPF digest (two fields) still parses, with
// no digest.
func TestReadBuildMarker_LegacyTwoFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker")
	if err := os.WriteFile(path, []byte("2026.12.20\t2026-12-20T00:48:47\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, present, err := ReadBuildMarker(path)
	if err != nil || !present {
		t.Fatalf("present=%v err=%v", present, err)
	}
	if got.Version != "2026.12.20" || got.BuildTime != "2026-12-20T00:48:47" || got.BPF != "" {
		t.Fatalf("legacy marker parsed as %+v", got)
	}
}

func TestPinsReusable(t *testing.T) {
	b1 := BuildMarker{Version: "2026.12.20", BuildTime: "T1"}
	b2 := BuildMarker{Version: "2026.12.20", BuildTime: "T2"}
	withBPF := func(m BuildMarker, d string) BuildMarker { m.BPF = d; return m }
	cases := []struct {
		name            string
		pinned, running BuildMarker
		want            bool
	}{
		{"new build, same BPF: adopt (no teardown on upgrade)", withBPF(b1, "aa-g1"), withBPF(b2, "aa-g1"), true},
		{"same build, same BPF", withBPF(b1, "aa-g1"), withBPF(b1, "aa-g1"), true},
		{"BPF changed: refresh", withBPF(b1, "aa-g1"), withBPF(b2, "bb-g1"), false},
		{"loader generation bumped: refresh", withBPF(b1, "aa-g1"), withBPF(b2, "aa-g2"), false},
		{"BPF changed, same build string: refresh", withBPF(b1, "aa-g1"), withBPF(b1, "bb-g1"), false},
		{"legacy marker, new build: refresh once", b1, withBPF(b2, "aa-g1"), false},
		{"legacy marker, same build: adopt", b1, withBPF(b1, "aa-g1"), true},
	}
	for _, tc := range cases {
		got, why := pinsReusable(tc.pinned, tc.running)
		if got != tc.want || why == "" {
			t.Errorf("%s: got %v (%q), want %v", tc.name, got, why, tc.want)
		}
	}
}
