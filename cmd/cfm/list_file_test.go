package main

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// listFake records what a list file put in nft: "<set> <element>" -> its time
// (0 = permanent).
type listFake struct {
	got    map[string]time.Duration
	writes int
	fail   bool
}

func (f *listFake) put(set, elem string, ttl *time.Duration) error {
	f.writes++
	if f.fail {
		return errors.New("nft refused")
	}
	if f.got == nil {
		f.got = map[string]time.Duration{}
	}
	f.got[set+" "+elem] = 0
	if ttl != nil {
		f.got[set+" "+elem] = *ttl
	}
	return nil
}
func (f *listFake) AddAllow(ip net.IP, ttl *time.Duration) error {
	return f.put("allow", ip.String(), ttl)
}
func (f *listFake) AddAllowNet(c string, ttl *time.Duration) error { return f.put("allow", c, ttl) }
func (f *listFake) AddBlock(ip net.IP, _ string, ttl *time.Duration) error {
	return f.put("block", ip.String(), ttl)
}
func (f *listFake) AddBlockNet(c string, ttl *time.Duration) error { return f.put("block", c, ttl) }

func writeList(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// An until= that has passed is skipped, never applied (it was, as a permanent
// element); one to come gets the time left, a ttl= its own, a bare line none.
func TestApplyListFile_ExpiredFutureTTL(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	future := time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	path := writeList(t, strings.Join([]string{
		"192.0.2.1 until=" + past,
		"198.51.100.0/28 until=" + past,
		"2001:db8::1 until=" + past + " # a note",
		"192.0.2.2 until=" + future,
		"198.51.100.16/28 until=" + future,
		"192.0.2.3 ttl=30m",
		"198.51.100.32/28 ttl=30m",
		"192.0.2.4",
		"198.51.100.48/28",
		"192.0.2.5",
		"192.0.2.5 until=" + past, // the line in force stands
	}, "\n")+"\n")

	for list, isAllow := range map[string]bool{"allow": true, "block": false} {
		t.Run(list, func(t *testing.T) {
			f, seen := &listFake{}, map[string]string{}
			applyListFile(f, path, isAllow, seen)

			for _, elem := range []string{"192.0.2.2", "198.51.100.16/28"} {
				if d := f.got[list+" "+elem]; d <= 119*time.Minute || d > 2*time.Hour {
					t.Errorf("%s applied for %v, want the 2h left", elem, d)
				}
				delete(f.got, list+" "+elem)
			}
			want := map[string]time.Duration{
				list + " 192.0.2.3":        30 * time.Minute,
				list + " 198.51.100.32/28": 30 * time.Minute,
				list + " 192.0.2.4":        0,
				list + " 198.51.100.48/28": 0,
				list + " 192.0.2.5":        0,
			}
			if !maps.Equal(f.got, want) {
				t.Errorf("applied %v, want %v", f.got, want)
			}

			n := f.writes
			applyListFile(f, path, isAllow, seen)
			if f.writes != n {
				t.Errorf("an unchanged file wrote %d elements again", f.writes-n)
			}
		})
	}
}

// A refused write is tried again on the next apply.
func TestApplyListEntries_RetriesARefusedWrite(t *testing.T) {
	path := writeList(t, "192.0.2.4\n")
	f, seen := &listFake{fail: true}, map[string]string{}
	applyListFile(f, path, true, seen)
	if len(seen) != 0 {
		t.Fatalf("a refused write was marked applied: %v", seen)
	}
	f.fail = false
	applyListFile(f, path, true, seen)
	if _, ok := f.got["allow 192.0.2.4"]; !ok {
		t.Fatal("not applied on the second try")
	}
}

// bulkListFake also takes the bulk path of cfm.deny.
type bulkListFake struct {
	listFake
	fakeBulkBlocker
}

// With enough permanent lines for the bulk path, an expired line is in neither
// path.
func TestApplyListFile_ExpiredDenySkipsTheBulkPath(t *testing.T) {
	var b strings.Builder
	for i := range denyBulkMinBatch {
		fmt.Fprintf(&b, "10.0.0.%d\n", i+1)
	}
	b.WriteString("192.0.2.1 until=" + time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) + "\n")
	b.WriteString("192.0.2.3 ttl=30m\n")

	f := &bulkListFake{}
	applyListFile(f, writeList(t, b.String()), false, map[string]string{})
	if len(f.fakeBulkBlocker.got) != denyBulkMinBatch {
		t.Errorf("bulk took %d, want the %d permanent lines", len(f.fakeBulkBlocker.got), denyBulkMinBatch)
	}
	if want := map[string]time.Duration{"block 192.0.2.3": 30 * time.Minute}; !maps.Equal(f.listFake.got, want) {
		t.Errorf("per-IP path applied %v, want %v", f.listFake.got, want)
	}
}

var _ listSets = (*listFake)(nil)
