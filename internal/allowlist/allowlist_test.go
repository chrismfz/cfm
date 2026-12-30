package allowlist

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadEntriesFromFile_ResolvesHostnamesWithTTL(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "cfm.allow")
	if err := os.WriteFile(path, []byte("198.51.100.2 ttl=1m\nexample.test until=2030-01-02T03:04:05Z\nbad_host\n"), 0600); err != nil {
		t.Fatal(err)
	}

	entries, meta, err := ReadEntriesFromFile(context.Background(), path, ReadOptions{
		ResolveHostnames: true,
		LookupHost: func(_ context.Context, host string) ([]net.IP, error) {
			if host != "example.test" {
				return nil, nil
			}
			return []net.IP{net.ParseIP("203.0.113.9")}, nil
		},
	})
	if err != nil {
		t.Fatalf("read entries: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries=%d want=2", len(entries))
	}
	if got := entries[0].TTL; got == nil || *got != time.Minute {
		t.Fatalf("ttl=%v want=1m", got)
	}
	if got := entries[1].IP.String(); got != "203.0.113.9" {
		t.Fatalf("resolved ip=%q", got)
	}
	if len(meta) != 3 {
		t.Fatalf("meta=%d want=3", len(meta))
	}
	if meta[2].Note == "" {
		t.Fatalf("expected invalid hostname note")
	}
}

func TestBuildSnapshot_AggregatesSourcesAndInlineTokens(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "cfm.allow"), []byte("198.51.100.0/24\nallow.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "cfm.dyndns"), []byte("dyn.example\n"), 0600); err != nil {
		t.Fatal(err)
	}

	snap, err := BuildSnapshot(context.Background(), SnapshotOptions{
		Sources: []SnapshotSource{
			{Path: filepath.Join(tmp, "cfm.allow"), ResolveHostnames: true},
			{Path: filepath.Join(tmp, "cfm.dyndns"), ResolveHostnames: true},
		},
		ExtraTokens: []string{"api.example"},
		LookupHost: func(_ context.Context, host string) ([]net.IP, error) {
			switch host {
			case "allow.example":
				return []net.IP{net.ParseIP("203.0.113.7")}, nil
			case "dyn.example":
				return []net.IP{net.ParseIP("203.0.113.8")}, nil
			case "api.example":
				return []net.IP{net.ParseIP("203.0.113.9")}, nil
			default:
				return nil, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("build snapshot: %v", err)
	}
	for _, ip := range []string{"203.0.113.7", "203.0.113.8", "203.0.113.9"} {
		if _, ok := snap.ExactIPs[ip]; !ok {
			t.Fatalf("missing ip %s", ip)
		}
	}
	if len(snap.CIDRNets) != 1 || snap.CIDRNets[0].String() != "198.51.100.0/24" {
		t.Fatalf("cidrs=%v", snap.CIDRNets)
	}
	if len(snap.Metadata) == 0 {
		t.Fatalf("expected metadata")
	}
}

func TestEntryOverAndDuration(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { u := now.Add(d); return &u }
	dur := func(d time.Duration) *time.Duration { return &d }
	for name, c := range map[string]struct {
		e    Entry
		over bool
		want *time.Duration // nil = permanent
	}{
		"permanent":          {Entry{}, false, nil},
		"until passed":       {Entry{Until: at(-time.Hour)}, true, dur(time.Second)},
		"until now":          {Entry{Until: at(0)}, true, dur(time.Second)},
		"until in 300ms":     {Entry{Until: at(300 * time.Millisecond)}, false, dur(time.Second)}, // nft reads 0s as permanent
		"until in 2h":        {Entry{Until: at(2 * time.Hour)}, false, dur(2 * time.Hour)},
		"ttl":                {Entry{TTL: dur(time.Minute)}, false, dur(time.Minute)},
		"ttl under a second": {Entry{TTL: dur(5 * time.Millisecond)}, false, dur(time.Second)},
		"until wins":         {Entry{TTL: dur(time.Minute), Until: at(-time.Hour)}, true, dur(time.Second)},
	} {
		if got := c.e.Over(now); got != c.over {
			t.Errorf("%s: Over = %v, want %v", name, got, c.over)
		}
		got := DurationFromEntryNow(c.e, now)
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s: duration = %v, want %v", name, got, c.want)
		}
	}
}

func TestBuildSnapshot_LeavesOutExpired(t *testing.T) {
	past := " until=" + time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) + "\n"
	future := " until=" + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + "\n"
	path := filepath.Join(t.TempDir(), "cfm.allow")
	body := "192.0.2.1" + past + "198.51.100.0/28" + past + "old.example" + past +
		"192.0.2.2" + future + "198.51.100.16/28" + future + "192.0.2.3 ttl=1h\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := BuildSnapshot(context.Background(), SnapshotOptions{
		Sources:    []SnapshotSource{{Path: path, ResolveHostnames: true}},
		LookupHost: func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("203.0.113.7")}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.ExactIPs) != 2 {
		t.Errorf("addresses %v, want 192.0.2.2 and 192.0.2.3", snap.ExactIPs)
	}
	for _, ip := range []string{"192.0.2.2", "192.0.2.3"} {
		if _, ok := snap.ExactIPs[ip]; !ok {
			t.Errorf("%s is missing", ip)
		}
	}
	if len(snap.CIDRNets) != 1 || snap.CIDRNets[0].String() != "198.51.100.16/28" {
		t.Errorf("networks %v, want 198.51.100.16/28", snap.CIDRNets)
	}
}
