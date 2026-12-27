package outbound

import (
	"context"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	nflog "github.com/florianl/go-nflog/v2"
)

// The connection must reach us while it is still open: with the kernel's
// defaults (1 s, 100 packets) its process could not be found any more.
// Run: unshare -rn env CFM_NFT_INTEGRATION=1 go test ./internal/outbound -run LiveNFLOG
func TestLiveNFLOGFindsTheOpener(t *testing.T) {
	if os.Getenv("CFM_NFT_INTEGRATION") == "" {
		t.Skip("set CFM_NFT_INTEGRATION=1 in an isolated netns")
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	cmd := exec.Command("nft", "add table inet obt; add chain inet obt o { type filter hook output priority 10; }; add rule inet obt o ct state new tcp dport 18443 log group 101 snaplen 96")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	defer exec.Command("nft", "delete", "table", "inet", "obt").Run()
	ln, err := net.Listen("tcp", "127.0.0.1:18443")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	nf, err := nflog.Open(nflogConfig(101))
	if err != nil {
		t.Fatal(err)
	}
	defer nf.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type got struct {
		at time.Time
		s  procSample
	}
	ch := make(chan got, 8)
	err = nf.Register(ctx, func(a nflog.Attribute) int {
		at := time.Now()
		if a.UID == nil || a.Payload == nil {
			return 0
		}
		v, src, dst, sp, dp, _ := parsePacket(*a.Payload)
		ch <- got{at, sampleProc(Event{When: at, UID: *a.UID, IPVer: v, SPort: sp, DPort: dp}, src, dst)}
		return 0
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		start := time.Now()
		c, err := net.Dial("tcp", "127.0.0.1:18443")
		if err != nil {
			t.Fatal(err)
		}
		select {
		case g := <-ch:
			if d := g.at.Sub(start); d > 200*time.Millisecond {
				t.Errorf("reported after %s", d)
			}
			if g.s.opener == nil || g.s.opener.PID != os.Getpid() {
				t.Errorf("opener: %+v, want pid %d", g.s.opener, os.Getpid())
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no NFLOG event")
		}
		c.Close()
	}
}
