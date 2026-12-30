//go:build linux

package icmperrguard

// Live test of the guard against the running kernel, in an isolated network
// namespace:
//
//	unshare -rn env CFM_NFT_INTEGRATION=1 go test ./internal/firewall/icmperrguard/ -run LiveNFTICMPErrGuard -v
//
// It builds a veth pair (igA, igB) and sends hand-made frames out of igA over
// AF_PACKET, so they reach igB as they would from the wire. A probe chain at
// the end of the input hook counts what the kernel's ICMP handler would get.
// It checks:
//   - the guard's install / no-op / repair / remove cycle over netlink;
//   - with the guard off, every forged error is delivered, so a drop is the
//     guard's;
//   - with a stand-in for CFM's input chain and no guard, a forged error from
//     an allowed source is delivered (the hole the guard closes) and one from
//     any other source is not;
//   - with the guard on, all five error types are dropped, also behind outer
//     IP options, cut into fragments, and from an allowed source;
//   - errors that quote the host's own address, a ping, and a loopback error
//     that quotes 127.0.0.6 still pass.
//
// It opens no IPv6 socket, so no forged error can match one: the test never
// reaches the bug itself.

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"cfm/internal/firewall/guardtable"
	"cfm/internal/firewall/nlcounters"
)

const (
	liveHost    = "10.98.0.2" // igB
	livePeer    = "10.98.0.9" // on igB's subnet, nobody's address
	liveAllowed = "10.98.0.10"
	liveLo6     = "127.0.0.6"
)

func liveRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func nftScript(t *testing.T, script string) {
	t.Helper()
	if err := guardtable.RunNFT(context.Background(), script); err != nil {
		t.Fatalf("nft: %v", err)
	}
}

func TestLiveNFTICMPErrGuard(t *testing.T) {
	if os.Getenv("CFM_NFT_INTEGRATION") != "1" {
		t.Skip("set CFM_NFT_INTEGRATION=1 (root + nft, isolated netns) to run")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, bin := range []string{"nft", "ip"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}
	// Refuse to run anywhere but an empty namespace: the test creates and
	// deletes tables and interfaces.
	if rs := strings.TrimSpace(liveRun(t, "nft", "list", "ruleset")); rs != "" {
		t.Fatalf("refusing to run: the ruleset is not empty — run this test inside an isolated netns (unshare -rn)")
	}
	if ifs, _ := net.Interfaces(); len(ifs) > 1 {
		t.Fatalf("refusing to run: this namespace has interfaces besides lo — run it inside an isolated netns (unshare -rn)")
	}
	t.Run("cycle", liveCycle)
	t.Run("packets", livePackets)
}

func liveCycle(t *testing.T) {
	ctx, ops := context.Background(), Guard.LiveOps()
	table := Guard.Family + " " + Guard.Table
	t.Cleanup(func() { _ = guardtable.RunNFT(ctx, "add table "+table+"\n"+Guard.RemoveScript()) })
	ensure := func(what string, want guardtable.Action) {
		t.Helper()
		if act, _, err := Guard.Ensure(ctx, ops); err != nil || act != want {
			t.Fatalf("%s: act=%s err=%v, want %s", what, act, err, want)
		}
		if st, err := Guard.ReadState(ctx); err != nil || !st.Current() {
			t.Fatalf("%s: st=%+v err=%v\n%s", what, st, err, liveRun(t, "nft", "list", "ruleset"))
		}
	}
	// chain writes the guard's table with another base chain line.
	chain := func(line string) string {
		return "delete table " + table + "\ntable " + table + " {\n\tcounter " + Guard.Counter + " {\n\t}\n\tchain " + Guard.Chain + " {\n\t\t" + line + "\n\t\t" + Guard.Rule() + "\n\t}\n}\n"
	}
	ensure("first install", guardtable.ActionInstalled)
	ensure("a current guard is left alone", guardtable.ActionNone)
	for _, tc := range []struct {
		name, breakIt string
		want          guardtable.Action
	}{
		{"flushed chain", "flush chain " + table + " " + Guard.Chain + "\n", guardtable.ActionReplaced},
		{"wrong priority", chain("type filter hook input priority 0; policy accept;"), guardtable.ActionReplaced},
		{"wrong hook", chain("type filter hook prerouting priority -450; policy accept;"), guardtable.ActionReplaced},
		{"deleted table", "delete table " + table + "\n", guardtable.ActionInstalled},
	} {
		nftScript(t, tc.breakIt)
		if st, err := Guard.ReadState(ctx); err != nil || st.Current() {
			t.Fatalf("%s: after breaking it: st=%+v err=%v", tc.name, st, err)
		}
		ensure(tc.name, tc.want)
	}
	if act, err := Guard.Remove(ctx, ops); err != nil || act != guardtable.ActionRemoved {
		t.Fatalf("remove: act=%s err=%v", act, err)
	}
	if st, err := Guard.ReadState(ctx); err != nil || st.TablePresent {
		t.Fatalf("after remove: st=%+v err=%v", st, err)
	}
}

func livePackets(t *testing.T) {
	ctx := context.Background()
	liveRun(t, "ip", "link", "add", "igA", "type", "veth", "peer", "name", "igB")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "igA").Run() })
	liveRun(t, "ip", "addr", "add", liveHost+"/24", "dev", "igB")
	liveRun(t, "ip", "link", "set", "igA", "up")
	liveRun(t, "ip", "link", "set", "igB", "up")
	liveRun(t, "ip", "link", "set", "lo", "up")
	a, err := net.InterfaceByName("igA")
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.InterfaceByName("igB")
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatalf("AF_PACKET socket: %v", err)
	}
	defer unix.Close(fd)
	raw, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		t.Fatalf("raw socket: %v", err)
	}
	defer unix.Close(raw)
	sa := &unix.SockaddrLinklayer{Ifindex: a.Index, Protocol: 0x0008, Halen: 6} // ETH_P_IP, big endian
	copy(sa.Addr[:], b.HardwareAddr)

	// The probe: what gets past every other input chain.
	nftScript(t, "table ip igprobe {\n\tcounter got {\n\t}\n\tchain in {\n\t\ttype filter hook input priority 300; policy accept;\n\t\tip protocol icmp counter name \"got\"\n\t}\n}\n")
	t.Cleanup(func() { _ = guardtable.RunNFT(ctx, "delete table ip igprobe\n") })
	got := func() uint64 {
		t.Helper()
		c, err := nlcounters.DumpFamily(ctx, unix.NFPROTO_IPV4, "igprobe")
		if err != nil {
			t.Fatalf("probe: %v", err)
		}
		return c["got"].Packets
	}
	// delivered sends pkts and reports whether the one ICMP message they
	// carry got through.
	delivered := func(pkts [][]byte) bool {
		t.Helper()
		before := got()
		for _, p := range pkts {
			frame := append(append(append([]byte{}, b.HardwareAddr...), a.HardwareAddr...), 0x08, 0x00)
			if err := unix.Sendto(fd, append(frame, p...), 0, sa); err != nil {
				t.Fatalf("sendto: %v", err)
			}
		}
		time.Sleep(60 * time.Millisecond)
		return got() > before
	}

	forged := quoted(liveLo6, liveLo6)
	evil := map[string][][]byte{
		"fragmentation needed": {ipv4(livePeer, liveHost, nil, 1, 0, false, icmp(3, 4, forged))},
		"host unreachable":     {ipv4(livePeer, liveHost, nil, 1, 0, false, icmp(3, 1, forged))},
		"source quench":        {ipv4(livePeer, liveHost, nil, 1, 0, false, icmp(4, 0, forged))},
		"redirect":             {ipv4(livePeer, liveHost, nil, 1, 0, false, icmp(5, 1, forged))},
		"time exceeded":        {ipv4(livePeer, liveHost, nil, 1, 0, false, icmp(11, 0, forged))},
		"parameter problem":    {ipv4(livePeer, liveHost, nil, 1, 0, false, icmp(12, 0, forged))},
		"outer IP options":     {ipv4(livePeer, liveHost, []byte{1, 1, 1, 1, 1, 1, 1, 1}, 1, 0, false, icmp(3, 4, forged))},
		"allowed source":       {ipv4(liveAllowed, liveHost, nil, 1, 0, false, icmp(3, 4, forged))},
	}
	msg := icmp(3, 4, forged) // the first fragment is the bare ICMP header
	evil["fragmented"] = [][]byte{
		ipv4(livePeer, liveHost, nil, 77, 0, true, msg[:8]),
		ipv4(livePeer, liveHost, nil, 77, 8, false, msg[8:]),
	}
	good := map[string][][]byte{
		"path MTU error quoting our address": {ipv4(livePeer, liveHost, nil, 2, 0, false, icmp(3, 4, quoted(liveHost, livePeer)))},
		"error quoting 127.0.0.6 as target":  {ipv4(livePeer, liveHost, nil, 2, 0, false, icmp(3, 4, quoted(liveHost, liveLo6)))},
		"ping whose data looks like a quote": {ipv4(livePeer, liveHost, nil, 2, 0, false, icmp(8, 0, forged))},
	}

	for name, p := range evil {
		if !delivered(p) {
			t.Fatalf("control, no guard: %s was not delivered (test setup broken)", name)
		}
	}

	// CFM's input chain in short: the allow sets, then the invalid drop.
	cfm := "table inet igcfm {\n\tchain in {\n\t\ttype filter hook input priority -50; policy accept;\n\t\tip saddr " + liveAllowed + " accept\n\t\tct state established,related accept\n\t\tct state invalid drop\n\t}\n}\n"
	nftScript(t, cfm)
	if delivered(evil["fragmentation needed"]) {
		t.Errorf("inet cfm alone: a forged error passed `ct state invalid drop`")
	}
	if !delivered(evil["allowed source"]) {
		t.Errorf("inet cfm alone: a forged error from an allowed source was dropped; the guard's reason to exist is gone")
	}
	if act, _, err := Guard.Ensure(ctx, Guard.LiveOps()); err != nil || act != guardtable.ActionInstalled {
		t.Fatalf("install: act=%s err=%v", act, err)
	}
	t.Cleanup(func() { _ = guardtable.RunNFT(ctx, Guard.RemoveScript()) })
	if delivered(evil["allowed source"]) {
		t.Errorf("guard on: a forged error from an allowed source was delivered")
	}
	// The rest without the stand-in: every drop below is the guard's.
	nftScript(t, "delete table inet igcfm\n")

	drops := func() uint64 {
		t.Helper()
		st, err := Guard.ReadState(ctx)
		if err != nil {
			t.Fatalf("read state: %v", err)
		}
		return st.Drops
	}
	for name, p := range evil {
		before := drops()
		if delivered(p) {
			t.Errorf("guard on: %s was delivered", name)
		}
		if n := drops() - before; n != 1 {
			t.Errorf("guard on: %s: the counter rose by %d, want 1", name, n)
		}
	}
	before := drops()
	for name, p := range good {
		if !delivered(p) {
			t.Errorf("guard on: %s was dropped", name)
		}
	}
	// A real error between two local sockets on 127.0.0.6 crosses lo only.
	n := got()
	if err := unix.Sendto(raw, ipv4("127.0.0.1", "127.0.0.1", nil, 3, 0, false, icmp(3, 4, forged)), 0, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatalf("loopback send: %v", err)
	}
	time.Sleep(60 * time.Millisecond)
	if got() == n {
		t.Errorf("guard on: an error over loopback was dropped")
	}
	if d := drops() - before; d != 0 {
		t.Errorf("guard on: the counter rose by %d on legitimate traffic", d)
	}
}

// quoted is the start of the TCP packet an ICMP error reports on.
func quoted(src, dst string) []byte {
	tcp := make([]byte, 8)
	binary.BigEndian.PutUint16(tcp[0:], 443)
	binary.BigEndian.PutUint16(tcp[2:], 41006)
	p := ipv4(src, dst, nil, 9, 0, false, tcp)
	p[9] = unix.IPPROTO_TCP
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:], checksum(p[:20]))
	return p
}

func icmp(typ, code byte, body []byte) []byte {
	m := append([]byte{typ, code, 0, 0, 0, 0, 0, 0}, body...)
	if typ == 3 && code == 4 {
		binary.BigEndian.PutUint16(m[6:], 1400) // next-hop MTU
	}
	binary.BigEndian.PutUint16(m[2:], checksum(m))
	return m
}

// ipv4 is an ICMP packet or, with more or off, one fragment of it.
func ipv4(src, dst string, opts []byte, id uint16, off int, more bool, payload []byte) []byte {
	h := make([]byte, 20, 20+len(opts)+len(payload))
	h = append(h, opts...)
	h[0] = 0x40 | byte(len(h)/4)
	binary.BigEndian.PutUint16(h[2:], uint16(len(h)+len(payload)))
	binary.BigEndian.PutUint16(h[4:], id)
	f := uint16(off / 8)
	if more {
		f |= 0x2000
	}
	binary.BigEndian.PutUint16(h[6:], f)
	h[8], h[9] = 64, unix.IPPROTO_ICMP
	copy(h[12:], net.ParseIP(src).To4())
	copy(h[16:], net.ParseIP(dst).To4())
	binary.BigEndian.PutUint16(h[10:], checksum(h))
	return append(h, payload...)
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
