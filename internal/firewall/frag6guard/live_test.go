//go:build linux

package frag6guard

// Live test of the guard against the running kernel, in an isolated network
// namespace:
//
//	unshare -rn env CFM_NFT_INTEGRATION=1 go test ./internal/firewall/frag6guard/ -run LiveNFTFrag6Guard -v
//
// It builds a veth pair (fgA, fgB) in the namespace, a stand-in firewall table
// with a conntrack rule (so nf_defrag_ipv6 runs, as on every CFM node), a UDP
// listener on fgB, and sends hand-made Ethernet frames out of fgA over
// AF_PACKET (no local-out hook, so the fragments reach fgB's prerouting as
// they would from the wire). It checks:
//   - the guard's install / no-op / repair / remove cycle over netlink;
//   - an ordinary fragmented datagram (Fragment header first) and an
//     unfragmented one behind a Destination Options header are delivered with
//     the guard on;
//   - a fragmented datagram behind Destination Options (short, and the 264-byte
//     chain that puts the Next Header byte past offset 255), Hop-by-Hop,
//     Routing or AH is dropped by the guard, and its counter says so;
//   - the same short Destination Options case IS delivered with the guard off,
//     so the drop is the guard's.
// It does not reproduce the CVE's bypass itself.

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
)

const (
	liveSrc  = "fd00:f6::1"
	liveDst  = "fd00:f6::2"
	livePort = 5300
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

func TestLiveNFTFrag6Guard(t *testing.T) {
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
	ctx := context.Background()

	t.Run("cycle", func(t *testing.T) { liveCycle(t, ctx) })
	t.Run("packets", func(t *testing.T) { livePackets(t, ctx) })
}

func liveCycle(t *testing.T, ctx context.Context) {
	ops := Guard.LiveOps()
	t.Cleanup(func() {
		_ = guardtable.RunNFT(ctx, "add table "+Guard.Family+" "+Guard.Table+"\n"+Guard.RemoveScript())
	})

	st, err := Guard.ReadState(ctx)
	if err != nil || st.TablePresent {
		t.Fatalf("empty namespace: st=%+v err=%v", st, err)
	}
	if act, _, err := Guard.Ensure(ctx, ops); err != nil || act != guardtable.ActionInstalled {
		t.Fatalf("first ensure: act=%s err=%v", act, err)
	}
	st, err = Guard.ReadState(ctx)
	if err != nil || !st.Current() {
		t.Fatalf("after install: st=%+v err=%v\n%s", st, err, liveRun(t, "nft", "list", "ruleset"))
	}
	if act, _, err := Guard.Ensure(ctx, ops); err != nil || act != guardtable.ActionNone {
		t.Fatalf("a current guard must be left alone: act=%s err=%v", act, err)
	}

	// Repairs: a flushed chain, an older rule (no version tag), a chain at the
	// wrong priority, a deleted table.
	for _, tc := range []struct {
		name, breakIt string
		want          guardtable.Action
	}{
		{"flushed chain", "flush chain " + Guard.Family + " " + Guard.Table + " " + Guard.Chain + "\n", guardtable.ActionReplaced},
		{"untagged rule", "flush chain " + Guard.Family + " " + Guard.Table + " " + Guard.Chain + "\nadd rule " + Guard.Family + " " + Guard.Table + " " + Guard.Chain + ` ip6 nexthdr 60 exthdr frag exists counter name "` + Guard.Counter + `" drop` + "\n", guardtable.ActionReplaced},
		{"wrong priority", "delete table " + Guard.Family + " " + Guard.Table + "\ntable " + Guard.Family + " " + Guard.Table + " {\n\tcounter " + Guard.Counter + " {\n\t}\n\tchain " + Guard.Chain + " {\n\t\ttype filter hook prerouting priority -300; policy accept;\n\t\t" + Guard.Rule() + "\n\t}\n}\n", guardtable.ActionReplaced},
		{"deleted table", "delete table " + Guard.Family + " " + Guard.Table + "\n", guardtable.ActionInstalled},
	} {
		nftScript(t, tc.breakIt)
		if st, _ := Guard.ReadState(ctx); st.Current() {
			t.Fatalf("%s: still reads current after breaking it: %+v", tc.name, st)
		}
		if act, _, err := Guard.Ensure(ctx, ops); err != nil || act != tc.want {
			t.Fatalf("%s: act=%s err=%v, want %s", tc.name, act, err, tc.want)
		}
		if st, err := Guard.ReadState(ctx); err != nil || !st.Current() {
			t.Fatalf("%s: after repair st=%+v err=%v", tc.name, st, err)
		}
	}

	// A same-named table in another family is not the guard.
	nftScript(t, Guard.RemoveScript()+"table inet "+Guard.Table+" {\n\tcounter "+Guard.Counter+" {\n\t}\n\tchain "+Guard.Chain+" {\n\t\ttype filter hook prerouting priority -450; policy accept;\n\t}\n}\n")
	if st, err := Guard.ReadState(ctx); err != nil || st.TablePresent {
		t.Fatalf("an inet table named %s read as the guard: st=%+v err=%v", Guard.Table, st, err)
	}
	nftScript(t, "delete table inet "+Guard.Table+"\n")
	if act, _, err := Guard.Ensure(ctx, ops); err != nil || act != guardtable.ActionInstalled {
		t.Fatalf("reinstall after the family check: act=%s err=%v", act, err)
	}

	// The guard must not depend on, nor touch, inet cfm.
	nftScript(t, "table inet cfm {\n\tchain input {\n\t\ttype filter hook input priority -50; policy accept;\n\t}\n}\n")
	if act, _, err := Guard.Ensure(ctx, ops); err != nil || act != guardtable.ActionNone {
		t.Fatalf("with inet cfm present: act=%s err=%v", act, err)
	}
	nftScript(t, "delete table inet cfm\n")
	if st, _ := Guard.ReadState(ctx); !st.Current() {
		t.Fatalf("deleting inet cfm took the guard with it: %+v", st)
	}

	if act, err := Guard.Remove(ctx, ops); err != nil || act != guardtable.ActionRemoved {
		t.Fatalf("remove: act=%s err=%v", act, err)
	}
	if st, err := Guard.ReadState(ctx); err != nil || st.TablePresent {
		t.Fatalf("after remove: st=%+v err=%v", st, err)
	}
	if act, err := Guard.Remove(ctx, ops); err != nil || act != guardtable.ActionNone {
		t.Fatalf("second remove: act=%s err=%v", act, err)
	}
}

func livePackets(t *testing.T, ctx context.Context) {
	if _, err := os.Stat("/proc/sys/net/ipv6"); err != nil {
		t.Skip("this kernel has no IPv6 stack (ipv6.disable=1?): the packet half needs one")
	}
	liveRun(t, "ip", "link", "add", "fgA", "type", "veth", "peer", "name", "fgB")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "fgA").Run() })
	liveRun(t, "ip", "-6", "addr", "add", liveSrc+"/64", "dev", "fgA", "nodad")
	liveRun(t, "ip", "-6", "addr", "add", liveDst+"/64", "dev", "fgB", "nodad")
	liveRun(t, "ip", "link", "set", "fgA", "up")
	liveRun(t, "ip", "link", "set", "fgB", "up")
	liveRun(t, "ip", "link", "set", "lo", "up")
	t.Cleanup(func() {
		_ = guardtable.RunNFT(ctx, "add table "+Guard.Family+" "+Guard.Table+"\n"+Guard.RemoveScript())
	})

	a, err := net.InterfaceByName("fgA")
	if err != nil {
		t.Fatal(err)
	}
	b, err := net.InterfaceByName("fgB")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP(liveDst), Port: livePort})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		t.Fatalf("AF_PACKET socket: %v", err)
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrLinklayer{Ifindex: a.Index, Protocol: htons(unix.ETH_P_IPV6), Halen: 6}
	copy(sa.Addr[:], b.HardwareAddr)

	src, dst := net.ParseIP(liveSrc).To16(), net.ParseIP(liveDst).To16()
	var fragID uint32 = 0x1000
	send := func(t *testing.T, ext []extHdr, fragment bool, tag string) {
		t.Helper()
		fragID++
		for _, pkt := range buildPackets(src, dst, ext, fragment, fragID, []byte(tag)) {
			frame := append(append(append([]byte{}, b.HardwareAddr...), a.HardwareAddr...), 0x86, 0xdd)
			frame = append(frame, pkt...)
			if err := unix.Sendto(fd, frame, 0, sa); err != nil {
				t.Fatalf("sendto: %v", err)
			}
		}
	}
	received := func(tag string) bool {
		buf := make([]byte, 2048)
		deadline := time.Now().Add(700 * time.Millisecond)
		for {
			_ = conn.SetReadDeadline(deadline)
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				return false
			}
			if strings.TrimRight(string(buf[:n]), "\x00") == tag {
				return true
			}
		}
	}
	drops := func(t *testing.T) uint64 {
		t.Helper()
		st, err := Guard.ReadState(ctx)
		if err != nil {
			t.Fatalf("read state: %v", err)
		}
		return st.Drops
	}

	dst8 := extHdr{typ: 60, body: padN(8)}
	// Two Destination Options headers, 224 + 40 bytes: the second one (the
	// header right before the Fragment header) starts at offset 264, so the
	// Next Header byte reassembly rewrites is past 255 — the CVE's shape.
	longChain := []extHdr{{typ: 60, body: padN(224)}, {typ: 60, body: padN(40)}}

	// The control, guard off and no conntrack yet: an ordinary fragmented
	// datagram and a short DST-before-Fragment one both arrive, so the
	// frames are well formed (the IPv6 stack's own reassembly takes them).
	send(t, nil, true, "off-plain")
	if !received("off-plain") {
		t.Fatalf("control: an ordinary fragmented datagram was not delivered (test setup broken)")
	}
	send(t, []extHdr{dst8}, true, "off-dst8")
	if !received("off-dst8") {
		t.Fatalf("control: a fragmented datagram behind an 8-byte DST header was not delivered (test setup broken)")
	}

	// A stand-in for CFM's input chain: a conntrack rule makes the kernel
	// register nf_defrag_ipv6 in this namespace, as it is on every node.
	// From here on a DST-before-Fragment datagram is not delivered with the
	// guard off either: conntrack's reassembly hands it on in a form the
	// IPv6 stack rejects (Ip6InHdrErrors; measured 2026-12-07 on EL8
	// 4.18.0-553 and EL9 5.14.0-687). The drop assertions below therefore
	// rest on the guard's counter, not on delivery.
	nftScript(t, "table inet fgtest {\n\tchain input {\n\t\ttype filter hook input priority -50; policy accept;\n\t\tct state invalid counter\n\t}\n}\n")
	t.Cleanup(func() { _ = guardtable.RunNFT(ctx, "delete table inet fgtest\n") })
	send(t, nil, true, "ct-plain")
	if !received("ct-plain") {
		t.Fatalf("conntrack on, guard off: an ordinary fragmented datagram was not delivered (test setup broken)")
	}

	ops := Guard.LiveOps()
	if act, _, err := Guard.Ensure(ctx, ops); err != nil || act != guardtable.ActionInstalled {
		t.Fatalf("install: act=%s err=%v", act, err)
	}

	// Guard on: what must still pass.
	send(t, nil, true, "on-plain")
	if !received("on-plain") {
		t.Errorf("guard on: an ordinary fragmented datagram (Fragment header first) was dropped")
	}
	send(t, []extHdr{dst8}, false, "on-unfrag-dst8")
	if !received("on-unfrag-dst8") {
		t.Errorf("guard on: an unfragmented datagram behind a DST header was dropped")
	}
	if d := drops(t); d != 0 {
		t.Fatalf("guard on: counter %d after only legitimate traffic", d)
	}

	// Guard on: every shape that can reach the bug is dropped, both fragments.
	for _, tc := range []struct {
		name string
		ext  []extHdr
	}{
		{"dst8", []extHdr{dst8}},
		{"long-dst-chain", longChain},
		{"hop-by-hop", []extHdr{{typ: 0, body: padN(8)}}},
		{"routing", []extHdr{{typ: 43, body: routing0(8)}}},
		{"ah", []extHdr{{typ: 51, body: ahBody()}}},
	} {
		before := drops(t)
		send(t, tc.ext, true, "on-"+tc.name)
		if received("on-" + tc.name) {
			t.Errorf("guard on: %s before the Fragment header was delivered", tc.name)
		}
		if got := drops(t) - before; got != 2 {
			t.Errorf("guard on: %s: counter rose by %d, want 2 (both fragments)", tc.name, got)
		}
	}
}

// extHdr is one extension header in front of the Fragment header: typ is its
// protocol number (the previous header's Next Header value), body its bytes
// from offset 1 on (byte 0, its own Next Header, is filled in by the
// builder).
type extHdr struct {
	typ  byte
	body []byte
}

// padN returns the body of an n-byte Hop-by-Hop / Destination Options
// header (n a multiple of 8, 8..2048): Hdr Ext Len, then one PadN option.
func padN(n int) []byte {
	b := make([]byte, n-1)
	b[0] = byte(n/8 - 1)
	b[1] = 1 // PadN
	b[2] = byte(n - 4)
	return b
}

// routing0 returns an n-byte Routing header body with an unassigned routing
// type and Segments Left 0, which a receiver passes over.
func routing0(n int) []byte {
	b := make([]byte, n-1)
	b[0] = byte(n/8 - 1)
	b[1] = 253 // experimental routing type (RFC 4727)
	b[2] = 0   // segments left
	return b
}

// ahBody returns a 16-byte AH (RFC 4302): Payload Len (in 4-byte units
// minus 2), reserved, SPI, sequence; no ICV.
func ahBody() []byte {
	b := make([]byte, 15)
	b[0] = 16/4 - 2
	binary.BigEndian.PutUint32(b[3:], 0x100) // SPI
	binary.BigEndian.PutUint32(b[7:], 1)     // sequence
	return b
}

// buildPackets returns the IPv6 packets carrying one UDP datagram with
// payload to livePort: ext headers first, then (if fragment) a Fragment
// header in each of two fragments.
func buildPackets(src, dst net.IP, ext []extHdr, fragment bool, id uint32, payload []byte) [][]byte {
	// UDP datagram, padded so the first fragment carries 32 bytes.
	if len(payload) < 48 {
		payload = append(payload, make([]byte, 48-len(payload))...) // received() trims the NULs
	}
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], 40000)
	binary.BigEndian.PutUint16(udp[2:], livePort)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	binary.BigEndian.PutUint16(udp[6:], udpChecksum(src, dst, udp))

	chain := func(last byte) []byte {
		var out []byte
		for i, h := range ext {
			next := last
			if i+1 < len(ext) {
				next = ext[i+1].typ
			}
			out = append(out, next)
			out = append(out, h.body...)
		}
		return out
	}
	first := byte(17)
	if fragment {
		first = 44
	}
	if len(ext) > 0 {
		first = ext[0].typ
	}
	ipv6 := func(nh byte, payloadLen int) []byte {
		h := make([]byte, 40)
		h[0] = 0x60
		binary.BigEndian.PutUint16(h[4:], uint16(payloadLen))
		h[6] = nh
		h[7] = 64
		copy(h[8:], src)
		copy(h[24:], dst)
		return h
	}
	if !fragment {
		body := append(chain(17), udp...)
		return [][]byte{append(ipv6(first, len(body)), body...)}
	}
	frag := func(off int, more bool) []byte {
		f := make([]byte, 8)
		f[0] = 17
		v := uint16(off/8) << 3
		if more {
			v |= 1
		}
		binary.BigEndian.PutUint16(f[2:], v)
		binary.BigEndian.PutUint32(f[4:], id)
		return f
	}
	var pkts [][]byte
	for _, part := range []struct {
		off, end int
		more     bool
	}{{0, 32, true}, {32, len(udp), false}} {
		body := append(append(chain(44), frag(part.off, part.more)...), udp[part.off:part.end]...)
		pkts = append(pkts, append(ipv6(first, len(body)), body...))
	}
	return pkts
}

func udpChecksum(src, dst net.IP, udp []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(src)
	add(dst)
	var pl [8]byte
	binary.BigEndian.PutUint32(pl[0:], uint32(len(udp)))
	pl[7] = 17
	add(pl[:])
	add(udp)
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	c := ^uint16(sum)
	if c == 0 {
		c = 0xffff
	}
	return c
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
