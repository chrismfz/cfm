//go:build linux

package guardtable

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"cfm/internal/firewall/nlcounters"
)

// NFTTimeout bounds one `nft -f -` run of the guard's script.
const NFTTimeout = 30 * time.Second

// readTimeout bounds the netlink reads when the caller's context has no
// deadline.
const readTimeout = 5 * time.Second

// LiveOps reads the kernel over netlink and writes with the nft CLI.
func (g *Guard) LiveOps() Ops {
	return Ops{Read: g.ReadState, Run: RunNFT}
}

// RunNFT runs script with `nft -f -` as one transaction.
func RunNFT(ctx context.Context, script string) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, NFTTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-") // #nosec G204 -- fixed argv, script on stdin
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("nft -f -: %w (%v)", ctx.Err(), err)
		}
		return fmt.Errorf("nft -f -: %w: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// ReadState reads the guard's chain, rules and counter over netlink. It never
// runs the nft CLI: on EL8's nft 1.0.4 every `list` form that can show a
// chain or a counter loads every set element of every table first (seconds
// on the fleet's nodes, CLAUDE.md §2). Any netlink failure is an error.
func (g *Guard) ReadState(ctx context.Context) (State, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, readTimeout)
		defer cancel()
	}
	var st State
	proto, hook, err := g.kernelIDs()
	if err != nil {
		return st, err
	}
	chains, err := dump(ctx, chainDumpRequest(proto))
	if err != nil {
		return st, fmt.Errorf("chains: %w", err)
	}
	for _, c := range decodeChains(chains, proto) {
		if c.table != g.Table {
			continue
		}
		st.TablePresent = true
		if c.name == g.Chain && c.base && c.hook == hook && int(c.prio) == g.Priority && c.typ == "filter" {
			st.ChainOK = true
		}
	}
	rules, err := dump(ctx, ruleDumpRequest(proto, g.Table, g.Chain))
	if err != nil {
		return st, fmt.Errorf("rules: %w", err)
	}
	for _, r := range decodeRules(rules, proto) {
		if r.table != g.Table || r.chain != g.Chain {
			continue
		}
		st.Rules++
		if r.comment == g.RuleComment {
			st.TaggedRules++
		}
	}
	counters, err := nlcounters.DumpFamily(ctx, proto, g.Table)
	if err != nil {
		return st, fmt.Errorf("counters: %w", err)
	}
	if c, ok := counters[g.Counter]; ok {
		st.TablePresent = true
		st.CounterPresent = true
		st.Drops = c.Packets
	}
	return st, nil
}

// kernelIDs maps the guard's family and hook names to the kernel's numbers.
func (g *Guard) kernelIDs() (proto uint8, hook uint32, err error) {
	switch g.Family {
	case "ip":
		proto = unix.NFPROTO_IPV4
	case "ip6":
		proto = unix.NFPROTO_IPV6
	default:
		return 0, 0, fmt.Errorf("guard %s: family %q", g.Table, g.Family)
	}
	switch g.Hook {
	case "prerouting":
		hook = unix.NF_INET_PRE_ROUTING
	case "input":
		hook = unix.NF_INET_LOCAL_IN
	default:
		return 0, 0, fmt.Errorf("guard %s: hook %q", g.Table, g.Hook)
	}
	return proto, hook, nil
}

// errInterrupted: the ruleset changed during every dump attempt.
var errInterrupted = errors.New("the ruleset changed during every dump attempt")

func dump(ctx context.Context, req netlink.Message) ([]netlink.Message, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	defer c.Close()
	dl, _ := ctx.Deadline()
	if err := c.SetDeadline(dl); err != nil {
		return nil, fmt.Errorf("set deadline: %w", err)
	}
	for attempt := 0; attempt < 3; attempt++ {
		msgs, err := c.Execute(req)
		if err != nil {
			return nil, err
		}
		intr := false
		for _, m := range msgs {
			if m.Header.Flags&netlink.DumpInterrupted != 0 {
				intr = true
				break
			}
		}
		if !intr {
			return msgs, nil
		}
	}
	return nil, errInterrupted
}

func nftMsgType(t int) netlink.HeaderType {
	return netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | t)
}

// nfgenmsg: family, version, res_id (big endian).
func nfgen(proto uint8) []byte { return []byte{proto, unix.NFNETLINK_V0, 0, 0} }

func chainDumpRequest(proto uint8) netlink.Message {
	return netlink.Message{
		Header: netlink.Header{Type: nftMsgType(unix.NFT_MSG_GETCHAIN), Flags: netlink.Request | netlink.Dump},
		Data:   nfgen(proto),
	}
}

// ruleDumpRequest asks for the guard chain's rules. Kernels that filter a
// rule dump by table and chain do; decodeRules filters again either way. The
// dump is of the guard's family only, so it never carries inet cfm's rules
// (CLAUDE.md §2: nftlib never reads inet cfm input over netlink).
func ruleDumpRequest(proto uint8, table, chain string) netlink.Message {
	ae := netlink.NewAttributeEncoder()
	ae.ByteOrder = binary.BigEndian
	ae.String(unix.NFTA_RULE_TABLE, table)
	ae.String(unix.NFTA_RULE_CHAIN, chain)
	attrs, _ := ae.Encode() // fails only on an encoder error, none here
	return netlink.Message{
		Header: netlink.Header{Type: nftMsgType(unix.NFT_MSG_GETRULE), Flags: netlink.Request | netlink.Dump},
		Data:   append(nfgen(proto), attrs...),
	}
}

type chainInfo struct {
	table, name, typ string
	base             bool
	hook             uint32
	prio             int32
}

func decodeChains(msgs []netlink.Message, proto uint8) []chainInfo {
	var out []chainInfo
	for _, m := range msgs {
		if m.Header.Type != nftMsgType(unix.NFT_MSG_NEWCHAIN) || len(m.Data) < 4 || m.Data[0] != proto {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[4:])
		if err != nil {
			continue
		}
		ad.ByteOrder = binary.BigEndian
		var c chainInfo
		for ad.Next() {
			switch ad.Type() {
			case unix.NFTA_CHAIN_TABLE:
				c.table = ad.String()
			case unix.NFTA_CHAIN_NAME:
				c.name = ad.String()
			case unix.NFTA_CHAIN_TYPE:
				c.typ = ad.String()
			case unix.NFTA_CHAIN_HOOK:
				c.base = true
				ad.Nested(func(nd *netlink.AttributeDecoder) error {
					for nd.Next() {
						switch nd.Type() {
						case unix.NFTA_HOOK_HOOKNUM:
							c.hook = nd.Uint32()
						case unix.NFTA_HOOK_PRIORITY:
							c.prio = int32(nd.Uint32())
						}
					}
					return nil
				})
			}
		}
		if ad.Err() != nil {
			continue
		}
		out = append(out, c)
	}
	return out
}

type ruleInfo struct {
	table, chain, comment string
}

func decodeRules(msgs []netlink.Message, proto uint8) []ruleInfo {
	var out []ruleInfo
	for _, m := range msgs {
		if m.Header.Type != nftMsgType(unix.NFT_MSG_NEWRULE) || len(m.Data) < 4 || m.Data[0] != proto {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[4:])
		if err != nil {
			continue
		}
		ad.ByteOrder = binary.BigEndian
		var r ruleInfo
		for ad.Next() {
			switch ad.Type() {
			case unix.NFTA_RULE_TABLE:
				r.table = ad.String()
			case unix.NFTA_RULE_CHAIN:
				r.chain = ad.String()
			case unix.NFTA_RULE_USERDATA:
				r.comment = ruleComment(ad.Bytes())
			}
		}
		if ad.Err() != nil {
			continue
		}
		out = append(out, r)
	}
	return out
}
