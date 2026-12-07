//go:build linux

package frag6guard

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
func LiveOps() Ops {
	return Ops{Read: ReadState, Run: RunNFT}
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
func ReadState(ctx context.Context) (State, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, readTimeout)
		defer cancel()
	}
	var st State
	chains, err := dump(ctx, chainDumpRequest())
	if err != nil {
		return st, fmt.Errorf("chains: %w", err)
	}
	for _, c := range decodeChains(chains) {
		if c.table != Table {
			continue
		}
		st.TablePresent = true
		if c.name == Chain && c.base && c.hook == unix.NF_INET_PRE_ROUTING && c.prio == Priority && c.typ == "filter" {
			st.ChainOK = true
		}
	}
	rules, err := dump(ctx, ruleDumpRequest())
	if err != nil {
		return st, fmt.Errorf("rules: %w", err)
	}
	for _, r := range decodeRules(rules) {
		if r.table != Table || r.chain != Chain {
			continue
		}
		st.Rules++
		if r.comment == RuleComment {
			st.TaggedRules++
		}
	}
	counters, err := nlcounters.Dump(ctx, Table)
	if err != nil {
		return st, fmt.Errorf("counters: %w", err)
	}
	if c, ok := counters[Counter]; ok {
		st.TablePresent = true
		st.CounterPresent = true
		st.Drops = c.Packets
	}
	return st, nil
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
func nfgen() []byte { return []byte{unix.NFPROTO_INET, unix.NFNETLINK_V0, 0, 0} }

func chainDumpRequest() netlink.Message {
	return netlink.Message{
		Header: netlink.Header{Type: nftMsgType(unix.NFT_MSG_GETCHAIN), Flags: netlink.Request | netlink.Dump},
		Data:   nfgen(),
	}
}

// ruleDumpRequest asks for the guard chain's rules. Kernels that filter a
// rule dump by table and chain do; decodeRules filters again either way. On
// a kernel that ignores the filter the dump also carries inet cfm's rules
// (input included). That is not the read CLAUDE.md §2 forbids: the rule there
// exists because google/nftables v0.3.0 fails the whole dump decoding a
// `ct original` expression, and decodeRules reads only each rule's table,
// chain and userdata, never an expression.
func ruleDumpRequest() netlink.Message {
	ae := netlink.NewAttributeEncoder()
	ae.ByteOrder = binary.BigEndian
	ae.String(unix.NFTA_RULE_TABLE, Table)
	ae.String(unix.NFTA_RULE_CHAIN, Chain)
	attrs, _ := ae.Encode() // fails only on an encoder error, none here
	return netlink.Message{
		Header: netlink.Header{Type: nftMsgType(unix.NFT_MSG_GETRULE), Flags: netlink.Request | netlink.Dump},
		Data:   append(nfgen(), attrs...),
	}
}

type chainInfo struct {
	table, name, typ string
	base             bool
	hook             uint32
	prio             int32
}

func decodeChains(msgs []netlink.Message) []chainInfo {
	var out []chainInfo
	for _, m := range msgs {
		if m.Header.Type != nftMsgType(unix.NFT_MSG_NEWCHAIN) || len(m.Data) < 4 || m.Data[0] != unix.NFPROTO_INET {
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

func decodeRules(msgs []netlink.Message) []ruleInfo {
	var out []ruleInfo
	for _, m := range msgs {
		if m.Header.Type != nftMsgType(unix.NFT_MSG_NEWRULE) || len(m.Data) < 4 || m.Data[0] != unix.NFPROTO_INET {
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
