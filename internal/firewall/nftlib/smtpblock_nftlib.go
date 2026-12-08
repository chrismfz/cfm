//go:build linux

package nftlib

import (
	"fmt"
	"time"

	"cfm/internal/config"
	"cfm/internal/firewall"
)

// ApplySMTPBlock is the nft engine's SMTP_BLOCK, the same transaction
// (firewall.SMTPBlockScript) run through the nft CLI. It used to install
// `drop` on the output hook: every packet the host sent.
func (b *Backend) ApplySMTPBlock(cfg *config.SMTPBlockConfig) (err error) {
	start := time.Now()
	enabled := cfg != nil && cfg.Enabled
	b.logPhase("ApplySMTPBlock", "start", 0, nil, fmt.Sprintf("enabled=%t", enabled))
	defer func() {
		st := "ok"
		if err != nil {
			st = "fail"
		}
		b.logPhase("ApplySMTPBlock", st, time.Since(start), err, fmt.Sprintf("enabled=%t", enabled))
	}()
	reads := firewall.SMTPBlockReads{Chains: b.cfmChainNames, Read: nftReadPorts, Counters: firewall.CFMCounterNames}
	return firewall.ApplySMTPBlockScript(cfg, reads, func(script string) error {
		return b.nftExecTimeout(script, firewall.SMTPBlockNFTTimeout)
	})
}
