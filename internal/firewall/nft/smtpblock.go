// internal/firewall/nft/smtpblock.go
package nft

import (
	"context"
	"errors"
	"fmt"
	"time"

	cfgpkg "cfm/internal/config"
	"cfm/internal/firewall"
)

// ApplySMTPBlock installs SMTP_BLOCK when it is on and removes every object
// it owns when it is off, as one transaction planned by
// firewall.SMTPBlockScript (shared with the nftlib engine).
func (b *Backend) ApplySMTPBlock(cfg *cfgpkg.SMTPBlockConfig) (err error) {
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
	reads := firewall.SMTPBlockReads{Chains: cfmChainNames, Read: nftRead, Counters: firewall.CFMCounterNames}
	return firewall.ApplySMTPBlockScript(cfg, reads, func(script string) error {
		ctx, cancel := context.WithTimeout(context.Background(), firewall.SMTPBlockNFTTimeout)
		defer cancel()
		err := b.nftExprCtx(ctx, script)
		if nftTimedOut(err) && !errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("%w: %w", err, context.DeadlineExceeded)
		}
		return err
	})
}
