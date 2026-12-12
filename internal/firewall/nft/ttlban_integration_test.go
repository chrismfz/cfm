//go:build linux

package nft

import (
	"testing"

	"cfm/internal/firewall"
	"cfm/internal/firewall/bantest"
)

// Run it in an isolated netns:
//
//	unshare -rn env CFM_NFT_INTEGRATION=1 go test ./internal/firewall/nft/ -run LiveNFTTTLBans -v
func TestLiveNFTTTLBansSurviveRestart(t *testing.T) {
	bantest.RunTTLBansSurviveRestart(t, func() firewall.Backend { return New() })
}

// unshare -rn env CFM_NFT_INTEGRATION=1 go test ./internal/firewall/nft/ -run LiveNFTClientSlash64 -v
func TestLiveNFTClientSlash64Bans(t *testing.T) {
	bantest.RunClientSlash64Bans(t, func() firewall.Backend { return New() })
}

// SMTP_BLOCK on / redirect / off and the self-set sync, against a live nft:
//
//	unshare -rn env CFM_NFT_INTEGRATION=1 go test ./internal/firewall/nft/ -run LiveNFTSMTPBlock -v
func TestLiveNFTSMTPBlockAndSelfSync(t *testing.T) {
	bantest.RunSMTPBlockAndSelfSync(t, func() firewall.Backend { return New() })
}
