package apiserver

import (
	"net/http"
	"strings"

	cfgpkg "cfm/internal/config"
	"cfm/internal/hostsecrets"
	"cfm/internal/logging"
)

// The local admin token (LOCAL_TOKEN).
//
// AUTH_TOKEN used to be the only admin key: the node's credential at cfm-web,
// cfm-web's key to the node, and the CLI's key to its own daemon. A node that
// stays out of the fleet still needed one, or the API server (so the CLI and
// /cfm-admin) did not start. LOCAL_TOKEN is the host's own key: generated on
// the API server's first start into hostsecrets (0600, never overwritten), read
// by the CLI (cmd/cfm apiAuthToken), and accepted only from this host
// (loopback or a self IP, the client behind the edge hop included, so a leaked
// one is refused through the edge). AUTH_TOKEN is accepted exactly as before.

// resolveLocalToken returns the local admin token, creating it when missing,
// and logs what hostsecrets reports (generated, a store problem). "" only when
// no token could be generated at all.
func resolveLocalToken() string {
	tok, src, err := hostsecrets.Resolve(hostsecrets.LocalToken, "")
	for _, line := range hostsecrets.Report(hostsecrets.LocalToken, "cfm.conf", "", tok, src, err) {
		logging.LogfAPI("[apiserver] %s", line)
	}
	return strings.TrimSpace(tok)
}

// ensureLocalToken fills cfg.API.LocalToken from the store when it is unset.
func ensureLocalToken(cfg *cfgpkg.Config) {
	if cfg != nil && strings.TrimSpace(cfg.API.LocalToken) == "" {
		cfg.API.LocalToken = resolveLocalToken()
	}
}

// localTokenSourceAllowed reports whether a request that presented the local
// token came from this host: the effective client (the forwarded one behind a
// loopback edge hop) is loopback or a self IP. Unknown fails closed.
func localTokenSourceAllowed(r *http.Request) bool {
	ip, ok := effectiveClientIP(r)
	return ok && allowImmediate(ip)
}

// WithLocalToken makes TokenMiddleware accept tok as the admin key from this
// host only (localTokenSourceAllowed), whatever ADMIN_TOKEN_IP_BINDING says.
func WithLocalToken(tok string) TokenMiddlewareOption {
	tok = strings.TrimSpace(tok)
	return func(c *tokenMiddlewareConfig) {
		c.localToken = tok
	}
}

// authnMechLocalAudit is the audit-line name of a local-token login. The
// request context carries authnMechanismTokenAdmin (it is the admin role, with
// the admin rate-limit tier and CSRF treatment); only the audit tells them apart.
const authnMechLocalAudit = "token_local"
