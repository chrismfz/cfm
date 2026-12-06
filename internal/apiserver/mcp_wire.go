package apiserver

// mcp_wire.go stands up the embedded read-only MCP server (internal/mcpserver)
// inside the apiserver and mounts it on the shared mux. It is the ONLY place that
// knows both the apiserver internals and the mcpserver package, keeping the MCP
// package free of apiserver coupling.
//
// The tool dispatch is an in-process handler call: a synthetic GET carrying the
// daemon's own admin token, run through TokenMiddleware(adminToken)(mux). That
// reuses every existing /api/v1 read handler and its scope/admin gate verbatim,
// tracks the hot-swappable webdetector engine, and can only ever perform the
// allow-listed GETs the tools issue. CFM never exposes the admin token; trusted
// fleet gateways may present one they already hold, while other clients use a
// static MCP_TOKEN or a read-only OAuth token that is inert against /api/v1.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	cfgpkg "cfm/internal/config"
	"cfm/internal/logging"
	"cfm/internal/mcpserver"
)

// minMCPTokenLen is the minimum MCP_TOKEN length we accept. The MCP endpoint is
// internet-reachable through the edge, so a short/weak token is treated as
// misconfiguration and the server stays disabled rather than expose a guessable
// credential.
const minMCPTokenLen = 24

// mcpTokenUsable reports whether an MCP_TOKEN is present and strong enough to arm
// the MCP server.
func mcpTokenUsable(tok string) bool {
	return len(strings.TrimSpace(tok)) >= minMCPTokenLen
}

// mcpStaticBearer decides a bearer presented directly at /mcp: the
// client-facing MCP_TOKEN or the admin AUTH_TOKEN.
//
// Accepting AUTH_TOKEN is what lets a FLEET GATEWAY (e.g. the Laravel cfm-web,
// which already stores each node's AUTH_TOKEN to reach /api/v1) speak MCP to a
// node WITHOUT a second, separately-managed MCP_TOKEN in its agents table. It
// does NOT widen the MCP↔API boundary: MCP_TOKEN still cannot touch /api/v1, and
// the /mcp tool surface is read-only no matter which token authenticated — an
// AUTH_TOKEN holder can already do everything through /api/v1, so exposing the
// read-only subset to the same credential adds no privilege. It does carry the
// admin token's source-IP binding (ADMIN_TOKEN_IP_BINDING) exactly as
// TokenMiddleware applies it, or a leaked AUTH_TOKEN refused at /api/v1 would
// still read every tool from anywhere. The admin token is checked first so the
// binding also holds on a misconfigured node whose MCP_TOKEN equals it. An empty
// bearer never matches (ConstantTimeCompare("","") is true).
func mcpStaticBearer(r *http.Request, tok, mcpTok, adminTok string, adminIP adminIPPolicy) (string, mcpserver.StaticBearerVerdict) {
	if tok == "" {
		return "", mcpserver.StaticBearerNoMatch
	}
	if adminTok != "" && tokenMatch(tok, adminTok) {
		if refuseForeignAdminToken(nil, r, adminIP, "mcp_token") {
			return string(authnMechanismTokenAdmin), mcpserver.StaticBearerRefused
		}
		return string(authnMechanismTokenAdmin), mcpserver.StaticBearerAccepted
	}
	if mcpTok != "" && tokenMatch(tok, mcpTok) {
		return "mcp_static", mcpserver.StaticBearerAccepted
	}
	return "", mcpserver.StaticBearerNoMatch
}

// mcpTokenStatePath is where an auto-generated MCP_TOKEN is persisted when the
// operator configures none. Unlike the edge-consumed Lua token files (root:cfm
// 0640), this is a DAEMON-ONLY secret — the fleet gateway authenticates to /mcp
// with AUTH_TOKEN, and nothing but the daemon ever reads this — so it is written
// 0600 root:root. Overridable in tests.
var mcpTokenStatePath = "/var/lib/cfm/mcp_token"

// mcpArmToken is the DEFAULT-ON arming policy in one testable place. It reports
// whether the read-only MCP server should mount and with which client-facing
// token:
//
//   - MCP=off (explicit) always wins → not armed (per-node kill switch).
//   - An admin token is required (the in-process read dispatch authenticates
//     as admin): LOCAL_TOKEN, which Start creates, or AUTH_TOKEN; with neither
//     there is nothing to dispatch → not armed.
//   - If no MCP_TOKEN is configured, auto-generate+persist a DISTINCT one via
//     loadOrCreate, so /mcp arms fleet-wide without hand-editing every node's
//     cfm.conf. Distinct-from-AUTH_TOKEN preserves "an MCP leak is not an admin
//     leak"; the fleet gateway still reaches /mcp with AUTH_TOKEN (mcpStaticBearer
//     accepts both).
//   - A configured-but-weak MCP_TOKEN is misconfiguration → not armed (we do not
//     silently replace an operator's explicit value with a generated one).
//
// Returns (token, autogen, ok, reason); reason is the disabled-log line when ok
// is false.
func mcpArmToken(cfg *cfgpkg.Config, loadOrCreate func() (string, error)) (tok string, autogen, ok bool, reason string) {
	if cfg.API.MCPEnabled != nil && !*cfg.API.MCPEnabled {
		return "", false, false, "disabled by config (MCP=off)"
	}
	if strings.TrimSpace(cfg.API.AuthToken) == "" && strings.TrimSpace(cfg.API.LocalToken) == "" {
		return "", false, false, "no admin token (AUTH_TOKEN / LOCAL_TOKEN) for the in-process dispatch"
	}
	mcpTok := strings.TrimSpace(cfg.API.MCPToken)
	if mcpTok == "" {
		gen, err := loadOrCreate()
		if err != nil {
			return "", false, false, fmt.Sprintf("MCP_TOKEN not set and auto-generate failed: %v", err)
		}
		mcpTok = strings.TrimSpace(gen)
		autogen = true
	}
	if !mcpTokenUsable(mcpTok) {
		return "", false, false, fmt.Sprintf("MCP_TOKEN too weak (need >= %d chars)", minMCPTokenLen)
	}
	return mcpTok, autogen, true, ""
}

// loadOrCreateMCPToken returns the persisted auto-generated MCP token at path,
// creating a fresh 32-byte URL-safe base64 token (0600 root:root) on first use.
// Mirrors loadOrCreateMFAEncryptionKey. Persisting keeps the token stable across
// restarts, so any client pointed straight at MCP_TOKEN keeps working; the fleet
// gateway uses AUTH_TOKEN regardless.
func loadOrCreateMCPToken(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("empty path")
	}
	if raw, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(raw)); t != "" {
			return t, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	t := base64.RawURLEncoding.EncodeToString(buf)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(t+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return t, nil
}

// registerMCPServer mounts the MCP + OAuth endpoints on m. It is a no-op (with a
// warning) unless BOTH are true: an admin API token is configured (needed for the
// in-process read dispatch) AND a strong MCP_TOKEN is configured or generated
// (the client-facing credential). The admin token is never exposed by CFM;
// trusted fleet gateways may still present the admin token directly at /mcp.
func registerMCPServer(m *http.ServeMux, cfg *cfgpkg.Config, store *TokenStore, adminIP adminIPPolicy) {
	adminTok := strings.TrimSpace(cfg.API.AuthToken)
	// The in-process reads authenticate with the local token when there is
	// one (always, on a node whose API server started: Start creates it), so
	// a node outside the fleet arms MCP too; AUTH_TOKEN otherwise. Only
	// AUTH_TOKEN is accepted as a static bearer at /mcp (the fleet gateway).
	dispatchTok := strings.TrimSpace(cfg.API.LocalToken)
	if dispatchTok == "" {
		dispatchTok = adminTok
	}

	// Default-ON arming: with an admin token (LOCAL_TOKEN or AUTH_TOKEN) and no explicit MCP=off, the
	// server arms, auto-generating a distinct MCP_TOKEN if none is configured
	// (see mcpArmToken). This is what lets the fleet gateway reach every node's
	// /mcp without hand-editing MCP_TOKEN into ~20 cfm.conf files.
	mcpTok, autogen, ok, reason := mcpArmToken(cfg, func() (string, error) {
		return loadOrCreateMCPToken(mcpTokenStatePath)
	})
	if !ok {
		logging.LogfAPI("[apiserver] mcp: MCP server disabled (%s)", reason)
		return
	}
	if mcpTok == adminTok || mcpTok == dispatchTok {
		// Not fatal, but it defeats the point of a separate credential: an MCP
		// token leak would then equal an admin/API token leak. (Auto-generated
		// tokens are always distinct; this only trips on a hand-set MCP_TOKEN.)
		logging.LogfAPI("[apiserver] mcp: WARNING MCP_TOKEN equals an admin token (AUTH_TOKEN / LOCAL_TOKEN) — use a distinct MCP_TOKEN so an MCP leak is not an admin-token leak")
	}

	// dispatchHandler authenticates in-process reads as admin without exposing the
	// admin token to the network. Built once; m is fully populated by call time.
	// It deliberately wraps ONLY TokenMiddleware (not CSRF/MFA/session): these are
	// GET reads, CSRF guards mutations, and MFA rollout is session-oriented.
	dispatchHandler := TokenMiddleware(dispatchTok, store)(m)

	dispatch := func(ctx context.Context, path string, query url.Values) (int, []byte, error) {
		target := path
		if len(query) > 0 {
			target += "?" + query.Encode()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+dispatchTok)
		req = req.WithContext(suppressAuthAudit(req.Context()))
		req.RemoteAddr = "127.0.0.1:0" // loopback: satisfies trusted-proxy checks
		rec := &mcpRecorder{status: http.StatusOK, hdr: http.Header{}}
		dispatchHandler.ServeHTTP(rec, req)
		body := rec.buf.Bytes()
		// Defense-in-depth: the admin token is only ever an in-process request
		// header, but if any read handler were to echo the inbound Authorization
		// value into its body, scrub it so it can never surface in a tool result.
		for _, secret := range []string{dispatchTok, adminTok} {
			if secret != "" && bytes.Contains(body, []byte(secret)) {
				body = bytes.ReplaceAll(body, []byte(secret), []byte("[redacted]"))
			}
		}
		return rec.status, body, nil
	}

	// Client-facing auth. The OAuth consent credential + signing secret bind to
	// MCP_TOKEN (the read-only, /api/v1-inert credential). The STATIC bearer
	// additionally accepts the admin AUTH_TOKEN so a fleet gateway that already
	// holds it (cfm-web) can reach /mcp without a separate MCP_TOKEN — see
	// mcpStaticBearer for why that doesn't widen the boundary. The admin token is
	// used for the in-process dispatch above and is never handed to an MCP client.
	h := mcpserver.New(mcpserver.Deps{
		Version:  daemonVersion(),
		MCPPath:  "/mcp",
		Dispatch: dispatch,
		BaseURL:  func(r *http.Request) string { return mcpRequestScheme(r) + "://" + r.Host + cfmBase(r) },
		ClientIP: realIPFromRequest,
		AuditAuth: func(r *http.Request, event mcpserver.AuthAuditEvent) {
			auditAuthAttempt(r, authAttemptAudit{
				Kind: event.Kind, Result: event.Result, AuthMech: event.AuthMech, Status: event.Status,
			})
			switch event.Result {
			case "invalid", "malformed":
				markDirectAuthAnomaly(r)
				publishRequestAnomaly(r, "AUTH_MCP_TOKEN_INVALID", event.Status)
			case "rate_limited":
				publishRequestAnomaly(r, "AUTH_MCP_CONSENT_RATE_LIMIT", event.Status)
			}
		},
		Authenticate:  func(cred string) (string, bool) { return "", tokenMatch(cred, mcpTok) },
		SigningSecret: mcpTok,
		StaticBearer: func(r *http.Request, tok string) (string, mcpserver.StaticBearerVerdict) {
			return mcpStaticBearer(r, tok, mcpTok, adminTok, adminIP)
		},
	})
	h.Register(m)
	if autogen {
		logging.LogfAPI("[apiserver] mcp: read-only MCP server mounted at /mcp (edge: /cfm-admin/mcp); armed with an auto-generated MCP_TOKEN persisted at %s — set MCP_TOKEN in cfm.conf to override, or MCP=off to disable", mcpTokenStatePath)
	} else {
		logging.LogfAPI("[apiserver] mcp: read-only MCP server mounted at /mcp (edge: /cfm-admin/mcp)")
	}
}

// mcpRequestScheme reports the externally visible scheme. Current edge configs
// send X-Forwarded-Proto. The narrow missing-header fallback preserves OAuth
// URLs on upgraded hosts whose older live edge config still sends only the
// trusted prefix; explicit http remains authoritative.
func mcpRequestScheme(r *http.Request) string {
	peer := requestPeer(r)
	if peer.TrustedProxy && strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")) == "" && trustedProxyBase(r) != "" {
		return "https"
	}
	return peer.Scheme
}

// DaemonVersion is the build version reported in the MCP initialize result. It is
// set from package main's ldflags-injected Version at startup (main.Version does
// NOT populate runtime/debug BuildInfo, so it must be plumbed explicitly). Left as
// "dev" for local/test builds that don't set it.
var DaemonVersion = "dev"

func daemonVersion() string {
	if v := strings.TrimSpace(DaemonVersion); v != "" {
		return v
	}
	return "dev"
}

// mcpRecorder is a minimal http.ResponseWriter capturing an in-process response.
// It buffers the whole body (no Flush/Hijack) — the allow-listed MCP read
// endpoints all return small buffered JSON, so streaming support is not needed.
type mcpRecorder struct {
	status int
	hdr    http.Header
	buf    bytes.Buffer
	wrote  bool
}

func (r *mcpRecorder) Header() http.Header { return r.hdr }

func (r *mcpRecorder) WriteHeader(status int) {
	if !r.wrote {
		r.status = status
		r.wrote = true
	}
}

func (r *mcpRecorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.buf.Write(b)
}
