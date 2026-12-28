# 0006: checking and making the clearance cookie

`original/` holds, verbatim at commit
`40a9a9dc` (a `main` that still ran them): `git show 40a9a9dc:<path>`.

| File | From |
|---|---|
| `cfm_clearance.lua` | `configs/lua/cfm_clearance.lua`: with the HMAC, `lua_validate`, `lua_mint` and "The native twin" |
| `tests/` | `scripts/tests/cfm_clearance_native_test.lua` and `check_cfm_clearance_require.sh` as they were |

The module lives on and goes on changing (the hosts' one form, the panel scopes, the
revocation list, the filter on a site's `Set-Cookie`): take the lines from here, never the
file.

## What it did

`cfm_clearance` is the cookie of a visitor who solved the challenge: base64url of
`{"v":"1","exp":…,"ip":…,"host":…,"scope":…,"nonce":…,"hmac":…}`, the HMAC-SHA256 of
`v|exp|ip|host|scope|nonce` under the node's bridge token. The daemon makes it at a solve.
On each request with one, `cfm.lua` (Steps 1 and 2b) and `cfm_panel.lua` had this Lua read it
(`validate`) and, unless `CHALLENGE_COOKIE_REFRESH = 0`, make a new one (`mint`). Its HMAC came
from `ngx.hmac_sha256`, `resty.openssl.hmac` or `resty.sha256`, whichever the edge had; on
cfm-edge the last, over LuaJIT's FFI.

## Why it moved

The goal is an edge without Lua. The input is hostile, every byte of it a visitor's, and is
read in Rust now. Speed was not the reason: about 2,200 requests an hour on the whole fleet carry
one, at some 15 µs each (2 µs now).

## Where it lives now

- cfm-edge: `modules/cfm_clear` (the rules), `modules/ngx_cfm/src/clear.rs`
  (`cfm_clear_check_v1`, `cfm_clear_mint_v1`), in every build since
  1.31.11-20261227.231205. Design and measurements: its `NATIVE-CLEARANCE.md`.
- CFM calls them in one place, `cfm_clearance.lua`'s `validate` and `mint`. When a clearance
  is asked for, renewed or revoked is still the Lua's.
- `edge_health` check Q (`native-clearance`) counts the cookies by what became of them.

## Behaviour kept and changed

**Kept:** the cookie, byte for byte in what it says, so one made before is good after, and the
other way round; its binding to one address, host and scope; no secret, no cookie.

**Changed:**
- **Nothing stands behind cfm-edge's.** On an older cfm-edge no cookie is good: on the sites whoever
  solves the challenge meets it again, and the panel ports let everybody pass it (as
  they did with a Lua without HMAC). The packages refuse that pair (rpm `Conflicts`, deb
  `Breaks`), and `native-clearance` warns.
- **A cookie written as neither side writes one is refused** (another order of blanks, `=` at its
  end, a number with a fraction): only its own holder could write it, and gained nothing.
- **They are not compared live** any more, and `EDGE_CLEARANCE_NATIVE` is gone; a line left in
  `detectors.conf` is ignored.

Before it went: 51,068 cookies and 50,504 new ones read alike by both on the 8 nodes
(2026-12-28, panel ports among them), the last hour of it with cfm-edge deciding, none
differing; 800,000 random and damaged ones in the built edge.

## Rollback

**First choice: install the previous CFM package**, any build of the commit above or
before. It checks the cookie itself, on any cfm-edge that still ships lua-resty-string
(`resty.sha256`).

**To bring the Lua back in a new release:**

1. From `original/cfm_clearance.lua`: the `bit` and `cjson` lines at the top (the rest needs
   them), `b64url_decode` to `lua_mint`, and `validate` and `mint` that call those two, in place
   of the live block "The cookie". With "The native twin", if the
   comparison is wanted.
2. With the twin, its Go side: `git show 40a9a9dc:internal/edgenative/edgenative.go`
   (`Clearance`), `…:internal/apiserver/edge_health_native_clearance.go`, and the switch
   (`git log -S EDGE_CLEARANCE_NATIVE`). Without it the live check Q says `unknown`.
3. The tests of `original/tests/`, over the shared tokens
   (`scripts/tests/fixtures/clearance_tokens.txt`).
4. After the reload: `cfm edge check`, and a solved challenge that is not met again.

## Tests

- **cfm-edge:** `modules/cfm_clear` (the shared tokens, every character of one changed), `make
  fuzz-clear`, `tests/t/cfm_clear.t` in the built edge, `tests/cfm-conf.sh` (a good and a
  damaged cookie through CFM's own config).
- **CFM:** `cfm_clearance_native_test.lua` (what is handed over, the answers, the counts),
  `cfm_clearance_secret_guard_test.lua`, `check_cfm_clearance_require.sh` (an edge without
  the functions), `clearance_tokens_test.go` (the daemon's reader on the shared tokens),
  `edge_health_native_clearance_test.go`.
