# 0021: what becomes of a request's WAF hits

`original/` holds, verbatim at commit `f4ec71cb` (a `main` that still ran it):

| File | From |
|---|---|
| `cfm_waf.lua` | `configs/lua/cfm_waf.lua`, whole. Gone from it: `check_impl` with every rule's site, the modes by tag, the held blocks, `record()`, the parser of `$cfm_waf_hits`, who 614 speaks for, the families that are high-risk or kept for a site's owner, `cleared_headline`, `post_clearance_action`, `set_rule`, and the comments on each rule's mode |
| `cfm_waf_native_request.lua` | whole. Gone: the call that only asked the rules and the words of a hit (`RULES`), the second look, the counts of logins, the file's name of a hit, the judge's comparison |
| `cfm_waf_detectors.lua` | whole. Gone: the gates that the sites asked (WebDAV, Jetpack's networks, Roundcube, who may post markup, a body's class). The five things that stay are in `cfm_waf_util.lua` |
| `cfm_waf_util.lua` | whole. Gone: what only the sites used |
| `cfm_waf_judge.lua` | whole: the comparison with cfm-edge's judge, and `WAF_JUDGE` |
| `cfm.fragment.lua` | `cfm.lua`: a cleared client's verdict |
| `tests/` | its tests from `scripts/tests/`, and `waf_engine_stub.lua`, their stand-in for the engine. `cfm_waf_decide_test.lua` lives on as `cfm_waf_check_test.lua`, `cfm_waf_ct_repeated_test.lua` and `cfm_waf_tenant_switch_test.lua` without what was the Lua's to decide |

**cfm-edge's `make test-rust` reads this folder**: `modules/cfm_waf/tests/judge.rs` holds the judge to this `check()`, with the modes of today's
`configs/lua/cfm_waf_modes.lua`. It is the one place of `edge-native/` that something runs. Do not edit it: a rule that is to be judged otherwise from
now on goes into `OTHERWISE` there, and one that came after this Lua is left out by itself.

## What it did

cfm-edge's engine says what a request hits. `check()` said what is done with that: which hits count (the mode, by rule and by tag; the vhost's
excludes; the site owner's switch), in which order (a block ends the list, one whose ban is held waits behind those that ban), which one is the headline and so
who is banned, what is logged; it counted the logins, asked for a second look at a long body, and picked anew for a client who had solved a challenge. About 120
sites of one shape, no two groups with the same exceptions.

## Why it moved

One place that says which hit counts: until now a new rule was an entry in the rules file, an id, a site and a line of words in Lua, and a line in Go. And
the largest piece of Lua that was left goes: 3,900 lines. Speed was not the reason; a GET's check takes 11 to 22 % less, a login's 8 % (cfm-edge `BENCHMARKS.md`,
2026-12-30).

## Where it lives now

cfm-edge `modules/cfm_waf/src/judge.rs`, called by `cfm_waf_decide_v1` (engine 21, cfm-edge 1.31.11-20261230.172809; `modules/ngx_cfm/src/waf_judge.rs`), its
`NATIVE-WAF-DECIDE.md`. The place and the reason of each rule: `cfm.pos` and `cfm.say` in `configs/cfm-waf.rules`. What a node sets for itself:
`cfm_waf_node_v1` (engine 22). Here: `cfm_waf_native_request.lua` asks, `cfm_waf.lua` hands on.

It went as the others did: compared in tests (3.8 million cases, whole requests through nginx), then on the 8 nodes after every request with a hit
(2026-12-30, 17:00 to 19:55), where no verdict differed, then deciding (`WAF_JUDGE = native`).

## Behaviour kept and changed

Kept: every hit, its action, time, reason and order, the headline, what is logged, who is counted.

**Changed:**

- **Nothing stands behind the engine.** Without a verdict (no engine, or one from before 21 still running) the request passes: `X-CFM-Action:
  waf_no_verdict`, never micro-cached, `kind=waf_no_answer what=verdict`, and `waf-native-rules` is critical. Before, the Lua decided there.
- **A worker never stops asking.** After three errors it did, and the Lua went on alone: with nothing behind it, a sender who found an error could have
  switched the WAF off. A request that makes the engine fall over is rule 614's. (One rule that
  panics three times is still given up in that worker, alone, and counted as `rules`.)
- `cfm_waf_config.lua`: the same settings, told to the engine. `true` as a mode is none any more, nor does a word that is no mode switch a rule off (`false` and `"disabled"` do); a name or a value that nobody knows is said
  in the edge's log, and the judge no longer stands aside on such a node.
- `[webdetector] WAF_JUDGE` is gone; a line that still sets it does nothing. So is `edge_health`'s `native-waf-judge`.

## Rollback

**First choice: install the previous CFM package.** It runs with the cfm-edge of its own day: a cfm-edge of after 2026-12-31 has no judge to compare its `check()` with, and does not tell it that an upload is WordPress's own (415).

To put it back in a release:

1. `configs/lua/`: the five files of `original/`, whole, with what changed in `cfm_waf.lua` and `cfm_waf_util.lua` since `f4ec71cb`; `cfm.lua` as in
   `cfm.fragment.lua`, and `wdet` for `magento_soap_call`. A rule that came since has no site: give it one, or it does nothing.
2. `scripts/install-edge.sh` `CFM_LUA_MANIFEST` and `internal/apiserver/edge_health_reload.go`: `cfm_waf_detectors.lua` and `cfm_waf_judge.lua`.
3. The switch: `waf_judge` in `internal/sslcollector/token.go`, `internal/detectors/webdetector_bridge_config.go`, `cfm_bridge_cfg.lua` and
   `configs/detectors.conf`; the check `internal/apiserver/edge_health_native_waf_judge.go`. All in the commit that removed them. With it the native side is off
   (`compare`), so the two never both decide.
4. The tests of `original/tests/` over those that are there, with their `waf_engine_stub.lua`.
5. After the reload: `cfm edge check` has `native-waf-judge` with verdicts, and `grep 'kind=waf_judge_differs'` in the edge's log finds nothing.

## Tests

cfm-edge: `modules/cfm_waf/tests/judge.rs`, `tests/t/cfm_waf_request.t` 27 to 34, `make fuzz-waf` (`judge`), `tests/cfm-conf.sh`, `make waf-corpus`. Here:
`cfm_waf_check_test.lua` (what the engine is told and what is made of its answer), `cfm_waf_logonly_fallthrough_test.lua`, `cfm_waf_cve_e2e_test.lua` and
`cfm_auth_burst_clearance_cap_test.lua` (through `cfm.lua`).
