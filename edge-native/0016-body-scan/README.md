# 0016: the Lua scan of a long body

`original/` holds, verbatim at commit `50b252f8` (a `main` that still ran it):

| File | From |
|---|---|
| `cfm_body_facts.lua` | `configs/lua/cfm_body_facts.lua`, whole. About a third of it lives on: the counts and the WAF's time |
| `fragments.lua` | what called it in `cfm.lua`, its two switches in `cfm_waf.lua`; and functions that nothing called any more, in `cfm.lua` and `cfm_panel.lua` |
| `tests/` | its tests from `scripts/tests/`: `cfm_body_facts_{markers,parts,prof}_test.lua`, and `cfm_body_facts_cfm_test.lua`, which lives on without them |
| `waf.md.txt` | what `docs/waf.md` said of the three, with the first readings of 2026-12-14 |

## What it did

For a body over 32 KB (access phase, after the read; log only, nothing ever decided on it):

- **`kind=markers`:** the first 1 MB searched for forty attack markers, and which of them stand past the 32 KB the rules read.
- **`kind=parts`:** what the body is made of: parts, fields, their sizes and classes.
- **`kind=prof`:** which detector the check spent its time in.

## Why it moved

It was the measurement that `cfm_body` was built on, and it had answered. It cost as much as the WAF's own check of such a body: on
2026-12-29, 0.9 ms a body against 0.7 on one node (989 bodies), 1.8 against 1.0 on another (619). In all about a second a day on each.
`kind=prof` named detectors, and no rule has a Lua any more: 99 % of what it timed was "the rest".

## Where it lives now

cfm-edge's `cfm_body` (`modules/cfm_body`, `$cfm_body_facts`, since cfm-edge 1.31.11 of 2026-12-15 behind `cfm_body on`): every body, whole, one line
each in `/var/log/cfm-edge/body_facts.log` (`docs/edge-body-facts.md`). Rules 418 to 420 decide on it.

## Behaviour kept and changed

Compared on the 8 nodes over a week (2026-12-22 to 29): 382 bodies in which the Lua named a marker past 32 KB. Every one has its line in
`body_facts.log`, and of the markers

- 212 bodies: the same (19 of them under the decoded name: `php_tag`, not `php_tag_pct`);
- 159: only `<?=`, three bytes that turn up by chance in images and archives, with no PHP behind them. The native scan checks, and does not name them;
- 11: words inside a zip. The native scan does not look into archives: ClamAV does (`~av` in the line, `docs/clamav.md`).

**Changed:** without `cfm_body on` nobody says what a long body holds. `body_prof` and `body_markers` in a node's `cfm_waf_config.lua` are
accepted and do nothing.

**Kept in Lua:** `kind=bodies`, `kind=timing`, `kind=sample` (`docs/waf.md` "Body coverage measurement").

## Rollback

Install the previous CFM package. To put it back in a release: the module whole, the pieces of `fragments.lua` that name `bf.` and
`body_` in `cfm.lua` and `cfm_waf.lua` (not the functions nothing called), the three tests, the text in `docs/waf.md`. No conf line, no manifest and no
Go code changes. Then `kind=markers` lines appear in the edge's error log ten minutes after the reload.
