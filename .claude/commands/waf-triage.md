---
description: Triage a WAF false positive / rule using the WAF runbooks
argument-hint: [rule id, path, app name, or pasted log line]
---
Triage this WAF issue: $ARGUMENTS

Use `docs/waf.md` (its false-positive case studies and excludes) and
`docs/challenge-waf-release-checklist.md`, plus the lessons in `CLAUDE.md` §6.

1. Identify the rule(s) involved in `configs/lua/cfm_waf.lua` /
   `configs/lua/cfm_rules.lua` and explain what they match.
2. Decide: is `$ARGUMENTS` a legitimate request being caught (false positive)
   or a real attack signal? Cross-check known offenders (Joomla K2 / elFinder
   `cmd=<verb>`, `/.well-known/`, panel/AutoSSL traffic).
3. Read the rule's row in `docs/waf-rules-ledger.md` (earlier false positives,
   what was tried), then propose a fix in this order: narrow the rule so that
   it leaves this request out; delete it if an earlier narrowing did not hold;
   demote it one tier; an exclude only when the request is one site's own.
   Show the exact change. For numbers from the whole fleet: `/waf-review`.
4. Before suggesting a reload, run the Lua validation gate:
   `luac -p configs/lua/*.lua` and the LuaJIT `require` smoke-test from the
   checklist.
5. Add a `CHANGELOG.md` `[Unreleased]` entry describing the rule change, and
   write the case and its outcome in the rule's ledger row.

Do not reload the edge (cfm-edge) yourself — output the operator steps instead.
