#!/usr/bin/env python3
"""
Build configs/challenge_exclude_ai.txt: challenge-exclude rules for the AI
crawlers and fetchers, from the address lists their operators publish for
those bots (never a vendor's shared egress ranges: see SOURCES).

Just run it:   python3 scripts/build_ai_fetchers.py   # writes configs/challenge_exclude_ai.txt
Or override:   python3 scripts/build_ai_fetchers.py /custom/path.txt

Each rule pairs one bot's User-Agent token with its operator's published
ranges (`nets=...; ua=*<token>*`, both must match), so a spoofed UA from
anywhere else (the WARP clients that call themselves ChatGPT-User while they
scan for /.env) and anything else on the same cloud ASN stay challenged.
The action is skip_vhost_only: the rules lift a VHOST-WIDE challenge
(suspicious vhost, under attack, a manual arm), never a per-IP one, and never
the WAF. The user-triggered fetchers (ChatGPT-User, Perplexity-User,
Claude-User) fetch any URL a user names, so they must never go into the
bypass list (challenge_waf_bypass.conf skips the WAF too, CLAUDE.md §8);
skip_vhost_only keeps the WAF and every per-IP control on them.

The daemon loads the file as a second exclude file next to the operator's
/etc/cfm/webdetector_challenge_exclude.txt ([global] CHALLENGE_EXCLUDE_AI,
default on; CHALLENGE_EXCLUDE_AI_FILE, default
/usr/share/cfm/configs/challenge_exclude_ai.txt). The package owns it: a
release overwrites it, so local rules go in the operator file.

Fail-safe like build_trusted_proxies.py: one source that fails, answers an
unexpected shape, carries an entry that is not a public CIDR no wider than
the exclude file accepts (/16 IPv4, /32 IPv6), or whose rule set shrinks by
half or whose address space doubles, keeps the whole existing file. A partial
file is worse than a stale one: a bot that lost its rule is challenged again.

Exit: 0 written (or unchanged), 1 a fetch failed or did not parse, 2 refused (bounds/guards).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable

sys.dont_write_bytecode = True  # no scripts/__pycache__ in the packages
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# One fetcher (retries, timeouts, UA) and one address-space measure for every
# generated list (CLAUDE.md §5: no second copy to drift).
import build_bypass_list as blp  # noqa: E402

DEFAULT_OUTPUT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "configs", "challenge_exclude_ai.txt",
)


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    kind: str            # "json": a {"prefixes": [{"ipv4Prefix": ...}]} feed
    uas: tuple[str, ...]  # the UA tokens these ranges serve (lowercase, as the rule glob)
    min_count: int
    max_count: int


# The published lists. Anthropic's crawler list (bots.json) covers ClaudeBot,
# Claude-SearchBot and Claude-User. Its OUTBOUND ranges (160.79.104.0/21,
# 153.61.208.0/20: connectors, MCP calls, webhooks) are deliberately NOT used:
# every Anthropic customer shares them, Claude Code's cloud sandboxes included
# (a review session egressed from 160.79.106.145), and Anthropic says not to
# use them as the only access control; with a chosen UA they would lift every
# vhost-wide challenge for anyone running code there.
SOURCES: tuple[Source, ...] = (
    Source("openai-chatgpt-user", "https://openai.com/chatgpt-user.json", "json", ("chatgpt-user",), 20, 3000),
    Source("openai-searchbot", "https://openai.com/searchbot.json", "json", ("oai-searchbot",), 5, 1000),
    Source("openai-gptbot", "https://openai.com/gptbot.json", "json", ("gptbot",), 3, 1000),
    Source("perplexity-bot", "https://www.perplexity.ai/perplexitybot.json", "json", ("perplexitybot",), 3, 1000),
    Source("perplexity-user", "https://www.perplexity.ai/perplexity-user.json", "json", ("perplexity-user",), 2, 1000),
    Source("anthropic-bots", "https://claude.com/crawling/bots.json", "json",
           ("claudebot", "claude-searchbot", "claude-user"), 2, 1000),
)

# The UA tokens, in the file's order. The committed-file check refuses any other.
UA_TOKENS: tuple[str, ...] = tuple(dict.fromkeys(t for s in SOURCES for t in s.uas))

# Mirror internal/detectors/challenge_exclude.go minNetsBitsV4 / minNetsBitsV6:
# the loader drops a whole rule with a wider entry, so never write one.
MIN_IPV4_PREFIXLEN = 16
MIN_IPV6_PREFIXLEN = 32
NETS_PER_RULE = 64           # keeps a line short (bufio.Scanner reads 64 KiB lines)
ACTION = "skip_vhost_only"
MAX_SPACE_GROWTH_FACTOR = 2.0
MIN_SHRINK_FACTOR = 0.5

# Shared egress no rule may touch, whatever a bot list says: Anthropic's
# outbound ranges carry every Anthropic customer's traffic (connectors, MCP
# calls, file downloads, Claude Code cloud sandboxes), and Anthropic says not
# to use them as the only access control. bots.json itself listed
# 153.61.208.192/27, inside the second one (2026-12-08). A prefix that
# overlaps one is dropped from its source with a warning, and the committed
# file's check refuses it.
SHARED_EGRESS: tuple[str, ...] = ("160.79.104.0/21", "153.61.208.0/20")
_SHARED_NETS = tuple(ipaddress.ip_network(p) for p in SHARED_EGRESS)


def shared_egress_overlap(prefix: str) -> str | None:
    """The SHARED_EGRESS range prefix overlaps, or None."""
    net = ipaddress.ip_network(prefix)
    for s in _SHARED_NETS:
        if net.version == s.version and net.overlaps(s):
            return str(s)
    return None
MIN_COUNT_FOR_SHRINK = 10    # small /32 lists legitimately swing by a few


def normalize_prefix(value: Any) -> str | None:
    """A public CIDR (or bare address) no wider than the exclude loader takes,
    in canonical form, or None. The one validator for the generator and the
    CI check of the committed file.

    Not build_bypass_list.normalize_prefix on purpose: that one cleans feed
    text (comments, host bits) for a geo include with its own bounds; this one
    takes a vendor's JSON value exactly (strict, host bits refused) and
    mirrors the exclude LOADER's bounds (minNetsBitsV4 / V6 in
    internal/detectors/challenge_exclude.go), so what it keeps always loads."""
    if not isinstance(value, str):
        return None
    raw = value
    if not raw or raw != raw.strip():
        return None
    try:
        net = ipaddress.ip_network(raw, strict=True)
    except ValueError:
        return None
    if (net.is_unspecified or net.is_loopback or net.is_link_local
            or net.is_multicast or net.is_reserved or net.is_private
            or not net.is_global):
        return None
    if net.version == 6:
        a = net.network_address
        if a.ipv4_mapped is not None or a.sixtofour is not None or a.teredo is not None:
            return None
    min_len = MIN_IPV4_PREFIXLEN if net.version == 4 else MIN_IPV6_PREFIXLEN
    if net.prefixlen < min_len:
        return None
    return str(net)


def parse_json_feed(name: str, doc: Any) -> list[str]:
    """The prefixes of a {"creationTime": ..., "prefixes": [{"ipv4Prefix": ...}
    | {"ipv6Prefix": ...}]} feed (OpenAI, Perplexity, Anthropic use it).
    Any other shape or entry refuses the run."""
    if not isinstance(doc, dict) or not isinstance(doc.get("prefixes"), list):
        raise ValueError(f"{name}: no prefixes list")
    vals = []
    for e in doc["prefixes"]:
        if not isinstance(e, dict) or len(e) != 1:
            raise ValueError(f"{name}: unexpected entry {blp.oneline(e, 60)!r}")
        (k, v), = e.items()
        if k not in ("ipv4Prefix", "ipv6Prefix"):
            raise ValueError(f"{name}: unexpected key {blp.oneline(k, 30)!r}")
        p = normalize_prefix(v)
        if p is None or ipaddress.ip_network(p).version != (4 if k == "ipv4Prefix" else 6):
            raise ValueError(f"{name}: unusable entry {blp.oneline(v, 60)!r}")
        vals.append(p)
    return vals


def fetch_source(src: Source) -> list[str]:
    if src.kind == "json":
        got = parse_json_feed(src.name, blp.fetch_json(src.url))
    else:  # pragma: no cover - a programming error
        raise ValueError(f"{src.name}: unknown kind {src.kind}")
    kept = []
    for p in sorted(set(got), key=blp.sort_key):
        shared = shared_egress_overlap(p)
        if shared is not None:
            blp.eprint(f"WARNING: {src.name}: dropping {p}: overlaps shared egress {shared}")
            continue
        kept.append(p)
    got = kept
    if not src.min_count <= len(got) <= src.max_count:
        raise ValueError(f"{src.name}: {len(got)} ranges (want {src.min_count}..{src.max_count})")
    return got


def rules_by_ua(results: dict[str, list[str]]) -> dict[str, list[str]]:
    """UA token -> the union of its sources' ranges, sorted."""
    out: dict[str, set[str]] = {t: set() for t in UA_TOKENS}
    for src in SOURCES:
        for t in src.uas:
            out[t].update(results.get(src.name, []))
    return {t: sorted(v, key=blp.sort_key) for t, v in out.items()}


_UA_RE = re.compile(r"^\*([a-z0-9-]+)\*$")


def parse_rule(line: str) -> tuple[str, list[str], str] | None:
    """(ua token, nets, action) of a generated rule line: exactly the keys
    ua, action and nets, once each, in any order (older files put nets
    first), or None."""
    kv: dict[str, str] = {}
    for part in line.strip().split(";"):
        part = part.strip()
        if not part or "=" not in part:
            return None
        k, v = (x.strip() for x in part.split("=", 1))
        if k in kv or k not in ("ua", "action", "nets"):
            return None
        kv[k] = v
    if set(kv) != {"ua", "action", "nets"}:
        return None
    m = _UA_RE.match(kv["ua"])
    if not m:
        return None
    nets = [n.strip() for n in kv["nets"].split(",") if n.strip()]
    return m.group(1), nets, kv["action"]


def existing_rules(path: str) -> dict[str, list[str]]:
    """UA token -> ranges, from an existing generated file (empty if absent)."""
    try:
        with open(path, encoding="utf-8") as fh:
            return existing_rules_from_text(fh.read())
    except OSError:
        return {}


def existing_rules_from_text(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for ln in text.splitlines():
        r = parse_rule(ln)
        if r is not None:
            out.setdefault(r[0], []).extend(r[1])
    return out


def check_guards(new: dict[str, list[str]], old: dict[str, list[str]]) -> str | None:
    """Refuse a token whose range count halved (a partial answer) or whose
    address space doubled or halved (a poisoned or partial one)."""
    for t, nets in new.items():
        prev = old.get(t, [])
        if not prev:
            continue
        if len(prev) >= MIN_COUNT_FOR_SHRINK and len(nets) < len(prev) * MIN_SHRINK_FACTOR:
            return f"{t}: ranges fell from {len(prev)} to {len(nets)} (partial answer?)"
        n4, n6 = blp.address_space(nets)
        e4, e6 = blp.address_space(prev)
        for fam, n, e in ((4, n4, e4), (6, n6, e6)):
            if e and n > e * MAX_SPACE_GROWTH_FACTOR:
                return f"{t}: IPv{fam} space grew from {e} to {n} (poisoned answer?)"
            if e and n < e * MIN_SHRINK_FACTOR:
                return f"{t}: IPv{fam} space shrank from {e} to {n} (partial answer?)"
    return None


GENERATED_MARK = "# Auto-generated by scripts/build_ai_fetchers.py"
STAMP_PREFIX = "# Generated at: "


def render(rules: dict[str, list[str]], counts: dict[str, int]) -> str:
    lines = [
        "# Challenge-exclude rules for AI crawlers and fetchers, from the ranges",
        "# their operators publish. Each rule needs BOTH the address and the UA.",
        f"{GENERATED_MARK} (`make release` refreshes it).",
        "# Don't edit by hand: the next release overwrites it. Local rules go in",
        "# /etc/cfm/webdetector_challenge_exclude.txt; [global] CHALLENGE_EXCLUDE_AI = 0",
        "# in detectors.conf turns this file off.",
        "# skip_vhost_only: a vhost-wide challenge is lifted for these clients; the WAF,",
        "# per-IP challenges and bans still apply.",
        f"{STAMP_PREFIX}{datetime.now(timezone.utc).isoformat()}",
        "#",
    ]
    for src in SOURCES:
        lines.append(f"# source {src.name}: {src.url} ({counts.get(src.name, 0)} ranges) -> "
                     + ", ".join(src.uas))
    for t in UA_TOKENS:
        nets = rules.get(t, [])
        lines.append("")
        lines.append(f"# {t}: {len(nets)} ranges")
        for i in range(0, len(nets), NETS_PER_RULE):
            chunk = nets[i:i + NETS_PER_RULE]
            # ua first: the daemon logs a matched rule cut to 160 characters.
            lines.append(f"ua=*{t}*; action={ACTION}; nets={', '.join(chunk)}")
    return "\n".join(lines) + "\n"


def validate_text(text: str) -> list[str]:
    """Errors in a generated file: a rule line that is not exactly what
    render() writes, an unknown UA token, another action, an unusable or too
    wide range, a token with no rule. The CI check of the committed file."""
    errs: list[str] = []
    seen: set[str] = set()
    for n, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if not s.startswith("ua="):
            errs.append(f"line {n}: a rule must start with ua= (the log names the bot from it)")
        r = parse_rule(s)
        if r is None:
            errs.append(f"line {n}: not a generated rule: {blp.oneline(s, 80)}")
            continue
        ua, nets, action = r
        if ua not in UA_TOKENS:
            errs.append(f"line {n}: unknown UA token {ua!r}")
        if action != ACTION:
            errs.append(f"line {n}: action {action!r}, want {ACTION}")
        if not nets or len(nets) > NETS_PER_RULE:
            errs.append(f"line {n}: {len(nets)} nets (want 1..{NETS_PER_RULE})")
        for p in nets:
            if normalize_prefix(p) != p:
                errs.append(f"line {n}: unusable or non-canonical range {p!r}")
            elif shared_egress_overlap(p) is not None:
                errs.append(f"line {n}: {p} overlaps shared egress {shared_egress_overlap(p)}")
        seen.add(ua)
    for t in UA_TOKENS:
        if t not in seen:
            errs.append(f"no rule for {t}")
    return errs


def same_content(path: str, data: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            cur = fh.read()
    except OSError:
        return False
    strip = lambda t: [ln for ln in t.splitlines() if not ln.startswith(STAMP_PREFIX)]  # noqa: E731
    return strip(cur) == strip(data)


def write_atomic(output: str, data: str) -> None:
    directory = os.path.dirname(os.path.abspath(output)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".challenge_exclude_ai.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, output)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Build challenge_exclude_ai.txt from the AI operators' published ranges")
    p.add_argument("output", nargs="?", default=DEFAULT_OUTPUT, help="Output file path")
    p.add_argument("--force", action="store_true",
                   help="skip the shrink and address-space guards (a reviewed manual run after a real change)")
    args = p.parse_args(argv)

    results: dict[str, list[str]] = {}
    for src in SOURCES:
        try:
            results[src.name] = fetch_source(src)
        except json.JSONDecodeError as exc:  # a ValueError: catch it first
            blp.eprint(f"ERROR: {src.url} did not answer JSON: {exc}; keeping existing file at {args.output}")
            return 1
        except ValueError as exc:
            blp.eprint(f"ERROR: refusing {src.name} ({exc}); keeping existing file at {args.output}")
            return 2
        except Exception as exc:  # network, HTTP
            blp.eprint(f"ERROR: fetching {src.url}: {exc}; keeping existing file at {args.output}")
            return 1

    rules = rules_by_ua(results)
    old = existing_rules(args.output)
    if not args.force:
        reason = check_guards(rules, old)
        if reason is not None:
            blp.eprint(f"ERROR: refusing to write ({reason}); keeping existing file at {args.output}")
            return 2

    data = render(rules, {k: len(v) for k, v in results.items()})
    errs = validate_text(data)
    if errs:  # a generator bug: never ship what the CI check would refuse
        blp.eprint("ERROR: generated file fails validation: " + "; ".join(errs[:5]))
        return 2
    if same_content(args.output, data):
        print(f"{args.output}: AI fetcher ranges unchanged")
        return 0
    for t in UA_TOKENS:
        new, prev = set(rules.get(t, [])), set(old.get(t, []))
        if new != prev:
            print(f"  {t}: +{len(new - prev)} -{len(prev - new)} ranges ({len(new)} now)")
    write_atomic(args.output, data)
    print(f"Wrote {args.output}: " + ", ".join(f"{t} {len(rules[t])}" for t in UA_TOKENS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
