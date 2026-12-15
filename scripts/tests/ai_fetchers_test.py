#!/usr/bin/env python3
"""Offline (no-network) tests + validator for configs/challenge_exclude_ai.txt.

  1. Unit-test the generator's safety logic (scripts/build_ai_fetchers.py):
     prefix bounds (the exclude loader's /16 IPv4, /32 IPv6), the feed and
 feed parser, the shrink / address-space guards, and main()'s
     keep-the-existing-file paths (fetch stubbed).
  2. Re-validate the COMMITTED configs/challenge_exclude_ai.txt: a hand edit
     that adds a wide or private range, another UA token or another action
     fails CI.
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.dont_write_bytecode = True

import build_ai_fetchers as ai  # noqa: E402

CONF = os.path.join(REPO, "configs", "challenge_exclude_ai.txt")

_failures: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        _failures.append(msg)
        print(f"  FAIL: {msg}")


def feed(*prefixes: str) -> dict:
    return {"creationTime": "2026-12-11T00:00:00", "prefixes": [
        {"ipv6Prefix" if ":" in p else "ipv4Prefix": p} for p in prefixes]}


def test_normalize_prefix() -> None:
    np = ai.normalize_prefix
    for bad in ["0.0.0.0/0", "10.0.0.0/8", "192.168.1.0/24", "100.64.0.0/16", "203.0.113.0/24",
                "20.0.0.0/15", "2600::/31", "::ffff:20.0.0.0/112", "2002:1400::/32",
                "20.1.2.3/24", "20.1.2.0/24; ua=*", "", " 20.1.2.0/24", None, 7]:
        check(np(bad) is None, f"normalize_prefix should reject {bad!r} (got {np(bad)!r})")
    for good in ["20.0.0.0/16", "74.7.35.48/28", "18.97.9.100/32", "2607:6bc0::/48", "2600::/32"]:
        check(np(good) == good, f"normalize_prefix should keep {good!r}")
    check(np("18.97.9.100") == "18.97.9.100/32", "a bare address is its /32")


def test_parse_json_feed() -> None:
    got = ai.parse_json_feed("x", feed("20.1.2.0/28", "2607:6bc0::/48"))
    check(got == ["20.1.2.0/28", "2607:6bc0::/48"], f"parse_json_feed reads a good feed: {got}")
    bad = {
        "not a dict": [],
        "no prefixes": {"creationTime": "x"},
        "prefixes not a list": {"prefixes": "20.1.2.0/28"},
        "entry two keys": {"prefixes": [{"ipv4Prefix": "20.1.2.0/28", "ipv6Prefix": "2600::/32"}]},
        "unknown key": {"prefixes": [{"cidr": "20.1.2.0/28"}]},
        "v6 under ipv4Prefix": {"prefixes": [{"ipv4Prefix": "2600::/32"}]},
        "too wide": feed("20.1.2.0/28", "20.0.0.0/8"),
        "private": feed("10.0.0.0/24"),
    }
    for name, doc in bad.items():
        try:
            ai.parse_json_feed("x", doc)
            check(False, f"parse_json_feed should refuse: {name}")
        except ValueError:
            pass


def test_shared_egress_dropped() -> None:
    src = ai.SOURCES[-1]
    real = ai.blp.fetch_json
    ai.blp.fetch_json = lambda url: feed("216.73.216.0/22", "153.61.208.192/27", "160.79.106.0/24", "34.162.1.2/32")
    try:
        with redirect_stderr(io.StringIO()):
            got = ai.fetch_source(src)
    finally:
        ai.blp.fetch_json = real
    check(got == ["34.162.1.2/32", "216.73.216.0/22"], f"overlaps with shared egress are dropped: {got}")
    text = ai.render({t: ["34.162.1.2/32"] for t in ai.UA_TOKENS}, {})
    bad = text.replace("34.162.1.2/32", "153.61.208.192/27", 1)
    check(any("shared egress" in e for e in ai.validate_text(bad)), "validate_text refuses a shared-egress range")


def test_no_shared_egress() -> None:
    """Only the bots' own lists: Anthropic's shared outbound ranges (every
    customer, Claude Code sandboxes included) must never be a source."""
    for s in ai.SOURCES:
        check(s.kind == "json", f"{s.name}: only the bots' published JSON lists")
        check("ip-addresses" not in s.url, f"{s.name}: Anthropic's shared outbound page is not a bot list")


def test_render_and_validate() -> None:
    nets = [f"20.{i // 256}.{i % 256}.0/28" for i in range(130)]
    rules = {t: (nets if t == "chatgpt-user" else ["18.97.9.100/32"]) for t in ai.UA_TOKENS}
    text = ai.render(rules, {})
    check(ai.validate_text(text) == [], f"render output validates: {ai.validate_text(text)[:3]}")
    lines = [ln for ln in text.splitlines() if ln.startswith("ua=*chatgpt-user*")]
    check(len(lines) == 3, f"130 ranges split into 3 rules of <= {ai.NETS_PER_RULE}: {len(lines)}")
    check(ai.existing_rules_from_text(text) == {t: v for t, v in rules.items()}, "parse back what render wrote")
    old_order = "nets=18.97.9.100/32; ua=*gptbot*; action=skip_vhost_only\n"
    check(ai.existing_rules_from_text(old_order) == {"gptbot": ["18.97.9.100/32"]},
          "an older file (nets first) still parses for the guards")
    for name, edit in {
        "other action": lambda t: t.replace("action=skip_vhost_only", "action=skip", 1),
        "other ua": lambda t: t.replace("ua=*gptbot*", "ua=*", 1),
        "wide range": lambda t: t.replace("18.97.9.100/32", "18.0.0.0/8", 1),
        "free-form line": lambda t: t + "asn=as8075; action=skip\n",
        "nets first": lambda t: t + "nets=18.97.9.100/32; ua=*gptbot*; action=skip_vhost_only\n",
        "extra key": lambda t: t.replace("action=skip_vhost_only;", "action=skip_vhost_only; mode=any;", 1),
        "missing token": lambda t: "\n".join(ln for ln in t.splitlines() if "*gptbot*" not in ln),
    }.items():
        check(ai.validate_text(edit(text)) != [], f"validate_text should refuse: {name}")


def test_guards() -> None:
    old = {"chatgpt-user": [f"20.1.{i}.0/28" for i in range(40)], "claude-user": ["160.79.104.0/21"]}
    check(ai.check_guards(old, old) is None, "unchanged passes")
    check(ai.check_guards({}, old) is None, "no new token: nothing to compare")
    half = {"chatgpt-user": old["chatgpt-user"][:15]}
    check(ai.check_guards(half, old) is not None, "a count that halved is refused")
    grown = {"claude-user": ["160.79.104.0/21", "153.61.208.0/20"]}
    check(ai.check_guards(grown, old) is not None, "an address space that more than doubled is refused")
    # (the ranges above are only test data: Anthropic's shared outbound ranges are never a source)
    prev = {"perplexity-user": [f"18.97.43.{80 + i}/32" for i in range(4)]}
    check(ai.check_guards({"perplexity-user": prev["perplexity-user"][:1]}, prev) is not None,
          "a short /32 list losing more than half its space is refused too")
    check(ai.check_guards({"perplexity-user": prev["perplexity-user"][:2]}, prev) is None,
          "a short /32 list losing exactly half passes (small lists swing)")


def run_main(output: str, docs: dict | None = None, exc: Exception | None = None,
             force: bool = False) -> int:
    real_json = ai.blp.fetch_json

    def fj(url):
        if exc is not None:
            raise exc
        return docs[url]
    ai.blp.fetch_json = fj
    try:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return ai.main([output] + (["--force"] if force else []))
    finally:
        ai.blp.fetch_json = real_json


def good_docs() -> dict:
    d = {}
    for i, s in enumerate(ai.SOURCES):
        d[s.url] = feed(*[f"20.{10 + i}.{j}.0/28" for j in range(max(s.min_count, 3))])
    return d


def test_main() -> None:
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "ai.txt")
        check(run_main(out, good_docs()) == 0 and os.path.exists(out), "main writes a good run")
        first = open(out, encoding="utf-8").read()
        check(ai.validate_text(first) == [], "main's output validates")
        check(run_main(out, good_docs()) == 0 and open(out, encoding="utf-8").read() == first,
              "an unchanged run leaves the file (and its stamp) alone")
        check(run_main(out, exc=OSError("down")) == 1 and open(out, encoding="utf-8").read() == first,
              "a fetch failure keeps the file")
        bad = good_docs()
        bad[ai.SOURCES[0].url] = feed("10.0.0.0/24")
        check(run_main(out, bad) == 2 and open(out, encoding="utf-8").read() == first,
              "one bad source keeps the whole file")
        few = good_docs()
        few[ai.SOURCES[0].url] = feed("20.99.0.0/28")
        check(run_main(out, few) == 2, "a source under its minimum count is refused")
        wide = good_docs()
        wide[ai.SOURCES[1].url] = feed(*[f"21.{j}.0.0/16" for j in range(5)])
        check(run_main(out, wide) == 2 and open(out, encoding="utf-8").read() == first,
              "an address space jump is refused")
        check(run_main(out, wide, force=True) == 0, "--force skips the guards")


def validate_committed() -> None:
    try:
        text = open(CONF, encoding="utf-8").read()
    except OSError as exc:
        check(False, f"{CONF}: {exc}")
        return
    for e in ai.validate_text(text):
        check(False, f"{CONF}: {e}")
    check(ai.GENERATED_MARK in text, f"{CONF}: not the generator's output")


def main() -> int:
    for t in (test_normalize_prefix, test_parse_json_feed, test_shared_egress_dropped, test_no_shared_egress,
              test_render_and_validate, test_guards, test_main, validate_committed):
        t()
    if _failures:
        print(f"ai_fetchers: {len(_failures)} failure(s)")
        return 1
    print("ai_fetchers: generator logic + committed configs/challenge_exclude_ai.txt OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
