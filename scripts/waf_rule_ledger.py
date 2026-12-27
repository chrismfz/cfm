#!/usr/bin/env python3
"""What the WAF rules hit on the edge nodes. The /waf-review skill uses it.

On a node (read-only, Python >= 3.6), from cfm.waf.log, its rotations and,
for the days they no longer hold, the detection history database:
  collect  one JSON object of per-rule counts, for `render`
  look     a few rules in detail, as text: hits per tag, and the requests that
           may be a real visitor's. Its output names addresses and sites: for
           the review only, never for the repo.
In the repo:
  node-command  print the shell line that runs this script on a node, for a
                shell that cannot take it on stdin
  render        rewrite the number columns of docs/waf-rules-ledger.md from the
                nodes' `collect` output. The written columns stay.

With ssh to the node:
  ssh NODE 'nice python3 - collect --exclude-ip A,B' \\
    < scripts/waf_rule_ledger.py > NODE.json

A hit is one line of cfm.waf.log, and the edge pushes at most one line per
IP, family and tier a minute: compare rules with it, never read it as a
request count. IPs are counted per node and summed. "Solved" in the ledger is
an IP that passed the challenge within 15 minutes of the rule's hit; `look`
takes a solve at any time. Leave our own test addresses out with --exclude-ip
and never write them in the repo.
"""
import argparse
import collections
import datetime
import glob
import gzip
import hashlib
import json
import os
import platform
import re
import shlex
import sqlite3
import subprocess
import sys
import time

LEDGER = "docs/waf-rules-ledger.md"
SELF = "scripts/waf_rule_ledger.py"
RAW = "https://raw.githubusercontent.com/chrismfz/cfm"
SOLVE_WINDOW = 900
DAY = re.compile(r"\d{4}-\d\d-\d\d$")
COLUMNS = 11  # of a rule row; TestWAFRulesLedger pins it


class Node:
    """The WAF hits and challenge solves a node still holds."""

    def __init__(self, args):
        self.dir, self.db = args.dir, args.db
        self.days, self.from_db = set(), set()  # days with hits; those the logs lack
        self.unread = []

    def lines(self, name):
        for path in sorted(glob.glob(os.path.join(self.dir, name))):
            opener = gzip.open if path.endswith(".gz") else open
            try:
                with opener(path, "rt", errors="replace") as fh:
                    for line in fh:
                        yield line
            except (OSError, EOFError) as err:
                self.unread.append("%s: %s" % (path, err))

    def query(self, sql):
        if not os.path.exists(self.db):
            self.unread.append("%s: no such file" % self.db)
            return
        try:
            con = sqlite3.connect("file:%s?mode=ro" % self.db, uri=True, timeout=10)
            try:
                for row in con.execute(sql):
                    yield row
            finally:
                con.close()
        except sqlite3.Error as err:
            self.unread.append("%s: %s" % (self.db, err))

    def hits(self, rules=None):
        """(day, time, event) of every hit (of these headline rules): the logs,
        then the days they lack. The time is a log stamp or an epoch: epoch()."""
        want = rules and re.compile('"waf_rule_id": ?(%s)[,}]' % "|".join(map(str, rules)))
        for line in self.lines("cfm.waf.log*"):
            day, at = line[:10], line.find("{")
            if at < 0 or not DAY.match(day):
                continue
            if want and not want.search(line):
                self.days.add(day)
                continue
            try:
                ev = json.loads(line[at:])
            except ValueError:
                continue
            self.days.add(day)
            yield day, line[:19], ev
        logged = set(self.days)
        for ts, host, ip, reason, payload in self.query(
                "SELECT ts_unix, host, ip, reason, payload_json FROM history_events"
                " WHERE event_type IN ('waf_trigger', 'waf_observe') ORDER BY ts_unix"):
            day = time.strftime("%Y-%m-%d", time.localtime(ts))
            if day in logged:
                continue
            try:
                ev = json.loads(payload or "{}")
            except ValueError:
                continue
            ev.update(host=host, ip=ip, reason=reason)
            self.days.add(day)
            self.from_db.add(day)
            if not rules or ev.get("waf_rule_id") in rules:
                yield day, ts, ev

    def solves(self):
        """ip -> the times it passed a challenge."""
        out = {}
        for line in self.lines("cfm.challenges.json.log*"):
            if '"hs":' not in line:
                continue
            try:
                ev = json.loads(line[line.index("{"):])
            except ValueError:
                continue
            if "reject" in str(ev.get("tag")) or "reject" in str(ev.get("result")):
                continue
            at = epoch(str(ev.get("ts"))[:19].replace("T", " "))
            if at is not None:
                out.setdefault(ev.get("ip"), []).append(at)
        for ts, ip in self.query("SELECT ts_unix, ip FROM history_events"
                                 " WHERE event_type = 'challenge_solved'"):
            out.setdefault(ip, []).append(ts)
        return out


def epoch(when):
    if isinstance(when, (int, float)):
        return when
    try:
        return time.mktime(time.strptime(when, "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return None


def ranges(days):
    """['2026-12-01', '2026-12-02', '2026-12-05'] -> '2026-12-01..02, 2026-12-05'."""
    out = []
    for day in sorted(days):
        at = datetime.date(*map(int, day.split("-")))
        if out and at - out[-1][1] == datetime.timedelta(days=1):
            out[-1][1] = at
        else:
            out.append([at, at])
    return ", ".join(str(a) if a == b else "%s..%s" % (a, b if a.month != b.month else "%02d" % b.day)
                     for a, b in out)


def split(text):
    return set(filter(None, (text or "").split(",")))


def rule_ids(ev):
    head = ev.get("waf_rule_id")
    return head, {r for r in [head] + (ev.get("also_rule_ids") or []) if r}


def collect(args):
    node, excluded, home = Node(args), split(args.exclude_ip), split(args.home)
    since = (datetime.date.today() - datetime.timedelta(days=args.days - 1)).isoformat()
    solves, rules, read = node.solves(), {}, 0
    for day, at, ev in node.hits():
        read += 1
        ip = ev.get("ip")
        if ip in excluded:
            continue
        head, ids = rule_ids(ev)
        for rid in ids:
            r = rules.setdefault(rid, {"hits": 0, "also": 0, "last": "", "ips": set(),
                                       "home": set(), "solved": set()})
            r["last"] = max(r["last"], day)
            if day < since:
                continue
            r["hits" if rid == head else "also"] += 1
            r["ips"].add(ip)
            if ev.get("country_iso") in home:
                r["home"].add(ip)
            if rid == head and ip in solves and str(ev.get("action")).startswith("chall"):
                hit = epoch(at)
                if hit and any(0 <= s - hit < SOLVE_WINDOW for s in solves[ip]):
                    r["solved"].add(ip)
    if not read:
        sys.exit("no WAF hit read in %s or %s: %s" % (args.dir, args.db, node.unread))
    out = {}
    for rid, r in rules.items():
        out[rid] = {k: len(v) if isinstance(v, set) else v for k, v in r.items()}
    json.dump({"node": platform.node(), "since": since, "first": min(node.days),
               "covered": ranges(node.days), "from_db": ranges(node.from_db),
               "lines": read, "unread": node.unread, "rules": out}, sys.stdout, sort_keys=True)
    print()


def look(args):
    node, excluded, home = Node(args), split(args.exclude_ip), split(args.home)
    wanted = {int(r) for r in split(args.rules)}
    tag = re.compile(args.tag, re.I) if args.tag else None
    solves, seen, first = node.solves(), {}, {}
    for day, _, ev in node.hits(wanted):
        head = ev.get("waf_rule_id")
        reason = ev.get("reason") or ""
        if ev.get("ip") in excluded or (tag and not tag.search(reason)):
            continue
        first[head] = min(first.get(head, day), day)
        if day < args.since:
            continue
        # One request a day and address, however often it was repeated.
        key = (head, ev.get("ip"), ev.get("host"), (ev.get("uri") or "")[:110], day)
        seen.setdefault(key, ev)
    print("node %s, days with hits: %s" % (platform.node(), ranges(node.days) or "NONE"))
    if node.from_db:
        print("from the history database: %s" % ranges(node.from_db))
    for err in node.unread:
        print("UNREAD %s" % err)
    for rid in sorted(wanted):
        rows = [(k, ev) for k, ev in seen.items() if k[0] == rid]
        print("\n== rule %d: %d distinct requests, %d addresses, first hit %s"
              % (rid, len(rows), len({k[1] for k, _ in rows}), first.get(rid, "none")))
        tags, people = {}, collections.OrderedDict()
        for key, ev in sorted(rows, key=lambda r: (str(r[0][2]), r[0][4])):
            ip = key[1]
            at_home, solved = ev.get("country_iso") in home, ip in solves
            t = tags.setdefault((ev.get("reason") or "-", str(ev.get("action"))), [0, set(), set(), set()])
            t[0] += 1
            t[1].add(ip)
            if at_home:
                t[2].add(ip)
            if solved:
                t[3].add(ip)
            if at_home or solved:
                people.setdefault(ip, [0, solved, key, ev])[0] += 1
        for (reason, action), t in sorted(tags.items(), key=lambda i: -i[1][0])[:args.limit]:
            print("  %6d req %6d ip %4d home %4d solved  %s  %s"
                  % (t[0], len(t[1]), len(t[2]), len(t[3]), action, reason))
        if len(tags) > args.limit:
            print("  ... and %d more tags" % (len(tags) - args.limit))
        shown = sorted(people.items(), key=lambda i: not i[1][1])
        print("  addresses to read (home country or solved): %d" % len(shown))
        for ip, (n, solved, key, ev) in shown[:args.limit]:
            print("  - " + " | ".join(str(x) for x in (
                ip, "x%d" % n, "solved" if solved else "-", ev.get("country_iso"), ev.get("asn_name"),
                key[4], key[2], ev.get("method"), key[3], ev.get("reason"), (ev.get("ua") or "")[:80])))
        if len(shown) > args.limit:
            print("  ... and %d more: raise --limit" % (len(shown) - args.limit))


def node_command(args):
    def git(*cmd):
        return subprocess.check_output(("git",) + cmd)
    commit = git("rev-parse", args.ref).decode().strip()
    body = git("show", "%s:%s" % (commit, SELF))
    with open(SELF, "rb") as fh:
        if fh.read() != body:
            sys.exit("%s differs from %s: push and merge it first, or send it on stdin" % (SELF, args.ref))
    # The sum is checked before a line of it runs; nothing is written on the node.
    print("""s=$(curl -fsSL %s/%s/%s) && [ "$(printf '%%s\\n' "$s" | sha256sum | cut -d' ' -f1)" = %s ]"""
          """ && printf '%%s\\n' "$s" | nice python3 - %s || echo FAILED"""
          % (RAW, commit, SELF, hashlib.sha256(body).hexdigest(), " ".join(map(shlex.quote, args.args)) or "collect"))


def node_objects(value):
    """Every `collect` object inside value: the object itself, or the output of
    a remote shell tool that wraps it, however deep (a saved tool result, a
    Claude Code session file)."""
    if isinstance(value, dict):
        if isinstance(value.get("rules"), dict) and {"node", "since", "covered"} <= set(value):
            yield value
            return
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            for found in node_objects(item):
                yield found
    elif isinstance(value, str) and '"since"' in value.replace("\\", ""):
        for text in [value] + value.splitlines():
            try:
                inner = json.loads(text)
            except ValueError:
                continue
            if isinstance(inner, (dict, list)):
                for found in node_objects(inner):
                    yield found
                if text is value:
                    return


def render(args):
    nodes = {}
    for path in args.files:
        found = 0
        with open(path) as fh:
            for obj in node_objects(fh.read()):
                nodes[obj["node"]] = obj  # the newest read of a node wins
                found += 1
        if not found:
            sys.exit("%s: no `collect` output in it" % path)
    if args.nodes and len(nodes) != args.nodes:
        sys.exit("%d nodes read, want %d: %s" % (len(nodes), args.nodes, sorted(nodes)))
    since = {n["since"] for n in nodes.values()}
    if len(since) != 1:
        sys.exit("the nodes were read over different windows: %s" % sorted(since))

    zero = {"hits": 0, "also": 0, "ips": 0, "home": 0, "solved": 0, "last": ""}
    total = {}
    for node in nodes.values():
        for rid, r in node["rules"].items():
            t = total.setdefault(int(rid), dict(zero))
            for key in ("hits", "also", "ips", "home", "solved"):
                t[key] += r[key]
            t["last"] = max(t["last"], r["last"])

    out, rows = [], 0
    with open(args.ledger) as fh:
        for line in fh:
            if re.match(r"\| \d+ \|", line):
                cells = line.rstrip("\n").split(" | ")
                if len(cells) != COLUMNS:  # the "Retired" table
                    out.append(line)
                    continue
                t = total.get(int(cells[0].strip("| ")), zero)
                hits = "{:,}".format(t["hits"])
                if t["also"]:
                    hits += " (+{:,})".format(t["also"])
                cells[4:9] = [hits, "{:,}".format(t["ips"]), "{:,}".format(t["home"]),
                              "{:,}".format(t["solved"]), t["last"] or "none"]
                line = " | ".join(cells) + "\n"
                rows += 1
            out.append(line)
    if not rows:
        sys.exit("no rule row in %s" % args.ledger)
    with open(args.ledger, "w") as fh:
        fh.writelines(out)
    print("%d rows, %d nodes, hits since %s" % (rows, len(nodes), since.pop()))
    for name, node in sorted(nodes.items()):
        print("  %s: %s" % (name, node["covered"]))
        for err in node["unread"]:
            print("    UNREAD %s" % err)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    for name in ("collect", "look"):
        c = sub.add_parser(name)
        c.add_argument("--dir", default="/var/log/cfm")
        c.add_argument("--db", default="/var/lib/cfm/webdetector-history.db")
        c.add_argument("--exclude-ip", default="", help="our own test addresses, comma-separated")
        c.add_argument("--home", default="GR,CY", help="countries of the sites' own visitors")
        if name == "collect":
            c.add_argument("--days", type=int, default=15)
        else:
            c.add_argument("--rules", required=True, help="rule ids, comma-separated")
            c.add_argument("--tag", help="only the hits whose reason matches this regex")
            c.add_argument("--since", default="", help="YYYY-MM-DD; default: all that is kept")
            c.add_argument("--limit", type=int, default=20, help="tags and addresses shown per rule")
    n = sub.add_parser("node-command")
    n.add_argument("--ref", default="origin/main")
    n.add_argument("args", nargs=argparse.REMAINDER)
    r = sub.add_parser("render")
    r.add_argument("--ledger", default=LEDGER)
    r.add_argument("--nodes", type=int, help="fail unless this many nodes were read")
    r.add_argument("files", nargs="+")
    args = ap.parse_args()
    run = {"collect": collect, "look": look, "node-command": node_command, "render": render}.get(args.cmd)
    if not run:
        ap.error("collect, look, node-command or render")
    run(args)


if __name__ == "__main__":
    main()
