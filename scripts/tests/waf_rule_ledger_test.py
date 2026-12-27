#!/usr/bin/env python3
"""Offline tests for scripts/waf_rule_ledger.py: a node's logs (plain, numeric
and dated rotations) and its history database are read once each, a source that
cannot be read is named, and `render` takes `collect` output however a remote
shell tool wrapped it."""

import contextlib
import datetime
import gzip
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.dont_write_bytecode = True

import waf_rule_ledger as wl  # noqa: E402

TODAY = datetime.date.today()


def day(ago):
    return (TODAY - datetime.timedelta(days=ago)).isoformat()


def hit(ago, rule, ip, at="12:00:00", **kw):
    ev = {"waf_rule_id": rule, "ip": ip, "host": "a.test", "uri": "/x", "action": "challenge_v2",
          "reason": "WAF_T:ONE", "country_iso": "US", "ua": "t", "method": "get"}
    ev.update(kw)
    return "%s %s %s\n" % (day(ago), at, json.dumps(ev))


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir, self.db = tmp.name, os.path.join(tmp.name, "h.db")

    def write(self, name, text):
        opener = gzip.open if name.endswith(".gz") else open
        with opener(os.path.join(self.dir, name), "wt") as fh:
            fh.write(text)

    def history(self, rows):
        con = sqlite3.connect(self.db)
        con.execute("CREATE TABLE history_events (ts_unix, event_type, host, ip, reason, payload_json)")
        for ago, kind, ip, payload in rows:
            ts = int(time.mktime(time.strptime(day(ago) + " 12:00:00", "%Y-%m-%d %H:%M:%S")))
            con.execute("INSERT INTO history_events VALUES (?,?,?,?,?,?)",
                        (ts, kind, "a.test", ip, "WAF_T:DB", json.dumps(payload)))
        con.commit()
        con.close()

    def run_cmd(self, *argv):
        out, old = io.StringIO(), sys.argv
        sys.argv = ["x"] + list(argv)
        try:
            with contextlib.redirect_stdout(out):
                wl.main()
        finally:
            sys.argv = old
        return out.getvalue()

    def node(self, *argv):
        return self.run_cmd(argv[0], "--dir", self.dir, "--db", self.db, *argv[1:])

    def test_collect_reads_every_rotation_and_fills_the_gap(self):
        self.history([(1, "waf_trigger", "9.9.9.1", {"waf_rule_id": 7, "action": "challenge_v2"}),
                      (3, "waf_observe", "9.9.9.2", {"waf_rule_id": 7, "country_iso": "GR"})])
        self.write("cfm.waf.log", hit(0, 7, "1.1.1.1") + hit(0, 8, "1.1.1.1", also_rule_ids=[7]) + "junk\n")
        self.write("cfm.waf.log-2026.gz", hit(1, 7, "1.1.1.2"))
        self.write("cfm.waf.log.1", hit(40, 7, "1.1.1.3"))
        got = json.loads(self.node("collect", "--exclude-ip", "1.1.1.9"))
        r = got["rules"]["7"]
        # day 1 is in the logs, so the database's copy of it is not counted.
        self.assertEqual((r["hits"], r["also"], r["ips"], r["home"], r["last"]), (3, 1, 3, 1, day(0)))
        self.assertEqual(got["from_db"], day(3))
        self.assertEqual((got["first"], got["unread"]), (day(40), []))

    def test_solved_is_after_the_hit_and_excluded_ips_are_left_out(self):
        self.history([(0, "challenge_solved", "1.1.1.1", {}), (0, "challenge_solved", "1.1.1.2", {})])
        self.write("cfm.waf.log", hit(0, 7, "1.1.1.1", at="11:50:00") + hit(0, 7, "1.1.1.2", at="12:05:00")
                   + hit(0, 7, "1.1.1.9"))
        r = json.loads(self.node("collect", "--exclude-ip", "1.1.1.9"))["rules"]["7"]
        self.assertEqual((r["hits"], r["solved"]), (2, 1))

    def test_an_unread_source_is_named(self):
        self.write("cfm.waf.log", hit(0, 7, "1.1.1.1"))
        with open(os.path.join(self.dir, "cfm.waf.log-2.gz"), "wb") as fh:
            fh.write(b"not gzip")
        unread = json.loads(self.node("collect"))["unread"]
        self.assertTrue(any("cfm.waf.log-2.gz" in u for u in unread), unread)
        self.assertTrue(any("h.db" in u for u in unread), unread)
        self.assertIn("UNREAD", self.node("look", "--rules", "7"))

    def test_nothing_read_fails(self):
        with self.assertRaises(SystemExit):
            self.node("collect")
        self.assertIn("NONE", self.node("look", "--rules", "7"))

    def test_look_lists_people_first(self):
        self.history([(0, "challenge_solved", "1.1.1.2", {})])
        self.write("cfm.waf.log", hit(0, 7, "1.1.1.1", country_iso="GR") * 3 + hit(0, 7, "1.1.1.2")
                   + hit(0, 7, "1.1.1.3") + hit(0, 7, "1.1.1.4", reason="WAF_T:TWO", country_iso="GR"))
        out = self.node("look", "--rules", "7", "--tag", "ONE")
        self.assertIn("3 distinct requests, 3 addresses", out)
        self.assertIn("(home country or solved): 2", out)
        self.assertLess(out.index("- 1.1.1.2"), out.index("- 1.1.1.1"))
        self.assertNotIn("1.1.1.3", out)
        self.assertNotIn("1.1.1.4", out)

    def test_ranges(self):
        self.assertEqual(wl.ranges(["2026-12-02", "2026-11-30", "2026-12-01", "2026-12-05"]),
                         "2026-11-30..2026-12-02, 2026-12-05")
        self.assertEqual(wl.ranges(["2026-12-14", "2026-12-15"]), "2026-12-14..15")

    def test_render_unwraps_tool_output(self):
        def obj(name, hits):
            return json.dumps({"node": name, "since": "2026-12-01", "covered": "x", "unread": [], "rules": {
                "7": {"hits": hits, "also": 0, "ips": 1, "home": 0, "solved": 0, "last": "2026-12-02"}}})
        self.write("plain.json", obj("n1", 1) + "\n")
        self.write("wrapped.json", json.dumps({"host": "h", "stdout": obj("n2", 10) + "\n"}, indent=1))
        # Something else with the same words in it is no node.
        self.write("other.json", json.dumps({"since": "2026-12-01", "rules": ["7"]}))
        # A session file: one JSON object a line, an older read of n3 first.
        self.write("session.jsonl", "".join(json.dumps({"content": [{"text": json.dumps(
            {"stdout": obj("n3", n)})}]}) + "\n" for n in (999, 100)))
        row = "| 7 | `x` | block | a / b | 0 | 0 | 0 | 0 | none | text | keep |\n"
        self.write("ledger.md", "head\n" + row + "| 7 | retired | short |\n")
        ledger = os.path.join(self.dir, "ledger.md")
        files = [os.path.join(self.dir, f) for f in ("plain.json", "wrapped.json", "session.jsonl")]
        self.run_cmd("render", "--ledger", ledger, "--nodes", "3", *files)
        with open(ledger) as fh:
            self.assertEqual(fh.read(), "head\n| 7 | `x` | block | a / b | 111 | 3 | 0 | 0 | 2026-12-02 |"
                             " text | keep |\n| 7 | retired | short |\n")
        other = os.path.join(self.dir, "other.json")
        for argv in (["--nodes", "8"] + files, [ledger], [other]):
            with self.assertRaises(SystemExit):
                self.run_cmd("render", "--ledger", ledger, *argv)


if __name__ == "__main__":
    unittest.main()
