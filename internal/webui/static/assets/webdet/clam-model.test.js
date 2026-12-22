import { test } from "node:test";
import assert from "node:assert/strict";
import {
  WINDOWS, windowStart, windowDays, needMore, inWindow, outcomeOf, modeText, wafText, geoLabel, requestLine,
  filterRows, aggregate, sameIP, summarize, sumScanned, perDay, utcDay, fmtWhen, relTime, fmtInt,
  csvCell, buildCSV,
} from "./clam-model.js";

const NOW = Date.UTC(2026, 11, 2, 16, 0, 0) / 1000; // 2026-12-02 16:00 UTC
const H = 3600;

function row(id, agoSec, host, ip, sig, payload = {}, geo = {}) {
  return { id, ts_unix: NOW - agoSec, event_type: "clam_infected", host, ip, reason: sig, payload: { signature: sig, ...payload }, ...geo };
}

const ROWS = [
  row(5, 1.5 * H, "shop.example.gr", "103.130.18.141", "Php.Webshell.Generic-1234",
    { uri: "/wp-admin/update.php?action=upload-plugin", filename: "a.zip", mode: "async", evidence: "/var/lib/cfm/scanner/infected/u.1" },
    { country: "VN", asn: 45899, asn_name: "VNPT" }),
  row(4, 5 * H, "shop.example.gr", "103.130.18.141", "Php.Webshell.Generic-1234", { mode: "inline" }, { country: "VN", asn: 45899 }),
  row(3, 18 * H, "news.example.com", "216.128.13.244", "Sanesecurity.Malware.1", { mode: "async", evidence: "" }),
  row(2, 3 * 24 * H, "hotel.example.gr", "45.198.224.13", "Win.Trojan.Agent-1129", { mode: "inline_dryrun" }),
  row(1, 4 * 24 * H, "clinic.example.gr", "62.74.62.37", "YARA.X_Hunting.UNOFFICIAL",
    { mode: "inline", sig_ignored: true, ignored_by: "*_Hunting.UNOFFICIAL" }),
];

test("windows and paging", () => {
  assert.deepEqual(WINDOWS.map((w) => w.key), ["24h", "7d", "30d", "90d"]);
  assert.equal(windowStart("24h", NOW), NOW - 86400);
  assert.equal(windowStart("bogus", NOW), NOW - 7 * 86400, "unknown key falls back to 7 days");
  assert.equal(windowDays("24h", NOW), 2, "24 h from 16:00 touches yesterday and today");
  assert.equal(windowDays("7d", NOW), 8);
  assert.equal(windowDays("90d", NOW), 90, "clamped to the counter's 90-day retention");
  const start = windowStart("7d", NOW);
  assert.equal(needMore([], null, start), false, "no next: the last page");
  assert.equal(needMore([], { before_ts: 1, before_id: 0 }, start), false);
  assert.equal(needMore([], { before_ts: NOW, before_id: 9 }, start), true);
  assert.equal(needMore(ROWS, { before_ts: 1, before_id: 1 }, start), true, "oldest loaded still inside");
  assert.equal(needMore([row(1, 8 * 24 * H, "h", "ip", "s")], { before_id: 1 }, start), false, "crossed the window start");
  assert.equal(inWindow([...ROWS, row(0, 9 * 24 * H, "h", "ip", "s")], start).length, ROWS.length);
});

test("outcome comes from payload.mode, sig_ignored first", () => {
  assert.deepEqual(ROWS.map((r) => outcomeOf(r).key), ["notified", "blocked", "notified", "dryrun", "ignored"]);
  assert.equal(outcomeOf(ROWS[0]).sub, "quarantined");
  assert.equal(outcomeOf(ROWS[2]).sub, "", "no evidence (or a scoped caller's stripped row): not claimed quarantined");
  assert.equal(outcomeOf(ROWS[1]).label, "blocked 403");
  assert.equal(outcomeOf(ROWS[3]).sub, "would block");
  assert.equal(outcomeOf(ROWS[4]).sub, "*_Hunting.UNOFFICIAL", "an ignored inline hit never reads as blocked");
  assert.equal(outcomeOf({ payload: {} }).key, "notified", "a row without mode is the async path");
  assert.match(modeText(ROWS[1]), /^inline \(blocked/);
  assert.match(modeText(ROWS[0]), /^async/);
  assert.match(modeText(ROWS[4]), /log-only/);
});

test("what the WAF did with the same request", () => {
  const w = (payload) => wafText({ payload });
  assert.equal(w({}), "not reported", "an older edge: never read as passed");
  assert.equal(w({ waf: "bogus" }), "not reported");
  assert.equal(w({ waf: "none" }), "not stopped: no rule matched");
  assert.match(w({ waf: "partial" }), /^not stopped: no active rule matched .*excludes/);
  assert.equal(w({ waf: "logonly", waf_rule_id: "402", waf_reason: "WAF_X:Y" }), "not stopped: only logged (rule 402, WAF_X:Y)");
  assert.match(w({ waf: "challenge_v2", waf_rule_id: "401" }), /^challenged: .*\(rule 401\)$/);
  assert.match(w({ waf: "off" }), /^not checked/);
});

test("labels", () => {
  assert.equal(geoLabel(ROWS[0]), "VN · AS45899 VNPT");
  assert.equal(geoLabel(ROWS[1]), "VN · AS45899");
  assert.equal(geoLabel(ROWS[3]), "");
  assert.equal(requestLine(ROWS[0]), "POST /wp-admin/update.php?action=upload-plugin");
  assert.equal(requestLine(ROWS[1]), "");
  assert.equal(fmtWhen(NOW - 1.5 * H), "Dec 02 14:30");
  assert.equal(relTime(NOW - 2 * H, NOW), "2 h ago");
  assert.equal(relTime(NOW - 30 * H, NOW), "yesterday");
  assert.equal(relTime(NOW - 4 * 24 * H, NOW), "4 d ago");
  assert.equal(fmtInt(12486), "12 486");
});

test("filters: ignored hidden by default, contains matches, outcome", () => {
  assert.equal(filterRows(ROWS).length, 4);
  assert.equal(filterRows(ROWS, { showIgnored: true }).length, 5);
  assert.equal(filterRows(ROWS, { outcome: "ignored" }).length, 1, "asking for ignored shows them");
  assert.deepEqual(filterRows(ROWS, { outcome: "blocked" }).map((r) => r.id), [4]);
  assert.deepEqual(filterRows(ROWS, { host: "SHOP" }).map((r) => r.id), [5, 4]);
  assert.deepEqual(filterRows(ROWS, { ip: "216.128" }).map((r) => r.id), [3]);
  assert.deepEqual(filterRows(ROWS, { sig: "webshell", outcome: "notified" }).map((r) => r.id), [5]);
});

test("aggregates by vhost, ip, signature", () => {
  const byHost = aggregate(ROWS, "host");
  assert.equal(byHost[0].key, "shop.example.gr");
  assert.equal(byHost[0].hits, 2);
  assert.equal(byHost[0].lastTs, NOW - 1.5 * H);
  const byIP = aggregate(ROWS, "ip");
  assert.deepEqual([byIP[0].key, byIP[0].hits, byIP[0].vhosts, byIP[0].geo], ["103.130.18.141", 2, 1, "VN · AS45899 VNPT"]);
  const bySig = aggregate(ROWS, "sig");
  assert.equal(bySig.length, 4);
  const ign = bySig.find((s) => s.key.startsWith("YARA"));
  assert.equal(ign.ignoredHits, ign.hits);
  assert.deepEqual(sameIP(ROWS, "103.130.18.141"), { hits: 2, vhosts: 1 });
  assert.deepEqual(sameIP(ROWS, ""), { hits: 0, vhosts: 0 });
});

const DAILY = [
  { day: "2026-11-24", totals: { scanned: 999 } }, // before a 7-day window
  { day: "2026-11-30", totals: { scanned: 1755 } },
  { day: "2026-12-02", totals: { scanned: 1803 } },
];

test("summary tiles", () => {
  const s = summarize(ROWS, DAILY, windowStart("7d", NOW), NOW);
  assert.equal(s.infections, 4);
  assert.equal(s.ignored, 1);
  assert.equal(s.vhosts, 3);
  assert.equal(s.blocked, 1);
  assert.equal(s.dryrun, 1);
  assert.equal(s.ips, 3, "ignored row's IP not counted");
  assert.deepEqual(s.topIP, { ip: "103.130.18.141", hits: 2 });
  assert.deepEqual(s.scanned, { total: 3558, days: 3 }, "Nov 30 .. Dec 02: the uncounted Dec 01 is a 0, not skipped");
  assert.deepEqual(sumScanned(DAILY, "2026-11-30", "2026-12-04"), { total: 3558, days: 5 }, "quiet days up to today count");
  assert.equal(summarize([], [], NOW).scanned, null, "no counter days: unknown, not zero");
  assert.equal(sumScanned(DAILY, "").total, 4557);
});

test("per-day series: a bar only where counted, infections from history", () => {
  const days = perDay(ROWS, DAILY, windowStart("7d", NOW), NOW);
  assert.equal(days.length, 8);
  assert.equal(days[0].day, "2026-11-25");
  assert.equal(days.at(-1).label, "Dec 02");
  const by = Object.fromEntries(days.map((d) => [d.day, d]));
  assert.equal(by["2026-11-29"].scanned, null);
  assert.equal(by["2026-11-30"].scanned, 1755);
  assert.equal(by["2026-12-02"].infections, 2);
  assert.equal(by["2026-12-01"].infections, 1);
  assert.equal(by["2026-11-29"].infections, 1, "dry-run counts as an infection");
  assert.equal(by["2026-11-28"].infections, 0, "the ignored hit is not an infection");
  assert.equal(utcDay(NOW), "2026-12-02");
});

test("csv: quoting and formula injection", () => {
  assert.equal(csvCell("plain"), "plain");
  assert.equal(csvCell(null), "");
  assert.equal(csvCell(42), "42");
  assert.equal(csvCell('a,"b"'), '"a,""b"""');
  assert.equal(csvCell("line1\nline2"), '"line1\nline2"');
  assert.equal(csvCell("=HYPERLINK(\"http://x\")"), "\"'=HYPERLINK(\"\"http://x\"\")\"");
  for (const lead of ["+", "-", "@", "\t", "\r"]) {
    assert.ok(csvCell(lead + "1").replace(/^"/, "").startsWith("'"), `leading ${JSON.stringify(lead)} defused`);
  }
  const csv = buildCSV([ROWS[0], { ...ROWS[2], payload: { ...ROWS[2].payload, filename: "=cmd|' /C calc'!A0" } }]);
  const lines = csv.trimEnd().split("\r\n");
  assert.equal(lines.length, 3);
  assert.equal(lines[0], "time_utc,vhost,endpoint,source_ip,country,asn,asn_name,file,signature,outcome,mode,ignored_by,waf");
  assert.ok(lines[1].startsWith("2026-12-02T14:30:00.000Z,shop.example.gr,/wp-admin/update.php?action=upload-plugin,103.130.18.141,VN,AS45899,VNPT,a.zip,"));
  assert.ok(lines[2].includes(",'=cmd|' /C calc'!A0,"));
  assert.ok(!csv.includes("/var/lib/cfm"), "no evidence column unless asked");
  const admin = buildCSV([ROWS[0]], { includeEvidence: true });
  assert.ok(admin.split("\r\n")[0].endsWith(",evidence"));
  assert.ok(admin.includes("/var/lib/cfm/scanner/infected/u.1"));
});
