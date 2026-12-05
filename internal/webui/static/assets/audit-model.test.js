import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  TABS, pickTab, pickLimit, nextLimit, cleanAccount, reportPath, changeRow, changeRows, keyRows, cronRows,
  tiles, notes, isStale, changesHeadline, flagLevel, FLAGS, shortFP, fmtWhen,
} from "./audit-model.js";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..");

const report = (over = {}) => ({
  schema_version: "audit.persistence.v1", enabled: true, interval_seconds: 180,
  baseline_at: "2026-12-01T10:00:00Z", scanned_at: "2026-12-05T10:00:00Z", age_seconds: 60,
  authorized_keys_files: [".ssh/authorized_keys"], authorized_keys_from: "sshd -T",
  summary: { key_files: 2, keys: 3, flagged_keys: 1, cron_files: 1, cron_entries: 2, flagged_cron_entries: 1, changes: 2, changes_returned: 2 },
  ssh_files: [], cron_files: [], changes: [], unread_dirs: [], missing_homes: [], errors: [],
  ...over,
});

test("tabs, limits and the account box", () => {
  assert.deepEqual(TABS.map((t) => t.key), ["changes", "keys", "cron"]);
  assert.equal(pickTab("KEYS"), "keys");
  assert.equal(pickTab("nonsense"), "changes");
  assert.equal(pickLimit("1000"), 1000);
  assert.equal(pickLimit("999999"), 200);
  assert.equal(nextLimit(200), 1000);
  assert.equal(nextLimit(5000), 0);
  assert.equal(cleanAccount(" bob "), "bob");
  assert.equal(cleanAccount("bob&x=1"), "");
  assert.equal(cleanAccount("../etc"), "");
  assert.equal(reportPath(1000, "bob"), "/v1/audit/persistence?changes=1000&account=bob");
  assert.equal(reportPath(7, "a b"), "/v1/audit/persistence?changes=200");
});

// The page asks for at most what the daemon serves (auditChangesMax), and
// the flags it names are the ones the daemon writes.
test("the change limits and the flag list follow the daemon", () => {
  const ep = readFileSync(join(repo, "internal/apiserver/audit_persistence_endpoint.go"), "utf8");
  const max = Number(/auditChangesMax\s*=\s*(\d+)/.exec(ep)[1]);
  const def = Number(/auditChangesDefault\s*=\s*(\d+)/.exec(ep)[1]);
  assert.equal(pickLimit(""), def);
  assert.equal(Math.max(...[200, 1000, 5000].map(pickLimit)), max);
  // flags.go's flagLevels is the daemon's one list (its own test pins it to
  // the flags the scan writes): same names, same weight.
  const flagsGo = readFileSync(join(repo, "internal/persistaudit/flags.go"), "utf8");
  const table = /var flagLevels = map\[string\]string\{([\s\S]*?)\n\}/.exec(flagsGo)[1];
  const level = { levelCritical: "danger", levelWarning: "warn", levelInfo: "info" };
  const daemon = {};
  for (const m of table.matchAll(/"([a-z_]+)":\s*(level\w+),/g)) daemon[m[1]] = level[m[2]];
  assert.ok(Object.keys(daemon).length >= 8, JSON.stringify(daemon));
  for (const [f, lv] of Object.entries(daemon)) {
    assert.ok(f in FLAGS, "the daemon writes the flag " + f + ", the page does not know it");
    assert.equal(FLAGS[f].level, lv, "the page weighs " + f + " differently from flags.go");
  }
  for (const f of Object.keys(FLAGS)) assert.ok(f in daemon, "the page knows " + f + ", the daemon never writes it");
});

test("a change is worded from what the daemon reported", () => {
  const k = changeRow({
    at: "2026-12-05T10:03:00Z", since: "2026-12-05T10:00:00Z", action: "added", subject: "ssh_key",
    account: "bob", path: "/home/bob/.ssh/authorized_keys", file_mtime: "2026-12-05T10:01:12Z",
    fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", key_type: "ssh-ed25519", comment: "x@y",
    flags: ["known_bad_comment", "known_bad_comment"],
  });
  assert.equal(k.subject, "SSH key");
  assert.match(k.what, /^ssh-ed25519 SHA256:abcdefgh…BCDEFG x@y$/);
  assert.match(k.window, /^after .+, no later than .+$/);
  assert.deepEqual(k.flags, ["known_bad_comment"]);
  assert.equal(k.level, "danger");
  assert.ok(k.mtime);
  const c = changeRow({ action: "removed", subject: "cron_entry", line: "* * * * * true", file_mtime: "0001-01-01T00:00:00Z" });
  assert.equal(c.what, "* * * * * true");
  assert.equal(c.mtime, "");
  assert.equal(changeRow(null).what, "");
  assert.equal(shortFP("line:0011"), "line:0011");
});

test("changes filter by flag and by text", () => {
  const ch = [
    { action: "added", subject: "cron_entry", account: "a", line: "curl x|sh", flags: ["suspicious"] },
    { action: "added", subject: "ssh_key", account: "b", comment: "laptop" },
  ];
  assert.equal(changeRows(ch).length, 2);
  assert.deepEqual(changeRows(ch, { flagged: true }).map((r) => r.account), ["a"]);
  assert.deepEqual(changeRows(ch, { q: "LAPTOP" }).map((r) => r.account), ["b"]);
});

test("keys: worst flags first, shared homes listed, an unread file is not 'no keys'", () => {
  const files = [
    { path: "/home/a/.ssh/authorized_keys", account: "a", also_accounts: ["a2"], mode: "0600", keys: [
      { line: 1, type: "ssh-rsa", fingerprint: "SHA256:1", comment: "ok" },
      { line: 2, type: "ssh-ed25519", fingerprint: "SHA256:2", comment: "mdrfckr", flags: ["known_bad_comment"] },
    ] },
    { path: "/home/b/.ssh/authorized_keys", account: "b", unread: true, symlink: "/etc/shadow", flags: ["symlink_not_read"], keys: [] },
    { path: "/home/c/.ssh/authorized_keys", account: "c", error: "EIO", keys: [] },
  ];
  const rows = keyRows(files);
  assert.deepEqual(rows.map((r) => r.account + ":" + r.line), ["a:2", "b:0", "c:0", "a:1"]);
  assert.deepEqual(rows[0].accounts, ["a", "a2"]);
  assert.match(rows[1].note, /not read.*\/etc\/shadow/);
  assert.match(rows[2].note, /could not be read: EIO.*last-known/);
  assert.deepEqual(keyRows(files, { flagged: true }).map((r) => r.account), ["a", "b", "c"]);
  assert.deepEqual(keyRows(files, { q: "a2" }).map((r) => r.line), [2, 1]);
  assert.deepEqual(keyRows([null, { keys: [null] }]), []);
});

test("cron: lines numbered in their file, flagged first, file flags carried", () => {
  const rows = cronRows([{ path: "/var/spool/cron/a", account: "a", flags: ["group_or_world_writable"], entries: [
    { line: "MAILTO=a" }, { line: "@reboot /tmp/x", flags: ["suspicious", "reboot"] },
  ] }]);
  assert.deepEqual(rows.map((r) => r.line), [2, 1]);
  assert.equal(rows[0].level, "danger");
  assert.deepEqual(rows[1].flags, ["group_or_world_writable"]);
});

test("tiles and notes say off, failing, stale and partial before anything else", () => {
  assert.deepEqual(tiles(report()).map((t) => t.tab), ["changes", "keys", "cron", "changes"]);
  assert.equal(tiles(report()).find((t) => t.label === "SSH keys").warn, true);
  assert.match(notes(report({ enabled: false }))[0].text, /off on this node/);
  assert.equal(notes(report({ enabled: false })).length, 1);
  assert.match(notes(report({ scanned_at: null, last_error: "no passwd" }))[0].text, /No scan has succeeded yet: no passwd/);
  const bad = notes(report({ last_error: "boom", missing_homes: ["/home2/x"], unread_dirs: ["/var/spool/cron"], errors: ["list /var/spool/cron: EACCES", "sshd -T: exit 1"] }));
  assert.equal(bad[0].level, "danger");
  assert.ok(bad.some((n) => /\/home2\/x/.test(n.text)));
  assert.ok(bad.some((n) => /\/var\/spool\/cron\./.test(n.text)));
  assert.ok(bad.some((n) => /Scan notes: sshd -T: exit 1/.test(n.text)));
  assert.ok(!bad.some((n) => /EACCES/.test(n.text)), "an unread dir is said once");
  assert.equal(isStale(report({ age_seconds: 600 })), true);
  assert.match(notes(report({ age_seconds: 600 }))[0].text, /may be stuck/);
  assert.match(notes(report({ authorized_keys_from: "default" }))[0].text, /was not read \(default\)/);
  assert.match(notes(report({ summary: { changes: 0 } }))[0].text, /baseline was taken/);
});

test("the change headline says how much is read and shown", () => {
  const r = report({ account: "bob", summary: { changes: 300, changes_returned: 200 } });
  assert.match(changesHeadline(r, 12), /^300 changes for bob since the baseline; the newest 200 are read, 12 shown\./);
  assert.equal(changesHeadline(report({ scanned_at: null }), 0), "");
});

test("levels and times", () => {
  assert.equal(flagLevel([]), "");
  assert.equal(flagLevel(["shared"]), "info");
  assert.equal(flagLevel(["shared", "reboot"]), "warn");
  assert.equal(flagLevel(["new_flag_from_a_newer_daemon"]), "warn");
  assert.equal(fmtWhen("0001-01-01T00:00:00Z"), "");
  assert.equal(fmtWhen("garbage"), "");
});

test("a name like an Object member is an unknown value, not a function", () => {
  assert.equal(flagLevel(["constructor"]), "warn");
  const r = changeRow({ subject: "toString", action: "__proto__" });
  assert.equal(r.subject, "toString");
  assert.equal(r.actionPill, "");
});
