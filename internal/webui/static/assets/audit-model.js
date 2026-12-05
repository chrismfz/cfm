// /cfm-admin/assets/audit-model.js
//
// Pure model for the Audit page (assets/audit.js): the persistence audit of
// this node (docs/persistence-audit.md), from one admin-only report:
//
//   GET /api/v1/audit/persistence?changes=&account=
//       every account's authorized_keys keys, every crontab line, and the
//       change log (newest first), with the scan's own state.
//
// The daemon decides what is a change and what is flagged; this model only
// words it and filters what is shown. A flag is a reason to look, never a
// verdict, and nothing here changes a key or a cron line. Tested in
// audit-model.test.js.

export const TABS = [
  { key: "changes", label: "Changes" },
  { key: "keys", label: "SSH keys" },
  { key: "cron", label: "Crontabs" },
];

export function pickTab(requested) {
  const want = String(requested || "").toLowerCase();
  return (TABS.find((t) => t.key === want) || TABS[0]).key;
}

// How many changes the page asks for: the daemon's default first, then more
// on demand, up to the most it serves (auditChangesMax).
export const CHANGE_LIMITS = [200, 1000, 5000];

export function pickLimit(v) {
  const n = parseInt(v, 10);
  return CHANGE_LIMITS.includes(n) ? n : CHANGE_LIMITS[0];
}

export function nextLimit(limit) {
  return CHANGE_LIMITS.find((n) => n > limit) || 0;
}

// The account box: the name as passwd has it, or nothing. Anything else is
// not sent (the daemon would only answer with an empty report).
export function cleanAccount(v) {
  const s = String(v == null ? "" : v).trim();
  return /^[A-Za-z0-9._@-]{1,64}$/.test(s) ? s : "";
}

export function reportPath(limit, account) {
  const q = new URLSearchParams();
  q.set("changes", String(pickLimit(limit)));
  const a = cleanAccount(account);
  if (a) q.set("account", a);
  return "/v1/audit/persistence?" + q.toString();
}

export function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

export function fmtNum(v) {
  return num(v).toLocaleString("en-US");
}

function arr(v) {
  return Array.isArray(v) ? v : [];
}

export function fmtAge(secs) {
  const n = num(secs);
  if (n < 60) return Math.max(0, Math.round(n)) + "s";
  if (n < 3600) return Math.round(n / 60) + "m";
  if (n < 86400) return (n / 3600).toFixed(1) + "h";
  return (n / 86400).toFixed(1) + "d";
}

// A time the daemon wrote (RFC 3339), in the viewer's own clock; "" for none
// (Go's zero time included).
export function fmtWhen(iso) {
  if (!iso || typeof iso !== "string" || iso.startsWith("0001-")) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

// The flags the daemon writes (persistaudit: keys.go fileFlags /
// parseKeyLine, cron.go cronFlags). An unknown flag is shown as it is, as
// "warn": a new daemon may write one this page does not know yet.
export const FLAGS = {
  known_bad_comment: { level: "danger", hint: "the comment of a known botnet key (mdrfckr, the Outlaw / Dota botnet)" },
  suspicious: { level: "danger", hint: "one of the shapes internal/cronrisk calls suspicious: fetch-and-run, base64 decode, a reverse shell, an interpreter one-liner, eval, nohup, or something run from /tmp, /var/tmp or /dev/shm" },
  shared: { level: "info", hint: "the same key is in the authorized_keys of 3 or more accounts on this node: one key planted across accounts, or an administrator's own" },
  forced_command: { level: "info", hint: "a command= option: the key runs only that command" },
  unparsable: { level: "warn", hint: "not a line sshd reads as a key; kept by its text" },
  reboot: { level: "warn", hint: "runs at every boot (@reboot)" },
  group_or_world_writable: { level: "warn", hint: "another account can write this file" },
  owner_mismatch: { level: "warn", hint: "owned by neither the account nor root" },
  symlink: { level: "info", hint: "the path is a symlink (its target is shown). A key file's link inside the account's home, or root's own, is read through, as sshd does; any other is not read (symlink_not_read), nor is a symlinked crontab" },
  symlink_not_read: { level: "warn", hint: "a symlink leaving the account's home: recorded with its target, not read" },
  hardlinked: { level: "warn", hint: "the file has more than one name: it may be another file's content" },
  truncated: { level: "warn", hint: "larger than the read cap: what is past it is not listed (a change there is still reported)" },
};

// Own keys only: a value named like an Object.prototype member
// ("constructor") is an unknown flag, not a function.
function own(table, k) {
  return typeof k === "string" && Object.hasOwn(table, k) ? table[k] : undefined;
}

export function flagInfo(f) {
  return own(FLAGS, f) || { level: "warn", hint: "" };
}

// flagLevel: the worst level among flags ("" for none).
export function flagLevel(flags) {
  const lv = arr(flags).map((f) => flagInfo(f).level);
  if (lv.includes("danger")) return "danger";
  if (lv.includes("warn")) return "warn";
  return lv.length ? "info" : "";
}

function uniq(list) {
  return [...new Set(arr(list).filter((x) => typeof x === "string" && x))];
}

export function shortFP(fp) {
  const s = String(fp || "");
  if (s.startsWith("SHA256:") && s.length > 22) return s.slice(0, 15) + "…" + s.slice(-6);
  return s;
}

const SUBJECTS = {
  ssh_key: "SSH key",
  ssh_file: "Key file",
  cron_entry: "Cron line",
  cron_file: "Crontab",
};

export function subjectLabel(s) {
  return own(SUBJECTS, s) || String(s || "");
}

const ACTIONS = { added: "info", removed: "", modified: "warn" };

export function actionPill(a) {
  return own(ACTIONS, a) ?? "";
}

// changeRow: one change, worded. `what` is the key or the line; `detail` is
// the daemon's own sentence about it.
export function changeRow(c) {
  const ch = c && typeof c === "object" ? c : {};
  let what = "";
  if (ch.subject === "ssh_key") {
    what = [ch.key_type, shortFP(ch.fingerprint), ch.comment].filter(Boolean).join(" ");
  } else if (ch.subject === "cron_entry") {
    what = String(ch.line || "");
  }
  const since = fmtWhen(ch.since), at = fmtWhen(ch.at);
  return {
    at,
    window: since && at ? `after ${since}, no later than ${at}` : at,
    action: String(ch.action || ""),
    actionPill: actionPill(ch.action),
    subject: subjectLabel(ch.subject),
    account: String(ch.account || ""),
    what,
    fingerprint: String(ch.fingerprint || ""),
    options: String(ch.options || ""),
    detail: String(ch.detail || ""),
    path: String(ch.path || ""),
    mtime: fmtWhen(ch.file_mtime),
    flags: uniq(ch.flags),
    level: flagLevel(ch.flags),
  };
}

// matches: the find box, case-blind, over every text a row shows.
function matches(texts, q) {
  const needle = String(q || "").trim().toLowerCase();
  if (!needle) return true;
  return texts.some((t) => String(t || "").toLowerCase().includes(needle));
}

export function changeRows(changes, { flagged = false, q = "" } = {}) {
  return arr(changes).map(changeRow).filter((r) =>
    (!flagged || r.flags.length > 0) &&
    matches([r.account, r.what, r.fingerprint, r.detail, r.path, r.subject, r.action, r.flags.join(" ")], q));
}

const LEVEL_ORDER = { danger: 0, warn: 1, info: 2, "": 3 };

function byLevelThen(a, b) {
  return (LEVEL_ORDER[a.level] - LEVEL_ORDER[b.level]) ||
    a.account.localeCompare(b.account) || a.path.localeCompare(b.path) || (a.line - b.line);
}

// keyRows: every key, one row each, the worst-flagged first. A file whose
// keys were not read (a symlink out of the home, an error) is one row that
// says so: no keys listed is not "no keys".
export function keyRows(files, { flagged = false, q = "" } = {}) {
  const out = [];
  for (const f of arr(files)) {
    if (!f || typeof f !== "object") continue;
    const accounts = uniq([f.account, ...arr(f.also_accounts)]);
    const base = {
      account: String(f.account || ""), accounts, path: String(f.path || ""), mtime: fmtWhen(f.mtime),
      mode: String(f.mode || ""), symlink: String(f.symlink || ""),
    };
    if (f.unread || f.error) {
      const flags = uniq(f.flags);
      out.push({
        ...base, line: 0, type: "", fingerprint: "", comment: "", options: "", shared: 0, flags,
        level: f.error ? "warn" : flagLevel(flags) || "warn",
        note: f.error ? "could not be read: " + f.error + " (its last-known keys are kept)" : "keys not read" + (f.symlink ? " (links to " + f.symlink + ")" : ""),
      });
      continue;
    }
    for (const k of arr(f.keys)) {
      if (!k || typeof k !== "object") continue;
      const flags = uniq([...arr(k.flags), ...arr(f.flags)]);
      out.push({
        ...base, line: num(k.line), type: String(k.type || ""), fingerprint: String(k.fingerprint || ""),
        comment: String(k.comment || ""), options: String(k.options || ""), shared: num(k.shared_accounts),
        flags, level: flagLevel(flags), note: "",
      });
    }
  }
  return out.filter((r) => (!flagged || r.flags.length > 0 || r.note) &&
    matches([...r.accounts, r.path, r.type, r.fingerprint, r.comment, r.options, r.flags.join(" "), r.note], q))
    .sort(byLevelThen);
}

// cronRows: every crontab line, the worst-flagged first; a crontab that
// could not be read is one row that says so.
export function cronRows(files, { flagged = false, q = "" } = {}) {
  const out = [];
  for (const f of arr(files)) {
    if (!f || typeof f !== "object") continue;
    const base = { account: String(f.account || ""), path: String(f.path || ""), mtime: fmtWhen(f.mtime), mode: String(f.mode || "") };
    const fileFlags = uniq(f.flags);
    if (f.unread || f.error) {
      out.push({
        ...base, line: 0, text: "", flags: fileFlags, level: "warn",
        note: f.error ? "could not be read: " + f.error + " (its last-known lines are kept)" : "not read" + (f.symlink ? " (a symlink to " + f.symlink + ")" : ""),
      });
      continue;
    }
    arr(f.entries).forEach((e, i) => {
      if (!e || typeof e !== "object") return;
      const flags = uniq([...arr(e.flags), ...fileFlags]);
      out.push({ ...base, line: i + 1, text: String(e.line || ""), flags, level: flagLevel(flags), note: "" });
    });
  }
  return out.filter((r) => (!flagged || r.flags.length > 0 || r.note) &&
    matches([r.account, r.path, r.text, r.flags.join(" "), r.note], q))
    .sort(byLevelThen);
}

// tiles: the four numbers on top; each opens its tab.
export function tiles(r) {
  if (!r || typeof r !== "object") return [];
  const s = r.summary || {};
  const base = fmtWhen(r.baseline_at);
  const failed = !!r.last_error;
  return [
    { tab: "changes", label: "Changes", value: fmtNum(s.changes), sub: base ? "since the baseline of " + base : "no baseline yet" },
    { tab: "keys", label: "SSH keys", value: fmtNum(s.keys), sub: `${fmtNum(s.key_files)} files · ${fmtNum(s.flagged_keys)} flagged keys`, warn: num(s.flagged_keys) > 0 },
    { tab: "cron", label: "Cron lines", value: fmtNum(s.cron_entries), sub: `${fmtNum(s.cron_files)} crontabs · ${fmtNum(s.flagged_cron_entries)} flagged lines`, warn: num(s.flagged_cron_entries) > 0 },
    {
      tab: "changes", label: "Last scan",
      value: r.scanned_at ? fmtAge(r.age_seconds) + " ago" : "—",
      sub: failed ? "the last attempt FAILED" : "every " + fmtAge(r.interval_seconds || 180),
      warn: failed || isStale(r),
    },
  ];
}

// isStale: the inventory is older than three scans.
export function isStale(r) {
  const iv = num(r && r.interval_seconds) || 180;
  return !!(r && r.scanned_at) && num(r.age_seconds) > 3 * iv;
}

function listOf(items, max = 5) {
  const xs = uniq(items);
  return xs.slice(0, max).join(", ") + (xs.length > max ? ` and ${xs.length - max} more` : "");
}

// notes: what the operator must know before reading the tables, worst
// first: off, failing, stale, partial (dirs not listed, homes missing,
// sshd's setting not read), then the baseline.
export function notes(r) {
  if (!r || typeof r !== "object") return [];
  const out = [];
  if (!r.enabled) {
    out.push({ level: "warn", text: "The persistence audit is off on this node (PERSIST_AUDIT = 0 in cfm.conf). What is shown is nothing, not \"no keys\"." });
    return out;
  }
  if (!r.scanned_at) {
    out.push(r.last_error
      ? { level: "danger", text: "No scan has succeeded yet: " + r.last_error }
      : { level: "info", text: "The first scan has not finished yet." });
    return out;
  }
  if (r.last_error) out.push({ level: "danger", text: `The last scan failed (${r.last_error}); this is the scan of ${fmtWhen(r.scanned_at)}.` });
  else if (isStale(r)) out.push({ level: "warn", text: `The inventory is ${fmtAge(r.age_seconds)} old, and the audit scans every ${fmtAge(r.interval_seconds)}: the scanner may be stuck.` });
  if (arr(r.unread_dirs).length) out.push({ level: "warn", text: "Not listed at the last scan, so their files keep their last-known content: " + listOf(r.unread_dirs) + "." });
  if (arr(r.missing_homes).length) out.push({ level: "warn", text: "Homes not found at the last scan (an unmounted disk, a deleted account's home), so their files keep their last-known content: " + listOf(r.missing_homes) + "." });
  if (r.authorized_keys_from && !String(r.authorized_keys_from).startsWith("sshd -T")) {
    out.push({ level: "warn", text: "sshd's AuthorizedKeysFile was not read (" + r.authorized_keys_from + "); the scan reads " + listOf(r.authorized_keys_files) + "." });
  }
  const errs = arr(r.errors).filter((e) => !String(e).startsWith("list "));
  if (errs.length) out.push({ level: "warn", text: "Scan notes: " + listOf(errs, 3) });
  if (num(r.summary && r.summary.changes) === 0 && r.baseline_at) {
    out.push({ level: "info", text: `The baseline was taken ${fmtWhen(r.baseline_at)}: everything there then is the starting point, and every change since is listed here.` });
  }
  return out;
}

// changesHeadline: the line above the Changes table.
export function changesHeadline(r, shownCount) {
  if (!r || !r.scanned_at) return "";
  const s = r.summary || {};
  const total = num(s.changes), got = num(s.changes_returned);
  const who = r.account ? ` for ${r.account}` : "";
  let line = `${fmtNum(total)} change${total === 1 ? "" : "s"}${who} since the baseline`;
  if (got < total) line += `; the newest ${fmtNum(got)} are read`;
  if (shownCount !== got) line += `, ${fmtNum(shownCount)} shown`;
  return line + ". A change happened after the scan before it and no later than the scan that saw it; the file's mtime is usually the moment it was written.";
}

export function hasData(src) {
  return !!(src && src.data && typeof src.data === "object");
}
