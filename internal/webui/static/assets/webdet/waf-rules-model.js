// The WAF's rules in words (GET v1/waf/rules): which rule a number is, and what it looks
// for. The names are the daemon's own; the descriptions come from configs/cfm-waf.rules and
// only an operator gets them, so a line without one is the name alone. A number that the
// list does not have stays a number: never a guess.

import { SITE_MODES } from "./excludes-model.js";

const list = (v) => (Array.isArray(v) ? v : []);
const str = (v) => (v === undefined || v === null ? "" : String(v));

// rulesByID: the answer as a lookup by number.
export function rulesByID(payload) {
  const out = {};
  for (const r of list(payload && payload.rules)) {
    const id = Number(r && r.id);
    if (Number.isInteger(id) && id > 0) out[id] = r;
  }
  return out;
}

// ruleName: "rule_cve_ppom_file_path" is "CVE ppom file path", "rule_ssrf" is "ssrf".
export function ruleName(rule) {
  const n = str(rule && rule.name).replace(/^rule_/, "").replace(/_/g, " ").trim();
  return n.replace(/^cve /, "CVE ");
}

// ruleLine: "ssrf: A protocol or an address …", the name alone, or "" for a number nobody knows.
export function ruleLine(byID, id) {
  const r = (byID || {})[Number(id)];
  if (!r) return "";
  const what = str(r.description);
  return what ? `${ruleName(r)}: ${what}` : ruleName(r);
}

// ruleLines: the rules among ids, the first of them in words and how many are left. An
// entry for a whole group names numbers that no rule has: they are not counted.
export function ruleLines(byID, ids, most) {
  const known = list(ids).map(Number).filter((id) => ruleLine(byID, id));
  return { lines: known.slice(0, most).map((id) => ({ id, text: ruleLine(byID, id) })), more: Math.max(0, known.length - most) };
}

// ruleDoes: what a rule does as shipped, in the page's words.
export function ruleDoes(rule) {
  const mode = str(rule && rule.default_mode);
  if (mode === "disabled") return "off";
  const m = SITE_MODES.find((x) => x.key && x.key === mode);
  return m ? m.does : mode;
}

// rulesIn reads the form's rules field ("402, 431-436, 7xx") as the daemon does (parseRuleIDs:
// a range or a group is of 100 to 999): the rules that are there, and the parts that name none.
export function rulesIn(byID, field) {
  const known = [], unknown = [];
  for (const part of str(field).split(",").map((p) => p.trim()).filter(Boolean)) {
    const one = part.match(/^\d+$/), range = part.match(/^(\d+)\s*-\s*(\d+)$/), group = part.match(/^([1-9])xx$/i);
    let from = 1, to = 0;
    if (one) from = to = Number(part);
    if (range) { from = Math.min(range[1], range[2]); to = Math.min(999, Math.max(range[1], range[2])); }
    if (group) { from = group[1] * 100; to = from + 99; }
    const ids = Object.keys(byID || {}).map(Number).filter((id) => id >= from && id <= to);
    if (!ids.length) unknown.push(part);
    known.push(...ids);
  }
  return { known: [...new Set(known)].sort((a, b) => a - b), unknown };
}

// findRules: the list, narrowed to those that have every word; a number is
// a rule's (its first digits do) or a whole number of the text.
export function findRules(byID, query) {
  const rows = Object.values(byID || {}).sort((a, b) => a.id - b.id);
  const words = str(query).toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return rows;
  return rows.filter((r) => {
    const text = `${r.id} ${str(r.name)} ${ruleName(r)} ${str(r.reason_family)} ${str(r.description)} ${str(r.default_mode)} ${ruleDoes(r)}`.toLowerCase();
    return words.every((w) => (/^\d+$/.test(w) ? str(r.id).startsWith(w) || new RegExp(`\\b${w}\\b`).test(text) : text.includes(w)));
  });
}

// exceptionsOf: how many of the WAF entries name each rule.
export function exceptionsOf(entries) {
  const n = {};
  for (const e of list(entries)) for (const id of new Set(list(e && e.rule_ids).map(Number))) n[id] = (n[id] || 0) + 1;
  return n;
}
