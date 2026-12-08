// /cfm-admin/assets/webdet/anomaly-model.js
//
// Pure model for the anomaly badge (P6 V0, docs/challenge-arming.md §2.5): it
// words the tells the daemon stamps on a row (anomaly_tells, admin rows only;
// abuse_shadow_anomaly.go) for the pill, its tooltip and the legend. It
// decides NOTHING: which tells fired, and their bars, are the daemon's. The
// wording is plain enough to show a site owner why their site was challenged.
// "Visitors" are the addresses that sent no bot UA: every tell but bots reads
// those only (abuse_shadow_anomaly_browser.go).
//
// Keep TELLS in step with the tells in abuse_shadow_anomaly.go (the test reads
// the Go file and fails on a tell missing here).

export const TELLS = Object.freeze({
  oneshot: {
    kind: "behaviour",
    saw: "most visitors (60 %+ of 50+) opened a single page and loaded no images, CSS or scripts",
    act: "a manual vhost challenge (v2)",
  },
  noasset: {
    kind: "behaviour",
    saw: "most visitors that opened several pages (70 %+ of 20+) loaded no images, CSS or scripts at all",
    act: "a manual vhost challenge (v2)",
  },
  ref_none: {
    kind: "behaviour",
    saw: "almost no page was reached by clicking inside the site (10 % or less of 50+ referred page requests)",
    act: "a manual vhost challenge (v2)",
  },
  ua_top: {
    kind: "concentration",
    saw: "one browser string sent 40 %+ of the visitors' requests",
    act: "a traffic rule on that user agent (challenge)",
  },
  net_top: {
    kind: "concentration",
    saw: "one network (/24) sent 25 %+ of the visitors' requests",
    act: "a traffic rule or a block on that subnet",
  },
  dc_asn: {
    kind: "concentration",
    saw: "one provider sent 50 %+ of the visitors' requests, and 50 %+ came from datacenters, not homes or mobiles",
    act: "an ASN challenge policy (cfm-web; challenge tiers only)",
  },
  cc_spread: {
    kind: "audience",
    saw: "visitors came from 8+ countries, none of them more than half (30+ visitors with a known country)",
    act: "a manual vhost challenge (v2): a spread crowd is not one country",
  },
  bots: {
    kind: "crowd",
    saw: "half or more of the addresses declared themselves bots or crawlers",
    act: "usually nothing: a vhost challenge would mostly hit crawlers",
  },
});

const arr = (v) => (Array.isArray(v) ? v.map(String).filter(Boolean) : []);

// tells returns the row's tells, known ones first in their given order.
export function tells(row) {
  return arr(row && row.anomaly_tells);
}

// isBotsOnly: the row's only reading is "bots" (a crowd of self-declared
// bots). Since 2026-12-05 that is no pill in the tables: self-declared bots
// are handled elsewhere (ignore, throttle, bypass, rules), and the badge is
// for clients that pretend to be people. The vhost page's card still says it.
export function isBotsOnly(row) {
  const t = tells(row);
  return t.length === 1 && t[0] === "bots";
}

// label is the table pill's text: "anomaly: oneshot · cc_spread"; "" (no
// pill) for none and for a bots-only crowd.
export function label(row) {
  const t = tells(row);
  if (!t.length || isBotsOnly(row)) return "";
  return "anomaly: " + t.join(" · ");
}

// pillClass: a bots crowd is information, an anomaly is a warning.
export function pillClass(row) {
  const t = tells(row);
  return t.length === 1 && t[0] === "bots" ? "pill info" : "pill warn";
}

// title is the tooltip: what was seen, tell by tell, and what can be done by
// hand. A tell this file does not know is named as it is.
export function title(row) {
  const t = tells(row);
  if (!t.length) return "";
  const lines = t.map((name) => {
    const d = TELLS[name];
    if (!d) return `• ${name}`;
    return `• ${name} (${d.kind}): ${d.saw}. By hand: ${d.act}.`;
  });
  const head = t.length === 1 && t[0] === "bots"
    ? "This vhost's crowd is mostly self-declared bots right now:"
    : "This vhost's crowd does not look like people browsing right now:";
  return [head, ...lines,
    "Shadow reading (V0 fixed bars, every 5 minutes): nothing is armed by it; the action is yours."].join("\n");
}
