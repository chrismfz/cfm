// Challenge tier helpers shared by the challenge and controls pages.
//
// Every vhost challenge is ChallengeV2 (2026-12-07): a manual arm is always
// at v2, and an automatic challenge is at v2 when its source is in
// CHALLENGE_V2_AUTO_VHOST. There is no v1 tier, no per-vhost tier pin and no
// tier switch any more.
//
// `s` is a vhost challenge status as the daemon reports it — the per-host
// status endpoint (v1/challenge/vhost/status) or a row of v1/challenge/vhosts:
//   { manual_active, auto_active, rung, rung_source, rung_trigger }
// rung / rung_source / rung_trigger come from the SAME resolver the verify
// gate enforces (challengeV2VhostTier, challenge_v2_auto.go):
//   rung         "v2", or "" when no vhost tier applies
//   rung_source  "manual" = a manual arm (v2; "" only on a wildcard host,
//                           which the vhost grain does not match and no
//                           armed automatic source covers: an armed one
//                           reads "auto" there)
//                "auto"   = CHALLENGE_V2_AUTO_VHOST (rung_trigger names the
//                           source: suspicious_vhost, uniqpaths_short,
//                           vhost_config, under_attack)

// TIER_SOURCE_LABELS: the automatic sources (Go: ChallengeV2AutoVhostSources,
// challenge_v2_auto.go — pinned by challenge-tier.test.js) and how the page
// names them.
export const TIER_SOURCE_LABELS = {
  suspicious_vhost: "the traffic scorer",
  uniqpaths_short: "the unique-paths burst detector",
  vhost_config: "the CHALLENGE_VHOST list",
  under_attack: "Under-Attack Mode",
};

export function tierSourceLabel(trigger) {
  return TIER_SOURCE_LABELS[trigger] || "an automatic source";
}

// tierTitle: the hover text explaining the tier and what decided it.
export function tierTitle(s) {
  if (!s || !s.rung_source) return "";
  const v2 = s.rung === "v2";
  if (s.rung_source === "manual") {
    return v2
      ? "v2 — a manual challenge: solves must also pass the passive humanity check"
      : "A manual challenge on a wildcard host: the vhost tier matches exact hosts only (the node's v2-everywhere setting still applies)";
  }
  const src = `${tierSourceLabel(s.rung_trigger)} (${s.rung_trigger || "?"})`;
  return v2
    ? `v2 — automatic: ${src} is in CHALLENGE_V2_AUTO_VHOST; solves must also pass the passive humanity check`
    : `Automatic: ${src} is not in CHALLENGE_V2_AUTO_VHOST (the node's v2-everywhere setting still applies)`;
}
