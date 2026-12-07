// Challenge state + actions: the per-vhost manual/auto challenge status map,
// TTL picker state, and every Challenge/Unchallenge button handler. Defined
// once here — previously duplicated across page copies.

import { tierTitle } from "./challenge-tier.js";
import { lockdownLabel } from "./challenge-lockdown.js";

export const challengeMixin = {
  data() {
    return {
      activeChallengeVhosts: [],
      // TTL applied by the Challenge / Manual challenge buttons
      // (v1/challenge/vhost/add; server default is 30m).
      challengeTTL: "30m",
      challengeTTLChoices: [
        { value: "30m", label: "30m" },
        { value: "1h", label: "1h" },
        { value: "2h", label: "2h" },
        { value: "6h", label: "6h" },
        { value: "24h", label: "24h" },
      ],
    };
  },

  computed: {
    challengeTTLLabel() {
      const c = this.challengeTTLChoices.find((x) => x.value === this.challengeTTL);
      return c ? c.label : this.challengeTTL;
    },
    activeChallengeByHost() {
      const byHost = {};
      const rows = Array.isArray(this.activeChallengeVhosts) ? this.activeChallengeVhosts : [];
      for (const row of rows) {
        const host = row?.host;
        if (!host) continue;
        const mode = String(row.mode || "").toLowerCase();
        byHost[host] = {
          manual_active: mode === "manual" || mode === "manual+auto",
          auto_active: mode === "auto" || mode === "manual+auto",
          mode,
          state: String(row.state || ""),
          // The host's EFFECTIVE ChallengeV2 tier ("v2" or "") and what
          // decided it (a manual arm / CHALLENGE_V2_AUTO_VHOST), decorated by
          // the daemon from the verify gate's own resolver; shown in the
          // mode pill.
          rung: String(row.rung || ""),
          rung_source: String(row.rung_source || ""),
          rung_trigger: String(row.rung_trigger || ""),
          lockdown_until: row.lockdown_until || null,
        };
      }
      return byHost;
    },
  },

  methods: {
    challengeState(host) {
      const s = this.activeChallengeByHost[host] || {};
      return Boolean(s.manual_active || s.auto_active);
    },
    challengeModeLabel(host) {
      const s = this.activeChallengeByHost[host] || {};
      const tier = s.rung === "v2" ? " · v2" : "";
      const lock = lockdownLabel(s) ? " · LOCKDOWN" : "";
      if (s.manual_active && s.auto_active) return "manual+auto" + tier + lock;
      if (s.manual_active) return "manual" + tier + lock;
      if (s.auto_active) return "auto" + tier;
      return "";
    },
    challengeModeTitle(host) {
      return tierTitle(this.activeChallengeByHost[host] || {});
    },
    // Under-Attack Mode (I1b): true when the vhost has been escalated above
    // CHALLENGED (the challenge is being defeated, or an operator forced it).
    // Like the `challenged` pill this reads activeChallengeByHost, which on the
    // admin path is store-driven (v1/challenge/vhosts, effectively-active only);
    // a vhost force-escalated with no challenge row therefore badges via the
    // controls knob and the scoped per-host path, but not this admin card — the
    // same store-driven limitation the backend documents for the vhost list.
    underAttackState(host) {
      const s = this.activeChallengeByHost[host] || {};
      return s.state === "under_attack";
    },
    async fetchScopedActiveChallengeVhosts() {
      if (!this.hasScopedVhosts) return [];
      const checks = this.allowedVhosts.map(async (host) => {
        const status = await this.fetchJSONSafe(`v1/challenge/vhost/status?host=${encodeURIComponent(host)}`, null);
        if (!status || typeof status !== "object") return null;
        const manualActive = Boolean(status.manual_active);
        const autoActive = Boolean(status.auto_active);
        const underAttack = String(status.state || "") === "under_attack";
        // Keep an under-attack row even when no challenge is active (an operator
        // may have forced it) so the badge still shows for scoped tenants.
        if (!manualActive && !autoActive && !underAttack) return null;
        let mode = "";
        if (manualActive && autoActive) mode = "manual+auto";
        else if (manualActive) mode = "manual";
        else if (autoActive) mode = "auto";
        return {
          host: String(status.host || host),
          mode,
          manual_active: manualActive,
          auto_active: autoActive,
          state: String(status.state || ""),
          // the resolved tier rides the scoped status too
          rung: String(status.rung || ""),
          rung_source: String(status.rung_source || ""),
          rung_trigger: String(status.rung_trigger || ""),
          reason: status.reason,
          expires_at: status.expires_at,
          lockdown_until: status.lockdown_until || null,
          auto_since: status.auto_since,
          solver_farm: Boolean(status.solver_farm),
          shadow_outliers: Number(status.shadow_outliers) || 0,
          query_cardinality: Number(status.query_cardinality) || 0,
          cost_pressure: Number(status.cost_pressure) || 0,
          dc_fraction: Number(status.dc_fraction) || 0,
        };
      });
      const rows = await Promise.all(checks);
      return rows.filter(Boolean);
    },
    // Refresh the active-challenge list (scoped tokens poll per-vhost status).
    async refreshChallengeVhosts() {
      const rows = this.isScoped
        ? await this.fetchScopedActiveChallengeVhosts()
        : await this.fetchJSONSafe("v1/challenge/vhosts?status=active&mode=all&limit=500", []);
      this.activeChallengeVhosts = this.extractRows(rows, "rows");
      return this.activeChallengeVhosts;
    },
    // Every manual arm is ChallengeV2: the body names no tier.
    async toggleChallenge(host) {
      if (!host) return;
      try {
        if (this.challengeState(host)) {
          await this.postJSON("v1/challenge/vhost/remove", { host });
          this.actionMsg = `Challenge removed for ${host}`;
        } else {
          const res = await this.postJSON("v1/challenge/vhost/add", { host, ttl: this.challengeTTL, reason: "cfm-admin-ui" });
          this.actionMsg = `Challenge enabled for ${host} (${this.challengeTTLLabel})` +
            (res?.rung_note ? ` — ${res.rung_note}` : "");
        }
        await this.refreshChallengeVhosts();
      } catch (err) {
        this.actionMsg = `Challenge action failed for ${host}: ${err}`;
        console.error("[cfm-admin] challenge action failed", err);
      }
    },
    async manualChallenge(host) {
      if (!host) return;
      try {
        const res = await this.postJSON("v1/challenge/vhost/add", { host, ttl: this.challengeTTL, reason: "cfm-admin-ui-manual" });
        this.actionMsg = `Manual challenge enabled for ${host} (${this.challengeTTLLabel})` +
          (res?.rung_note ? ` — ${res.rung_note}` : "");
        await this.refreshChallengeVhosts();
      } catch (err) {
        this.actionMsg = `Manual challenge failed for ${host}: ${err}`;
        console.error("[cfm-admin] manual challenge failed", err);
      }
    },
    async manualUnchallenge(host) {
      if (!host) return;
      try {
        await this.postJSON("v1/challenge/vhost/remove", { host });
        this.actionMsg = `Manual challenge removed for ${host}`;
        await this.refreshChallengeVhosts();
      } catch (err) {
        this.actionMsg = `Manual unchallenge failed for ${host}: ${err}`;
        console.error("[cfm-admin] manual unchallenge failed", err);
      }
    },
    async challengeIPTopHost(ip) {
      if (!ip) return;
      try {
        const details = await this.fetchJSON(`v1/webdet/ip-drilldown?ip=${encodeURIComponent(ip)}`);
        const topHost = Array.isArray(details?.hosts) ? details.hosts[0]?.key : "";
        if (!topHost) {
          this.actionMsg = `No host found for IP ${ip} to challenge`;
          return;
        }
        await this.manualChallenge(topHost);
        this.actionMsg = `Manual challenge enabled for top host ${topHost} (IP ${ip}, ${this.challengeTTLLabel})`;
      } catch (err) {
        this.actionMsg = `Challenge failed for IP ${ip}: ${err}`;
        console.error("[cfm-admin] challenge from IP failed", err);
      }
    },
  },
};
