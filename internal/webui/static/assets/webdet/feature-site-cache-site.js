// Site Cache page, one site: find it by any part of its name and see only it (site-cache-site-model.js words the card).
// It reads; every button is one of feature-site-cache.js, whose lists stay as they are below.

import { canonHost, hostError, windowText } from "./site-cache-model.js";
import { CHART_OF, chartView, countText, knownSites, pickSites, pctText, siteActions, siteReport } from "./site-cache-site-model.js";

export const siteCacheSiteMixin = {
  data() {
    return {
      scSite: "", // the site the card shows, "" for none
      scSiteTyped: "",
      scSiteOpen: false, // the list of names under the field
      scSiteIndex: 0,
      scSiteHours: 24,
      scSiteWindow: 24, // of the numbers on the card: another one may be on its way
      scSiteHistory: null,
      scSiteGain: null,
      scSiteError: "",
      scSiteSeq: 0,
      scSiteChart: "people",
      scSiteChartOf: CHART_OF,
      scSiteAt: 0, // the bar under the pointer
    };
  },

  computed: {
    scSiteNames() {
      return knownSites({ entries: this.scEntries, history: this.scHistory, gain: this.scGain, vhosts: this.knownVhosts, inScope: (h) => this.scInScope(h) });
    },
    scSitePicks() { return pickSites(this.scSiteTyped, this.scSiteNames); },
    // One press away: the sites with the page cache on or on trial, the most asked for first.
    scSiteShort() {
      const pages = new Map((this.scAdvice || []).map((a) => [a.host, Number(a.pages || 0)]));
      return this.scSiteNames.filter((s) => s.kind === "on" || s.kind === "trial")
        .sort((a, b) => (pages.get(b.host) || 0) - (pages.get(a.host) || 0) || a.host.localeCompare(b.host)).slice(0, 12);
    },
    scReport() {
      if (!this.scSite || !this.scSiteHistory) return null;
      return siteReport(this.scSite, { history: this.scSiteHistory, gain: this.scSiteGain, entries: this.scEntries, unloadable: this.scUnloadable, switches: this.scSwitches, scoped: this.isScoped });
    },
    scReportCan() { return this.scReport ? siteActions(this.scReport, { inScope: this.scInScope(this.scReport.policy || this.scSite) }) : {}; },
    scSiteBars() {
      const row = ((this.scSiteHistory && this.scSiteHistory.rows) || [])[0];
      return row && row.points ? chartView(row.points, this.scSiteChart, this.scSiteWindow) : null;
    },
    scSiteBar() { return this.scSiteBars && this.scSiteBars.bars.find((b) => b.at === this.scSiteAt) || null; },
    scSiteWindowText() { return windowText(this.scSiteWindow); },
  },

  methods: {
    scCount: countText,
    scPctText: pctText,
    openSCSite(host) {
      const h = canonHost(host);
      const bad = hostError(h) || (h.includes(".") ? "" : "no site known here has this in its name");
      if (bad) {
        this.scSiteError = `${host}: ${bad}.`;
        return undefined;
      }
      if (h !== this.scSite) Object.assign(this, { scSite: h, scSiteHistory: null, scSiteGain: null, scSiteAt: 0 });
      Object.assign(this, { scSiteTyped: h, scSiteOpen: false, scSiteError: "" });
      this.scSiteURL(h);
      try { window.scrollTo({ top: 0, behavior: "smooth" }); } catch (e) { /* non-fatal */ }
      return this.refreshSCSite();
    },
    closeSCSite() {
      this.scSiteSeq += 1; // an answer on its way is nobody's
      Object.assign(this, { scSite: "", scSiteTyped: "", scSiteOpen: false, scSiteHistory: null, scSiteGain: null, scSiteError: "" });
      this.scSiteURL("");
    },
    // ?site= : the card can be reloaded, and its link sent to somebody.
    scSiteURL(host) {
      try {
        const u = new URL(window.location.href);
        for (const k of ["site", "vhost", "host"]) u.searchParams.delete(k);
        if (host) u.searchParams.set("site", host);
        window.history.replaceState(null, "", u);
      } catch (e) { /* non-fatal */ }
    },
    async refreshSCSite() {
      const host = this.scSite;
      if (!host) return;
      const seq = ++this.scSiteSeq;
      const hours = this.scSiteHours;
      const q = `host=${encodeURIComponent(host)}`;
      const gainP = host.startsWith("*.") ? Promise.resolve(null) : this.fetchJSON(`v1/site-cache/candidates?${q}`).then((p) => [p], (err) => [null, err]);
      try {
        const history = await this.fetchJSON(`v1/site-cache/history?${q}&hours=${hours}`);
        let [gain, err] = (await gainP) || [];
        if (err && err.status === 400) [gain, err] = [{ no_site: true, rows: [] }, null]; // a panel's name, an address
        if (seq !== this.scSiteSeq) return;
        this.scSiteHistory = history;
        if (!err) this.scSiteGain = gain || null;
        this.scSiteWindow = Number((history && history.hours) || hours);
        this.scSiteError = err ? `Could not load what it could gain: ${this.formatApiError(err)}` : "";
      } catch (err) {
        if (seq !== this.scSiteSeq) return;
        this.scSiteError = `Could not load the numbers of ${host}: ${this.formatApiError(err)}`;
      }
    },

    // ── The field ────────────────────────────────────────────────────────
    scSiteFocus() {
      if (this.scSiteTyped === this.scSite) this.scSiteTyped = ""; // the whole list, not the one site that is open
      this.scSiteIndex = 0;
      this.scSiteOpen = true;
    },
    scSiteInput() {
      if (!this.scSite) this.scSiteError = "";
      this.scSiteIndex = 0;
      this.scSiteOpen = true;
    },
    scSiteBlur() {
      this.scSiteOpen = false;
      if (!this.scSiteTyped) this.scSiteTyped = this.scSite;
    },
    scSiteMove(step) {
      const n = this.scSitePicks.length;
      this.scSiteOpen = true;
      if (n) this.scSiteIndex = (this.scSiteIndex + step + n) % n;
    },
    // Enter: the highlighted one, else the name as typed: a small or new site is on no list.
    scSiteEnter() {
      const pick = this.scSitePicks[this.scSiteIndex];
      const typed = canonHost(this.scSiteTyped);
      if (!pick && !typed) return undefined;
      const whole = this.scSiteIndex === 0 && pick && pick.host !== typed.replace(/^www\./, "") && typed.includes(".") && !hostError(typed) && /\.[a-z]{2,}$/.test(typed);
      return this.openSCSite(pick && !whole ? pick.host : this.scSiteTyped);
    },

    // ── Its buttons ──────────────────────────────────────────────────────
    scSiteEditor() {
      this.$nextTick(() => {
        const el = document.getElementById("sc-editor");
        if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    },
    editSCSite() {
      const row = this.scRows.find((r) => r.host === this.scReport.policy);
      if (row) this.editSC(row, { scroll: false });
      this.scSiteEditor();
    },
    newSCSite() {
      this.resetSCForm();
      this.scMode = "editor";
      this.scForm.host = this.scSite;
      this.scCheckHost = this.scSite;
      this.scSiteEditor();
    },
    checkSCSite() {
      this.scCheckHost = this.scSite;
      this.scMode = "editor";
      this.scSiteEditor();
    },
    // A cause's button, by the daemon's step; the policy is the one the numbers are of.
    ignoreSCCause(c) {
      const host = this.scReport.policy;
      if (c.step === "viewed") return this.ignoreSCViewed(host);
      return this.ignoreSCCookie(c.list ? { host, ignore: c.list, unknown: true } : { host, ignore: c.ignore });
    },
    longerSCSite() {
      const s = this.scReport.step;
      return this.longerSC({ host: s.host, set: s.set, updated: s.updated });
    },
  },

  mounted() {
    try {
      const q = new URLSearchParams(window.location.search);
      const h = canonHost(q.get("site") || q.get("vhost") || q.get("host") || "");
      if (h && !hostError(h)) Object.assign(this, { scSite: h, scSiteTyped: h });
    } catch (e) { /* non-fatal */ }
  },
};
