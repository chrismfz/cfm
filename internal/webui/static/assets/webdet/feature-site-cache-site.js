// Site Cache page, one site: its numbers (site-cache-site-model.js words them). Every button is one of
// feature-site-cache.js or feature-site-cache-overview.js.

import { canonHost, hostError, policyHost, windowText } from "./site-cache-model.js";
import { CHART_OF, chartView, countText, pctText, siteActions, siteReport } from "./site-cache-site-model.js";

export const siteCacheSiteMixin = {
  data() {
    return {
      scSite: "", // the site the card shows, "" for none
      scSiteHours: 24,
      scSiteWindow: 24, // of the numbers on the card: another one may be on its way
      scSiteHistory: null,
      scSiteGain: null,
      scSiteError: "",
      scSiteHistoryFailed: false,
      scSiteSeq: 0,
      scSiteChart: "people",
      scSiteChartOf: CHART_OF,
      scSiteAt: 0, // the bar under the pointer
    };
  },

  computed: {
    scReport() {
      if (!this.scSite) return null;
      // Without the numbers the settings are still there: whose they are is then looked up in the list.
      // So too when they fail later: the policy that came with the last ones may have changed.
      const history = this.scSiteHistoryFailed && this.scLoaded ? { ...this.scSiteHistory, policy: policyHost(this.scSite, this.scEntries, this.scUnloadable) } : this.scSiteHistory;
      return history && siteReport(this.scSite, { history, gain: this.scSiteGain, entries: this.scEntries, unloadable: this.scUnloadable, switches: this.scSwitches, scoped: this.isScoped });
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
      if (h !== this.scSite) Object.assign(this, { scSite: h, scSiteHistory: null, scSiteHistoryFailed: false, scSiteGain: null, scSiteAt: 0 });
      Object.assign(this, { scTool: "", scSiteError: "", actionMsg: "" });
      this.scURL();
      try { window.scrollTo({ top: 0, behavior: "smooth" }); } catch (e) { /* non-fatal */ }
      return this.refreshSCSite();
    },
    closeSCSite() {
      this.scSiteSeq += 1; // an answer on its way is nobody's
      Object.assign(this, { scSite: "", scSiteHistory: null, scSiteGain: null, scSiteError: "", actionMsg: "" });
      this.scURL();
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
        Object.assign(this, { scSiteHistory: history, scSiteHistoryFailed: false });
        if (!err) this.scSiteGain = gain || null;
        this.scSiteWindow = Number((history && history.hours) || hours);
        this.scSiteError = err ? `Could not load what it could gain: ${this.formatApiError(err)}` : "";
      } catch (err) {
        if (seq !== this.scSiteSeq) return;
        this.scSiteHistoryFailed = true;
        this.scSiteError = `Could not load the numbers of ${host}: ${this.formatApiError(err)}`;
      }
    },

    // ── Its buttons ──────────────────────────────────────────────────────
    // Its settings in full: the editor is always that of the open site (feature-site-cache-overview.js scEditorKey).
    async openSCEditor(host) {
      this.scAdvanced = true;
      await this.openSCSite(host);
      await this.$nextTick();
      const el = document.getElementById("sc-advanced");
      if (!el) return;
      el.scrollIntoView({ block: "start" });
      el.querySelector("summary").focus({ preventScroll: true });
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

};
