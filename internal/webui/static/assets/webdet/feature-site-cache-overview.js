// Site Cache page: which of its views is open (the list, one site, a tool), the list, and the switches of one site
// (site-cache-overview-model.js). The daemon checks every write again; the rule of the trial for a scoped caller is its own.

import { canonHost, emptyForm, hostError, isWildcard, longerText, twinHost } from "./site-cache-model.js";
import {
  FRESH, TABS, filesGlance, filesPatch, freshOf, freshPatch, glance, longerButton, overviewCounts, overviewRows, overviewShown, pagesAllowed, timesText,
  trialDone, workText,
} from "./site-cache-overview-model.js";

const ROWS = 50;

// The tools: everything that is not one site's. admin: only the operator's.
export const TOOLS = Object.freeze([
  { key: "policies", name: "All settings" }, { key: "numbers", name: "What it gave" }, { key: "cookies", name: "Cookies in the way" },
  { key: "gain", name: "Trials, and who could gain" }, { key: "hits", name: "Live counts" },
  { key: "recipes", name: "Many sites at once" }, { key: "check", name: "Check one address", admin: true },
  { key: "rules", name: "What is never stored" },
]);

export const siteCacheOverviewMixin = {
  data() {
    return {
      scTool: "",
      scTab: "", // "": the first with something in it
      scFind: "",
      scRowsShown: ROWS,
      scAdvanced: false,
      scTabs: TABS,
      scFresh: FRESH,
    };
  },

  computed: {
    // (an address may name a tool that is not the caller's)
    scToolNow() { return this.scTools.some((t) => t.key === this.scTool) ? this.scTool : ""; },
    scTools() { return TOOLS.filter((t) => !t.admin || this.isAdmin); },
    scOverview() {
      return overviewRows({
        entries: this.scEntries, history: this.scHistoryLoaded ? this.scHistory : null, advice: this.scAdvice, gain: this.scGainLoaded ? this.scGain : null, gainHours: this.scGainHours,
        vhosts: this.isScoped ? [...this.knownVhosts, ...this.allowedVhosts] : this.knownVhosts, unloadable: this.scUnloadable, inScope: (h) => this.scInScope(h), scoped: this.isScoped,
      });
    },
    scOverviewCounts() { return overviewCounts(this.scOverview); },
    // A count that waits for numbers is not told before them.
    scTabCount() {
      const n = this.scOverviewCounts;
      return { look: this.scHistoryLoaded && this.scGainLoaded ? n.look : "", on: this.scLoaded ? n.on : "", worth: this.scGainLoaded ? n.worth : "", all: n.all };
    },
    scTabNow() {
      if (this.isScoped) return "all";
      return this.scTab || ["look", "on"].find((k) => this.scOverviewCounts[k]) || "all";
    },
    scFound() { return overviewShown(this.scOverview, this.scTabNow, this.scFind); },
    scOverviewPage() { return this.scFound.slice(0, this.scRowsShown); },
    // A name typed whole that no list here has: a new or a small site, or *.example.com.
    scFindNew() {
      const h = canonHost(this.scFind);
      return h.includes(".") && !hostError(h) && this.scInScope(h) && !this.scOverview.some((r) => r.host === h) ? h : "";
    },
    scWork() { return workText(this.scHistory); },

    // ── One site ─────────────────────────────────────────────────────────
    // Whose settings the switches are: the policy that decides, the site's own or that of its other name (www.x and x).
    // A wildcard's are not changed from one of its sites.
    scSet() {
      const r = this.scReport;
      if (!r || !this.scLoaded) return null;
      const cover = isWildcard(r.covered) ? r.covered : "";
      const entry = cover ? null : r.entry;
      const host = entry ? entry.host : r.host;
      const rules = r.entry; // what holds, the wildcard's too
      return {
        host, entry, cover, wildcard: isWildcard(host), can: !cover && !r.noSite && !["unreadable", "unloaded"].includes(r.kind) && this.scInScope(host),
        files: Boolean(rules && rules.static && rules.static.enabled), pages: Boolean(rules && rules.micro && rules.micro.enabled),
        trial: Boolean(entry && entry.trial_since), done: trialDone(entry), allowed: pagesAllowed(entry, { scoped: this.isScoped }),
        fresh: freshOf(rules), times: timesText(rules), saves: String((rules && rules.auto_purge) || ""),
      };
    },
    scGlance() { return glance(((this.scSiteHistory && this.scSiteHistory.rows) || [])[0]); },
    scFilesGlance() { return filesGlance(((this.scSiteHistory && this.scSiteHistory.rows) || [])[0]); },
    scRowOfSite() { return this.scSite && this.scSet ? this.scOverview.find((r) => r.host === this.scSet.host || r.host === this.scSite) || null : null; },
    // The editor follows the open site.
    scEditorKey() {
      const s = this.scSet;
      return s ? `${s.host} ${Boolean(s.entry)}` : "";
    },
  },

  watch: {
    scEditorKey() { this.loadSCEditor(); },
    scFind() { this.scRowsShown = ROWS; },
  },

  methods: {
    scLongerButton: longerButton,
    setSCTab(key) { Object.assign(this, { scTab: key, scFind: "", scRowsShown: ROWS }); },
    openSCTool(key) {
      this.scSiteSeq += 1; // an answer on its way is nobody's
      Object.assign(this, { scTool: key, scVhostFilter: "", scSearch: "", scSite: "", scSiteHistory: null, scSiteGain: null, scSiteError: "", actionMsg: "" });
      this.scURL();
    },
    scEntryOf(host) { return this.scEntries.find((e) => e.host === host) || null; },
    // The one step of a row.
    actSCRow(row) {
      if (row.act === "trial") return this.startSCTrial(row.host);
      if (row.act === "longer") return this.longerSC({ host: row.host, set: row.advice.set, updated: String(row.advice.policy_updated_at || "") });
      return this.openSCSite(row.host);
    },
    scFindEnter() {
      const h = canonHost(this.scFind);
      const row = this.scFound.find((r) => r.host === h) || (this.scFound.length === 1 && !this.scFindNew ? this.scFound[0] : null);
      if (row) return this.openSCSite(row.host);
      return this.scFindNew ? this.openSCSite(this.scFindNew) : undefined;
    },

    // ── The switches ─────────────────────────────────────────────────────
    setSCFiles(host, entry, on) {
      const pages = entry && ((entry.micro && entry.micro.enabled) || entry.trial_since);
      if (!on && !window.confirm(`Stop storing the files of ${host}? They come from the site again${pages ? "" : ", and nothing of it is stored then"}.`)) return undefined;
      return this.runSCAction(on ? "Turn on" : "Turn off", async () => {
        await this.postJSON("v1/site-cache/set", filesPatch(host, on, entry));
        return on ? `Files of ${host} are stored from now on, for as long as the site says of each (1 h when it does not say).` : `Files of ${host} come from the site again.`;
      });
    },
    setSCPages(host, entry, on) {
      if (!on) {
        if (!window.confirm(`Stop storing the pages of ${host}? Every page comes from the site again. Turned on later, it begins with no copies.`)) return undefined;
        return this.runSCAction("Turn off", async () => {
          await this.postJSON("v1/site-cache/set", { host, micro: { enabled: false } });
          return `Pages of ${host} come from the site again.`;
        });
      }
      if (pagesAllowed(entry, { scoped: this.isScoped })) return this.turnOnSCTrial(host, entry);
      if (entry && entry.trial_since) {
        this.actionMsg = `${host} is on trial. Its pages can be turned on when it has run for a day: ${new Date(Date.parse(entry.trial_since) + 86400000).toLocaleString()}.`;
        return undefined;
      }
      if (!window.confirm(`Pages can be turned on after a trial of one day. Start it now for ${host}? It stores nothing and changes nothing for visitors; tomorrow it says whether the site gains.`)) return undefined;
      return this.startSCTrial(host);
    },
    setSCFresh(entry, key) {
      if (freshOf(entry) === key) return undefined;
      const patch = freshPatch(entry, key);
      if (!window.confirm(longerText(patch))) return undefined;
      return this.runSCAction("Set", async () => {
        await this.postJSON("v1/site-cache/set", patch);
        return `Set for ${entry.host}. Its pages begin anew.`;
      });
    },
    setSCSaves(host, value) {
      return this.runSCAction("Set", async () => {
        await this.postJSON("v1/site-cache/set", { host, auto_purge: value });
        return value === "off" ? `A save no longer empties the pages of ${host}: a change shows when its copy ends.` : `The pages of ${host} go when its owner saves${value === "orders" ? ", and when an order comes in" : ""}.`;
      });
    },
    // Not over what was typed for this very site, unless told to: when its policy appears or goes meanwhile, the editor
    // says so and refuses the save.
    loadSCEditor(anew = false) {
      const s = this.scSet;
      const typed = canonHost(this.scForm.host);
      if (!s || (!anew && this.scFormDirty && (typed === s.host || typed === twinHost(s.host)))) return; // (the policy may be of its other name)
      const row = s.entry && this.scRows.find((r) => r.host === s.entry.host);
      if (row) {
        if (anew || this.scEditHost !== row.host || typed !== row.host) this.editSC(row);
        return;
      }
      this.resetSCForm();
      // (which may have opened the policy of a token's only site)
      Object.assign(this, { scForm: { ...emptyForm(), host: s.host }, scEditHost: "", scOriginal: null });
      this.scCheckHost = s.host;
    },
    undoSCEdit() {
      this.loadSCEditor(true);
    },

    // ── The address: ?site= and ?tool=, so that a view can be reloaded, sent, and left with the browser's Back ──
    scURL() {
      try {
        const u = new URL(window.location.href);
        for (const k of ["site", "vhost", "host", "tool"]) u.searchParams.delete(k);
        if (this.scSite) u.searchParams.set("site", this.scSite);
        else if (this.scTool) u.searchParams.set("tool", this.scTool);
        if (String(u) !== window.location.href) window.history.pushState(null, "", u);
      } catch (e) { /* non-fatal */ }
    },
    scFromURL() {
      try {
        const q = new URLSearchParams(window.location.search);
        const h = canonHost(q.get("site") || q.get("vhost") || q.get("host") || "");
        const site = h && !hostError(h) ? h : "";
        const tool = TOOLS.some((t) => t.key === q.get("tool")) ? q.get("tool") : "";
        if (site !== this.scSite) Object.assign(this, { scSiteSeq: this.scSiteSeq + 1, scSite: site, scSiteHistory: null, scSiteHistoryFailed: false, scSiteGain: null, scSiteError: "", scSiteAt: 0 });
        this.scTool = site ? "" : tool;
      } catch (e) { /* non-fatal */ }
    },
  },

  mounted() {
    this.scFromURL();
    window.addEventListener("popstate", () => {
      this.scFromURL();
      this.refreshSCSite();
    });
    // A menu closes on a choice, and on a click beside it.
    document.addEventListener("click", (ev) => {
      for (const m of document.querySelectorAll("details.sc-menu[open]")) if (!m.contains(ev.target) || ev.target.closest(".sc-menu-list")) m.open = false;
    });
  },
};
