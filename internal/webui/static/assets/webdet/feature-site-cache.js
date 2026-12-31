// Site Cache page: per-vhost edge caching (docs/site-cache-runbook.md). Arm a
// vhost's static and/or micro tier, opt a host out, purge, and read the live
// hit counts. Talks to the scope-filtered /api/v1/site-cache/* API; the daemon
// re-validates every write and keeps purge-all admin-only.

import {
  STATIC_RECIPES,
  MICRO_RECIPES_OFFERED,
  MICRO_TTLS,
  emptyForm,
  formFromEntry,
  buildPatch,
  offPatch,
  validateForm,
  buildRows,
  tierCounts,
  filterRows,
  sortRows,
  runsAsStored,
  twinHost,
  durationText,
  purgePathError,
  microSeconds,
  recipeLabel,
  nodeSwitches,
  debugCurl,
  canonHost,
  isWildcard,
  generationSinceMs,
  coveringWildcard,
  patchChanges,
  isOptOut,
  hostError,
  BUILTIN_TRACKING,
  TRACKING_PRESETS,
  presetState,
  togglePreset,
  PRESETS,
  presetName,
  historyView,
  candidateView,
  trialView,
  cookieRows,
  ignoreText,
  siteView,
  longerText,
  cacheTotals,
  windowText,
  VIEWED_ASK,
  withTracking,
  bytesText,
} from "./site-cache-model.js";
import { pagesOnPatch } from "./site-cache-overview-model.js";
import {
  SC_RECIPES,
  scRecipe,
  scRecipeVarsDefaults,
  scRecipeErrors,
  scRecipeBuild,
  scRecipeTrackingErrors,
} from "./site-cache-recipes.js";

export const siteCacheMixin = {
  data() {
    return {
      scEntries: [],
      scUnloadable: [],
      scStats: [],
      scLoaded: false,
      scLoadError: "",
      scForm: emptyForm(),
      scEditHost: "",
      scOriginal: null,
      scQuick: "",
      scVhostFilter: "",
      scSearch: "",
      scSortKey: "host",
      scSortDir: "asc",
      scBusy: false,
      scStaticRecipes: STATIC_RECIPES,
      scMicroTTLs: MICRO_TTLS,
      scPresets: Object.keys(PRESETS),
      scHistory: [],
      scHistoryHours: 24,
      scHistoryWindow: 24, // of the numbers on the page: another one may be on its way
      scAdvice: null, // null: not loaded, or a daemon that does not say
      scHistorySeq: 0,
      scHistoryError: "",
      scHistoryLoaded: false,
      scGain: [],
      scGainHours: 0,
      scGainLoaded: false,
      scGainError: "",
      scRecipes: SC_RECIPES,
      scRecipeKey: "",
      scRecipeVars: {},
      scBuiltinTracking: BUILTIN_TRACKING,
      scTrackingPresets: TRACKING_PRESETS,
      scSwitches: null,
      scCheckHost: "",
      scCheckPath: "/",
      scCopied: false,
      // Bumped whenever the editor loads another form (reset / edit), so an
      // in-flight save never overwrites a form the operator moved on to.
      scFormEpoch: 0,
      // Refresh sequence: a list read that resolves after a newer one started
      // (an auto-refresh overlapping a save) is dropped.
      scRefreshSeq: 0,
    };
  },

  computed: {
    scRows() {
      return buildRows(this.scEntries, this.scStats);
    },
    scCounts() {
      return tierCounts(this.scRows);
    },
    scFiltered() {
      const rows = filterRows(this.scRows, { quick: this.scQuick, vhost: this.scVhostFilter, search: this.scSearch });
      return sortRows(rows, this.scSortKey, this.scSortDir);
    },
    scHistoryShown() {
      const vf = this.scVhostFilter;
      const q = this.scSearch.toLowerCase();
      return (this.scHistory || []).filter((r) => r && r.host && (!vf || r.host === canonHost(vf)) && (!q || r.host.includes(q)));
    },
    scTotals() {
      return cacheTotals(this.scHistory, this.scEntries);
    },
    scWindow() {
      return windowText(this.scHistoryWindow);
    },
    // Those with something to do first, then by the pages people asked for.
    scSites() {
      const vf = canonHost(this.scVhostFilter);
      const q = this.scSearch.toLowerCase();
      const rows = new Map((this.scHistory || []).map((r) => [r && r.host, r]));
      const entries = new Map(this.scEntries.map((e) => [e.host, e]));
      return (this.scAdvice || []).filter((a) => a && entries.has(a.host) && (!vf || a.host === vf) && (!q || a.host.includes(q)))
        .map((a) => siteView(a, rows.get(a.host), entries.get(a.host)))
        .sort((a, b) => Boolean(b.step) - Boolean(a.step) || b.people - a.people || a.host.localeCompare(b.host));
    },
    scSitesEmpty() {
      if (this.scHistoryError || this.scLoadError) return "Not loaded.";
      if (!this.scLoaded || !this.scHistoryLoaded) return "Loading…";
      if (!this.scAdvice) return "This daemon does not say.";
      return this.scAdvice.length ? "None matches the filter." : "No site has the page cache on.";
    },
    scCookieRows() {
      return cookieRows(this.scHistoryShown);
    },
    scHistoryRows() {
      return this.scHistoryShown.map(historyView)
        .sort((a, b) => b.peopleCopies - a.peopleCopies || a.host.localeCompare(b.host));
    },
    scGainShown() {
      const vf = canonHost(this.scVhostFilter).replace(/^www\./, "");
      const q = this.scSearch.toLowerCase();
      return this.scGain.filter((r) => r && r.host && (!vf || r.host.replace(/^www\./, "") === vf) && (!q || r.host.includes(q)));
    },
    scTrials() {
      return this.scGainShown.filter((r) => r.trial).map((r) => trialView(r));
    },
    scCandidates() {
      return this.scGainShown.filter((r) => !r.trial).slice(0, 20).map(candidateView);
    },
    scFormWildcard() {
      return isWildcard(this.scForm.host);
    },
    scFormPreset() {
      return presetName({ ttl: this.scForm.microTTL, stale: this.scForm.microStale, autoPurge: this.scForm.autoPurge });
    },
    scStatsRows() {
      const vf = this.scVhostFilter;
      const q = this.scSearch.toLowerCase();
      const byHost = new Map(this.scRows.map((r) => [r.host, r]));
      return [...(this.scStats || [])]
        .filter((s) => s && s.host)
        .filter((s) => {
          const r = byHost.get(s.host);
          if (!r) return !vf && (!q || s.host.includes(q));
          return filterRows([r], { vhost: vf, search: q }).length > 0;
        })
        .sort((a, b) => a.host.localeCompare(b.host));
    },
    scValidation() {
      return validateForm(this.scForm, {
        original: this.scOriginal,
        inScope: (h) => this.scInScope(h),
        existing: this.scEntries,
        unloadable: this.scUnloadable,
      });
    },
    // What a save would send: only what the operator decided (buildPatch).
    scPatch() {
      return buildPatch(this.scForm, this.scOriginal);
    },
    scHasChanges() {
      return patchChanges(this.scPatch) > 0;
    },
    // Any difference from the form as loaded, raw text included (a cookie list
    // still being typed can parse to the stored one): what the resync must not
    // throw away.
    scFormDirty() {
      if (!this.scOriginal) return JSON.stringify(this.scForm) !== JSON.stringify({ ...emptyForm(), host: this.scForm.host });
      return JSON.stringify(this.scForm) !== JSON.stringify(formFromEntry(this.scOriginal));
    },
    // The policy being edited changed ("changed") or went ("gone") since the
    // form loaded it. A save still sends only the fields changed here, but a
    // deleted policy must not be silently recreated.
    scEditStale() {
      if (!this.scEditHost || !this.scLoaded) return "";
      const row = this.scRows.find((r) => r.host === this.scEditHost);
      if (!row) return "gone";
      const was = (this.scOriginal && this.scOriginal.updated_at) || "";
      return row.entry && row.entry.updated_at !== was ? "changed" : "";
    },
    // The stored policy a NEW-policy form's host already has (the editor then
    // offers to open it instead: saving the new form would replace it).
    scExistingForNew() {
      if (this.scEditHost) return null;
      const h = canonHost(this.scForm.host);
      return h ? this.scRows.find((r) => r.host === h) || this.scRows.find((r) => r.host === twinHost(h)) || null : null;
    },
    canSaveSC() {
      if (this.scBusy || this.scValidation.errors.length) return false;
      // An edit needs a change, and a policy that still exists. A new policy
      // needs a loaded list: without it the page cannot tell that the host
      // already has one.
      if (this.scEditHost) return this.scHasChanges && this.scEditStale !== "gone";
      return this.scLoaded && !this.scLoadError && !this.scExistingForNew;
    },
    // A pristine form (no host typed yet) shows no errors: the save button is
    // disabled anyway, and the sentence says what to do.
    scShownValidation() {
      return this.scForm.host.trim() ? this.scValidation : { errors: [], warnings: [] };
    },
    scMicroRecipeOptions() {
      const out = [...MICRO_RECIPES_OFFERED];
      if (this.scForm.microRecipe && !out.includes(this.scForm.microRecipe)) out.push(this.scForm.microRecipe);
      return out;
    },
    scReviewSentence() {
      const f = this.scForm;
      if (!f.host.trim()) return "Pick a vhost, then turn on a tier (or leave both off for an opt-out).";
      const host = canonHost(f.host);
      const where = isWildcard(host) ? `every sub-host of ${host.slice(2)} without a policy of its own (or a narrower wildcard)` : host;
      if (!f.staticOn && !f.microOn && this.scOriginal && this.scOriginal.trial_since) return `${where}: on trial; its pages are judged, none is stored.`;
      if (!f.staticOn && !f.microOn) return `${where}: never cached (opt-out).`;
      const parts = [];
      if (f.staticOn) parts.push(`static assets cached by the origin's headers, 1 h fallback (${recipeLabel(f.staticRecipe)})`);
      if (f.microOn) {
        const old = String(f.microStale || "").trim() ? `, then the old copy for up to ${durationText(microSeconds(String(f.microStale)))} while a new one is fetched` : "";
        parts.push(`anonymous pages micro-cached for ${durationText(microSeconds(String(f.microTTL || "")))}${old} (${recipeLabel(f.microRecipe)})`);
        if (f.autoPurge === "saves" || f.autoPurge === "orders") parts.push(f.autoPurge === "orders" ? "its pages go when the owner saves or an order comes in" : "its pages go when the owner saves");
      }
      return `${where}: ${parts.join("; ")}.`;
    },
    // "enforced" / "dryrun" from this node's MICRO_CACHE_ENFORCE (the list
    // response's switches), or "unknown" until a read carries them. Unknown is
    // treated as possibly live, never as a dry run.
    scMicroMode() {
      if (!this.scSwitches) return "unknown";
      return this.scSwitches.microEnforce ? "enforced" : "dryrun";
    },
    // SITE_CACHE = 0: nothing is cached now, whatever scMicroMode says.
    scCacheOff() {
      return Boolean(this.scSwitches && !this.scSwitches.siteCache);
    },
    // The cookie check the confirm dialogs ask about. A scoped user cannot run
    // the debug stamp (it answers only the box and the operator's own IPs).
    scCookieCheckText() {
      return this.isScoped
        ? "A login or a cart of WordPress, WooCommerce and the other usual apps is known, and gets no copy. Does the site have one of its own making? Then put its cookie under Advanced first, or ask the server operator."
        : "Checked with the debug stamp that its logged-in and cart pages bypass (runbook §7)?";
    },
    // Who serves an armed micro tier from cache, for the confirm dialogs.
    scMicroNodeText() {
      if (this.scMicroMode !== "enforced") return "This page cannot tell whether this node enforces the micro tier; if it does";
      return this.scCacheOff
        ? "Site Cache is off on this node (SITE_CACHE = 0), and it enforces the micro tier once it is back on"
        : "This node enforces the micro tier";
    },
    scSelectedRecipe() {
      return scRecipe(this.scRecipeKey);
    },
    scRecipeVarErrors() {
      return scRecipeErrors(this.scSelectedRecipe, this.scRecipeVars, { inScope: (h) => this.scInScope(h) });
    },
    // The patches a recipe would send, with what each does to an existing
    // policy: "new", "updates", and whether it starts the cache over.
    scRecipePreview() {
      const byHost = new Map(this.scEntries.map((e) => [e.host, e]));
      const patches = scRecipeBuild(this.scSelectedRecipe, this.scRecipeVars, { inScope: (h) => this.scInScope(h), current: byHost });
      return patches.map((p) => {
        const cur = byHost.get(p.host) || null;
        let note = cur ? "updates the existing policy" : "new policy";
        if (cur) {
          const staticOn = Boolean(cur.static && cur.static.enabled);
          const microOn = Boolean(cur.micro && cur.micro.enabled);
          const bumps = (p.static && p.static.enabled && !staticOn) ||
            (p.micro && p.micro.enabled && !microOn && cur.micro && cur.micro.recipe);
          if (bumps || p.tracking_cookies) note += "; starts its cache over (a new generation)";
        }
        if (p.tracking_cookies) note += `; tracking cookies: ${p.tracking_cookies.join(", ")}`;
        return { patch: p, note };
      });
    },
    scCheckCurl() {
      return debugCurl(this.scCheckHost || this.scForm.host, this.scCheckPath, this.scEntries.map((e) => e.host));
    },
  },

  methods: {
    scBytes: bytesText,
    scIgnoreText: ignoreText,
    // A cookie that keeps a site's pages out goes on its tracking-cookie list: the list as it is NOW and this one,
    // since the API replaces it whole. Nothing else of the policy is sent.
    async ignoreSCCookie(c) {
      if (!c.ignore || !window.confirm(ignoreText(c).ask)) return;
      return this.runSCAction("Ignore the cookie", async () => {
        const res = await this.fetchJSON(`v1/site-cache/get?host=${encodeURIComponent(c.host)}`);
        const entry = res && res.entry;
        if (!entry || entry.host !== c.host) throw new Error(`${c.host} has no policy any more`);
        await this.postJSON("v1/site-cache/set", { host: c.host, tracking_cookies: withTracking(entry, c.ignore) });
        return `${c.ignore} is on the tracking cookies of ${c.host}. Its page cache starts over; the edge applies it in about 2 s.`;
      });
    },
    // The other one a site may ignore, by a switch of its policy (the daemon says when: `setting`).
    async ignoreSCViewed(host) {
      if (!window.confirm(`${VIEWED_ASK}\n\nIgnore it on ${host}?`)) return;
      return this.runSCAction("Ignore the cookie", async () => {
        await this.postJSON("v1/site-cache/set", { host, ignore_recently_viewed: true });
        return `${host} ignores WooCommerce's "recently viewed" cookie. The edge applies it in about 2 s; a page it just found could not be stored, in about a minute.`;
      });
    },
    // A preset fills the form; the save sends what differs, as for any edit.
    scApplyPreset(name) {
      const p = PRESETS[name];
      if (!p) return;
      Object.assign(this.scForm, { microOn: true, microTTL: p.ttl, microStale: p.stale, autoPurge: p.autoPurge || "off" });
    },
    async refreshSCHistory() {
      const seq = ++this.scHistorySeq; // an older answer that comes later is dropped, and so is its error
      const hours = this.scHistoryHours;
      try {
        const payload = await this.fetchJSON(`v1/site-cache/history?hours=${hours}`);
        if (seq !== this.scHistorySeq) return;
        this.scHistoryLoaded = true;
        this.scHistory = this.extractRows(payload, "rows");
        this.scAdvice = Array.isArray(payload && payload.sites) ? payload.sites : null;
        this.scHistoryWindow = Number((payload && payload.hours) || hours);
        this.scHistoryError = "";
      } catch (err) {
        if (seq !== this.scHistorySeq) return;
        this.scHistoryError = `Could not load the numbers: ${this.formatApiError(err)}`;
      }
    },
    async refreshSCGain() {
      try {
        const payload = await this.fetchJSON("v1/site-cache/candidates");
        this.scGain = this.extractRows(payload, "rows");
        this.scGainHours = Number((payload && payload.hours) || 0);
        this.scGainLoaded = true;
        this.scGainError = "";
      } catch (err) {
        this.scGainError = `Could not load who would gain: ${this.formatApiError(err)}`;
      }
    },
    // The daemon's proposal, sent as it is, if the policy is still the one it was made for.
    longerSC(site) {
      if (!site.set || !window.confirm(longerText(site.set))) return;
      return this.runSCAction("Set", async () => {
        const res = await this.fetchJSON(`v1/site-cache/get?host=${encodeURIComponent(site.host)}`);
        const entry = res && res.entry;
        if (!entry || entry.host !== site.host || entry.updated_at !== site.updated) throw new Error(`the policy of ${site.host} changed meanwhile: nothing was sent`);
        await this.postJSON("v1/site-cache/set", site.set);
        return `Copies of ${site.host}'s pages live longer now. The numbers tell tomorrow whether it helped.`;
      });
    },
    startSCTrial(host) {
      return this.runSCAction("Start the trial", async () => {
        await this.postJSON("v1/site-cache/set", { host, trial: true });
        return `${host} is on trial: its pages are judged from now on, and none is stored. Look again tomorrow.`;
      });
    },
    endSCTrial(host) {
      if (!window.confirm(`End the trial of ${host}? Its numbers go; nothing changes for its visitors.` +
        (this.isScoped && !this.scEntries.some((e) => e.host === host && e.static && e.static.enabled) ? " Its pages can then be turned on only after another trial of a day." : ""))) return;
      return this.runSCAction("End the trial", async () => {
        await this.postJSON("v1/site-cache/set", { host, trial: false });
        return `The trial of ${host} is over.`;
      });
    },
    // The page cache on, with the times it had or as the preset "normal" has them; what the policy says of cookies stays.
    turnOnSCTrial(host, entry = null) {
      const patch = pagesOnPatch(host, entry);
      const p = patch.preset ? PRESETS[patch.preset] : { ttl: entry.micro.ttl, stale: entry.micro.stale, autoPurge: entry.auto_purge };
      const idle = this.scCacheOff || this.scMicroMode === "dryrun";
      const node = idle ? "The page cache is switched off on this node now. Once it is on again, " : this.scMicroMode === "enforced" ? "" : `${this.scMicroNodeText}, `;
      if (!window.confirm(`${node}pages of ${host} are stored for visitors who are not logged in and have no cart, for ${durationText(microSeconds(p.ttl))}` +
        (p.stale ? `, and the old copy for up to ${durationText(microSeconds(p.stale))} more while a new one is fetched` : "") +
        `${p.autoPurge ? "; they go when the owner saves (WordPress)" : ""}. ${this.scCookieCheckText}`)) return;
      return this.runSCAction("Turn on", async () => {
        await this.postJSON("v1/site-cache/set", patch);
        return idle
          ? `The policy of ${host} is saved. Nothing is cached while the page cache is switched off on this node.`
          : `The page cache of ${host} is on. The edge applies it in about 2 s.`;
      });
    },
    // The editor's tracking-cookie menu: a preset is "all" when every one of
    // its names is on the form's list; ticking adds them, unticking removes.
    scPresetOn(key) {
      return presetState(this.scForm.trackingCookies)[key] === "all";
    },
    scTogglePreset(key, on) {
      this.scForm.trackingCookies = togglePreset(this.scForm.trackingCookies, key, on);
    },
    // Wired into core.js refreshAll via the generic refreshLists hook.
    async refreshLists() {
      await this.refreshSiteCache();
    },
    async refreshSiteCache() {
      const seq = ++this.scRefreshSeq;
      this.refreshSCHistory();
      this.refreshSCGain();
      this.refreshSCSite?.(); // (feature-site-cache-site.js)
      const statsP = this.fetchJSON("v1/site-cache/stats").then((p) => this.extractRows(p, "rows"), (err) => {
        console.error("[cfm-admin] site-cache stats fetch failed", err);
        return null; // keep the last counts
      });
      try {
        const payload = await this.fetchJSON("v1/site-cache/list");
        if (seq !== this.scRefreshSeq) return; // a newer read is on its way
        this.scEntries = this.extractRows(payload, "rows");
        this.scUnloadable = Array.isArray(payload && payload.unloadable) ? payload.unloadable : [];
        // A failed read (below) keeps the last known switches.
        this.scSwitches = nodeSwitches(payload);
        this.scLoadError = "";
        this.scLoaded = true;
      } catch (err) {
        if (seq !== this.scRefreshSeq) return; // superseded: a newer read decides
        // Keep the last list rather than showing "no policies" on a failed read.
        this.scLoadError = `Could not load the policies: ${this.formatApiError(err)}`;
      }
      const stats = await statsP;
      if (seq !== this.scRefreshSeq) return;
      if (stats) this.scStats = stats;
      if (!this.scLoadError) this.resyncSCEdit();
      this.adoptSCScopedPolicy();
    },
    // The site-cache API matches a scoped token's vhosts literally (a scope
    // entry "*.example.com" allows that policy key, not a.example.com), and an
    // empty scope allows nothing: the same check here, so the page refuses what
    // the server would 403.
    scInScope(host) {
      if (!this.isScoped) return true;
      const h = canonHost(host);
      return this.allowedVhosts.some((v) => canonHost(v) === h);
    },

    scRecipeLabel: recipeLabel,
    // The set API refuses a host this version no longer accepts, so such an
    // unloadable row can only be deleted.
    scHostValid(host) {
      return !hostError(host);
    },
    scStaticText(row) {
      return row.staticOn ? recipeLabel(row.staticRecipe) : "off";
    },
    scStaticTitle(row) {
      if (!row.staticOn) return row.staticRecipe ? `off (keeps ${recipeLabel(row.staticRecipe)} for a re-enable)` : "off";
      const label = row.staticTTL ? ` Stored TTL ${row.staticTTL} is a label.` : "";
      return `Static assets follow the origin's Cache-Control / Expires, 1 h fallback.${label}`;
    },
    scMicroText(row) {
      const name = presetName({ ttl: row.microTTL, stale: row.microStale, autoPurge: row.autoPurge });
      if (row.trial) return "on trial";
      return row.microOn ? `${name || recipeLabel(row.microRecipe)} · ${durationText(row.microSecs)}${row.microStale ? ` + ${durationText(microSeconds(row.microStale))} old` : ""}` : "off";
    },
    scMicroTitle(row) {
      if (row.trial) return "Its pages are judged as if the page cache were on; none is stored";
      if (!row.microOn) return row.microRecipe ? `off (keeps ${recipeLabel(row.microRecipe)} for a re-enable)` : "off";
      const ttl = row.microTTL || "none (5 s)";
      const snap = row.microTTL && !runsAsStored(row.microTTL) ? ` → runs as ${durationText(row.microSecs)}` : "";
      const cookies = [
        row.microStale ? `an old copy for up to ${row.microStale} while a new one is fetched` : "",
        row.autoPurge ? `auto-purge: ${row.autoPurge}` : "",
        row.purged.length ? `${row.purged.length} paths purged apart` : "",
        row.strictCookies ? "strict cookies" : "",
        row.ignoreViewed ? "the \"recently viewed\" cookie ignored" : "",
        row.authCookies.length ? `auth cookies: ${row.authCookies.join(", ")}` : "",
        row.trackingCookies.length ? `tracking cookies: ${row.trackingCookies.join(", ")}` : "",
      ].filter(Boolean).join("; ");
      return `Stored TTL ${ttl}${snap}.${cookies ? " " + cookies + "." : ""}`;
    },
    scGenText(row) {
      const ms = generationSinceMs(row.generation);
      return ms ? this.agoTs(ms / 1000) : (row.generation ? `#${row.generation}` : "-");
    },
    scGenTitle(row) {
      const ms = generationSinceMs(row.generation);
      const when = ms ? ` — cache started ${new Date(ms).toLocaleString()} (last purge or re-enable)` : "";
      return `Generation ${row.generation}${when}`;
    },
    scUpdatedText(row) {
      return row.updatedMs ? this.agoTs(row.updatedMs / 1000) : "-";
    },
    scUpdatedTitle(row) {
      return row.updatedMs ? new Date(row.updatedMs).toLocaleString() : "";
    },
    scHitPillClass(row) {
      if (row.hitPct == null) return "";
      if (row.hitPct >= 50) return "ok";
      if (row.hitPct >= 10) return "warn";
      return "danger";
    },
    scHitTitle(row) {
      const s = row.stats;
      if (!s) return row.optOut ? "Opt-out: nothing to count." : "No counts yet (armed vhosts only).";
      return `HIT ${s.hit} · MISS ${s.miss} · EXPIRED ${s.expired} · STALE ${s.stale} · UPDATING ${s.updating} · REVALIDATED ${s.revalidated} · BYPASS ${s.bypass}. Strict ratio: HIT ÷ everything but BYPASS.`;
    },

    // ── List controls ────────────────────────────────────────────────────
    setSCQuick(key) {
      this.scQuick = this.scQuick === key ? "" : key;
    },
    setSCSort(key) {
      if (this.scSortKey === key) {
        this.scSortDir = this.scSortDir === "asc" ? "desc" : "asc";
        return;
      }
      this.scSortKey = key;
      this.scSortDir = key === "hit" || key === "updated" || key === "gen" ? "desc" : "asc";
    },
    scSortArrow(key) {
      if (this.scSortKey !== key) return "";
      return this.scSortDir === "asc" ? "↑" : "↓";
    },

    // ── Editor ───────────────────────────────────────────────────────────
    resetSCForm() {
      this.scFormEpoch += 1;
      this.scForm = emptyForm();
      this.scEditHost = "";
      this.scOriginal = null;
      this.applySCScopedDefault();
    },
    // A scoped token with one vhost starts the editor on that vhost (the
    // server enforces the scope regardless).
    applySCScopedDefault() {
      if (this.isScoped && this.allowedVhosts.length === 1 && !this.scForm.host.trim() && !this.scEditHost) {
        this.scForm.host = this.allowedVhosts[0];
        this.adoptSCScopedPolicy();
      }
    },
    // ...and when that vhost already has a policy, the editor opens it rather
    // than a blank new-policy form (whose both-off tiers would replace it).
    // Only while the form is untouched, so it never discards an edit.
    adoptSCScopedPolicy() {
      if (!this.isScoped || this.allowedVhosts.length !== 1 || this.scEditHost) return;
      const pristine = JSON.stringify({ ...this.scForm, host: "" }) === JSON.stringify(emptyForm());
      if (!pristine || canonHost(this.scForm.host) !== canonHost(this.allowedVhosts[0])) return;
      const row = this.scExistingForNew;
      if (row) this.editSC(row);
    },
    editSC(row, { check = true } = {}) {
      this.scFormEpoch += 1;
      this.scForm = formFromEntry(row.entry);
      this.scEditHost = row.host;
      this.scOriginal = row.entry;
      if (check) this.scCheckHost = row.host;
    },
    // After a fresh list: an editor with no unsaved change follows the stored
    // policy — reloaded when it changed (Turn off from the table, a recipe,
    // another operator), a blank form when it is gone — so a later Save never
    // re-sends the state from before. With unsaved changes it is left alone,
    // and the editor says the policy changed or went.
    resyncSCEdit() {
      if (!this.scEditHost || this.scFormDirty) return;
      const row = this.scRows.find((r) => r.host === this.scEditHost);
      if (!row) this.resetSCForm();
      else if (this.scEditStale === "changed") this.editSC(row, { check: false });
    },
    reloadSCEdit() {
      const row = this.scRows.find((r) => r.host === this.scEditHost);
      if (row) this.editSC(row);
    },
    // Turning the micro tier on where this node enforces it — or may: the
    // page cannot always tell — serves anonymous pages from cache at once.
    // Confirm, unless the node is known to be in a dry run.
    confirmSCMicroEnforced(patch) {
      if (!patch.micro || !patch.micro.enabled || this.scMicroMode === "dryrun") return true;
      const wasOn = Boolean(this.scOriginal && this.scOriginal.micro && this.scOriginal.micro.enabled);
      if (wasOn) return true;
      return window.confirm(
        `${this.scMicroNodeText}: anonymous pages of ${patch.host} will be served from cache for ` +
        `${durationText(microSeconds(patch.micro.ttl || ""))}. ${this.scCookieCheckText}`);
    },
    async saveSC() {
      if (!this.canSaveSC) return;
      const patch = this.scPatch;
      if (!this.confirmSCMicroEnforced(patch)) return;
      const epoch = this.scFormEpoch;
      this.scBusy = true;
      try {
        const res = await this.postJSON("v1/site-cache/set", patch);
        const entry = (res && res.entry) || null;
        this.actionMsg = `Saved the policy for ${patch.host}. The edge applies it in about 2 s.`;
        // Load the stored result into the editor, unless the operator moved on
        // (another row, Clear) while the save was in flight.
        if (entry && this.scFormEpoch === epoch) {
          this.scFormEpoch += 1;
          this.scForm = formFromEntry(entry);
          this.scEditHost = entry.host;
          this.scOriginal = entry;
        }
        await this.refreshSiteCache();
      } catch (err) {
        this.actionMsg = `Save failed: ${this.formatApiError(err)}`;
        console.error("[cfm-admin] site-cache save failed", err);
      } finally {
        this.scBusy = false;
      }
    },

    // ── Row actions ──────────────────────────────────────────────────────
    async runSCAction(label, fn) {
      this.scBusy = true;
      try {
        this.actionMsg = await fn();
        await this.refreshSiteCache();
      } catch (err) {
        this.actionMsg = `${label} failed: ${this.formatApiError(err)}`;
        console.error(`[cfm-admin] site-cache ${label} failed`, err);
      } finally {
        this.scBusy = false;
      }
    },
    offSC(host) {
      const scope = isWildcard(host)
        ? `the sub-hosts it covers are not cached, unless a policy of their own arms them`
        : `${host} is not cached, even under an armed wildcard`;
      if (!window.confirm(`Turn caching off for ${host}? Both tiers go off and the policy stays, as an opt-out: ${scope}. Nothing is served from its cache while it is off, and turning it on again starts from an empty cache.`)) return;
      return this.runSCAction("Turn off", async () => {
        await this.postJSON("v1/site-cache/set", offPatch(host));
        return `${host} is opted out. The edge applies it in about 2 s.`;
      });
    },
    // An unloadable row belongs to a policy this build cannot read (maybe
    // written by a newer CFM): turning it off replaces it, dropping its settings.
    offUnloadableSC(host) {
      if (!window.confirm(`Replace the stored policy for ${host} with an opt-out? This version cannot read it (it may come from a newer CFM), so its settings are discarded; the host stays uncached, as it is now.`)) return;
      return this.runSCAction("Turn off", async () => {
        await this.postJSON("v1/site-cache/set", offPatch(host));
        return `${host} now has an opt-out policy.`;
      });
    },
    purgeSC(host) {
      const scope = isWildcard(host)
        ? `the cache of ${host} (the sub-hosts it covers; a sub-host with a policy of its own has its own cache)`
        : `the cache of ${host}`;
      const said = window.prompt(`Purge ${scope}: the next requests go to the origin.\n\nOnly one path of it? Type it (/news/), or /shop/* for all below. Leave empty for everything.`, "");
      if (said === null) return;
      const path = said.trim();
      return this.runSCAction("Purge", async () => {
        const bad = purgePathError(path);
        if (bad) throw new Error(bad);
        const done = await this.postJSON(`v1/site-cache/purge?host=${encodeURIComponent(host)}${path ? `&path=${encodeURIComponent(path)}` : ""}`, {});
        // (with too many paths purged apart, the node purges the whole site)
        return `Purged ${done && done.path ? `${path} of ` : "all of "}${host}. The edge stops serving the old objects in about 2 s.`;
      });
    },
    removeSC(host) {
      const others = this.scEntries.filter((e) => e.host !== host);
      const cover = coveringWildcard(host, others);
      const coverEntry = others.find((e) => e.host === cover);
      const who = isWildcard(host) ? "The sub-hosts it covered (those without a policy of their own)" : host;
      const verb = isWildcard(host) ? "follow" : "follows";
      let after;
      if (!cover && this.isScoped) {
        // A scoped list shows only the token's own policies: an operator's
        // wildcard covering this host would be invisible here.
        after = `${who} ${isWildcard(host) ? "are" : "is"} then not cached, unless a wildcard policy of the server operator (not shown here) covers ${isWildcard(host) ? "them" : "it"}. Turn off keeps ${isWildcard(host) ? "them" : "it"} uncached either way.`;
      } else if (!cover) after = isWildcard(host) ? `${who} are then not cached.` : `${host} is then not cached.`;
      else if (isOptOut(coverEntry)) after = `${who} then ${verb} ${cover}, an opt-out: not cached.`;
      else after = `${who} then ${verb} ${cover} and ${isWildcard(host) ? "are" : "is"} served from that wildcard's cache (purge ${cover} if that holds something wrong).`;
      // A scoped list may miss a narrower operator wildcard, which would win.
      if (cover && this.isScoped) after += " (A narrower wildcard policy of the server operator, not shown here, would take precedence.)";
      if (!window.confirm(`Delete the policy for ${host}? ${after} Adding a policy for it again starts from an empty cache.`)) return;
      return this.runSCAction("Remove", async () => {
        await this.postJSON(`v1/site-cache/remove?host=${encodeURIComponent(host)}`, {});
        return `Deleted the policy for ${host}.`;
      });
    },
    purgeAllSC() {
      if (!this.isAdmin) return;
      if (!window.confirm("Purge EVERY vhost's cache on this node? All cached objects stop being served; the next requests go to the origins.")) return;
      return this.runSCAction("Purge all", async () => {
        const res = await this.postJSON("v1/site-cache/purge?all=1", {});
        const n = Number((res && res.purged) || 0);
        return `Purged ${n} ${n === 1 ? "policy" : "policies"}. The edge stops serving the old objects in about 2 s.`;
      });
    },
    checkSC(host) {
      this.scCheckHost = host;
      this.openSCTool("check");
    },
    async copySCCurl() {
      try {
        await navigator.clipboard.writeText(this.scCheckCurl);
        this.scCopied = true;
        setTimeout(() => { this.scCopied = false; }, 1500);
      } catch (e) {
        this.actionMsg = "Copy failed: select the command and copy it by hand.";
      }
    },

    // ── Recipes ──────────────────────────────────────────────────────────
    selectSCRecipe(key) {
      this.scRecipeKey = key;
      const seed = this.scVhostFilter || (this.isScoped && !this.isReseller ? this.allowedVhosts.filter((h) => !h.includes("*") || isWildcard(h)).join(", ") : "");
      this.scRecipeVars = scRecipeVarsDefaults(scRecipe(key), { vhosts: seed });
    },
    async createSCRecipe() {
      const rows = this.scRecipePreview;
      if (!rows.length) return;
      if (!this.confirmSCRecipeMicro(rows)) return;
      this.scBusy = true;
      const done = [];
      try {
        // A recipe that adds tracking cookies sends the vhost's whole list
        // (the set API replaces it): rebuild those patches from entries read
        // NOW, so a change made since the page loaded is kept, and refuse the
        // recipe before its first write if a merged list would be refused.
        let patches = rows.map((r) => r.patch);
        if (patches.some((p) => p.tracking_cookies)) {
          const fresh = new Map();
          for (const p of patches) {
            try {
              const res = await this.fetchJSON(`v1/site-cache/get?host=${encodeURIComponent(p.host)}`);
              if (res && res.entry) fresh.set(p.host, res.entry);
            } catch (err) {
              if (!(err && err.status === 404)) throw err;
            }
          }
          patches = scRecipeBuild(this.scSelectedRecipe, this.scRecipeVars, { inScope: (h) => this.scInScope(h), current: fresh });
          const terr = scRecipeTrackingErrors(patches, fresh);
          if (terr.length) throw new Error(terr.join(" "));
        }
        for (const patch of patches) {
          await this.postJSON("v1/site-cache/set", patch);
          done.push(patch.host);
        }
        this.actionMsg = `Applied "${this.scSelectedRecipe.title}" to ${done.join(", ")}. The edge applies it in about 2 s.`;
        this.scRecipeKey = "";
      } catch (err) {
        const partial = done.length ? ` (applied to ${done.join(", ")} before the failure)` : "";
        this.actionMsg = `Recipe failed: ${this.formatApiError(err)}${partial}`;
        console.error("[cfm-admin] site-cache recipe failed", err);
      } finally {
        this.scBusy = false;
        await this.refreshSiteCache();
      }
    },
    confirmSCRecipeMicro(rows) {
      const micro = rows.some(({ patch }) => patch.micro && patch.micro.enabled);
      if (!micro || this.scMicroMode === "dryrun") return true;
      return window.confirm(`${this.scMicroNodeText}: the anonymous pages of these vhosts will be served from cache at once. ${this.scCookieCheckText} Continue?`);
    },
    scPatchSummary(p) {
      const parts = [];
      if (p.static) parts.push(p.static.enabled ? `static on (${recipeLabel(p.static.recipe)})` : "static off");
      if (p.micro) parts.push(p.micro.enabled ? `micro ${durationText(microSeconds(p.micro.ttl || ""))} (${recipeLabel(p.micro.recipe)})` : "micro off");
      return parts.join(", ");
    },
  },

  watch: {
    allowedVhosts() { this.applySCScopedDefault(); },
  },

  mounted() {
    this.applySCScopedDefault();
  },
};
