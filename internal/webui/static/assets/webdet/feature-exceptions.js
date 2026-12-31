// Exceptions page: everything let through on purpose, in one place. The
// tabs are over state the page's other mixins already hold:
//
//   WAF, Challenge    feature-excludes.js (lists, add / remove, scoped guardrails)
//   Trusted clients   feature-challenge-access.js (the Challenge access editor)
//   WAF rules         which rule is which (waf-rules-model.js); the operator's
//
// This mixin only adds the tabs, a text filter and the wording
// (excludes-model.js, tested). It was three places before: the same excludes
// card on the WAF engine, Forensics and WebDetector pages, and Challenge
// access on a page of its own.

import {
  EXCEPTION_TABS, exceptionTab, wafExcludeSkips, siteModeDoes, siteModeChoices, excludeWhere, filterExcludes, sortExcludes, excludeWhen,
  excludeBy, excludeExpires, excludeClients, TENANT_KEPT_NOTE,
} from "./excludes-model.js";
import { wafRulesMixin } from "./feature-waf-rules.js";
import { ruleName, ruleDoes, rulesIn, findRules, exceptionsOf } from "./waf-rules-model.js";

export const exceptionsMixin = {
  mixins: [wafRulesMixin],
  data() {
    let t = "waf", q = "", rule = "";
    try {
      const u = new URL(window.location.href);
      t = exceptionTab(u.searchParams.get("tab") || "");
      q = String(u.searchParams.get("host") || "").trim().toLowerCase();
      rule = String(u.searchParams.get("rule") || "").trim();
    } catch { /* no URL */ }
    return { exTab: t, exFilter: q, exRuleFind: rule };
  },
  computed: {
    exTabs() {
      const n = { waf: this.wafExcludes.length, challenge: this.challengeExcludes.length, trusted: Array.isArray(this.caEntries) ? this.caEntries.length : 0, rules: Object.keys(this.wafRules).length };
      return EXCEPTION_TABS.filter((t) => !t.admin || this.exRulesShown).map((t) => ({ ...t, count: n[t.key] }));
    },
    exWAFRows() { return sortExcludes(filterExcludes(this.wafExcludes, this.exFilter)); },
    exChallengeRows() { return sortExcludes(filterExcludes(this.challengeExcludes, this.exFilter)); },
    // The list of rules is the operator's, and not shown before the page knows who asks.
    exRulesShown() { return this.meLoaded && !this.isScoped; },
    exRules() { return findRules(this.wafRules, this.exRuleFind); },
    exRuleUses() { return exceptionsOf(this.wafExcludes); },
    // What the numbers in the form are, before it is sent. Nothing until the list is there.
    exFormRules() { return Object.keys(this.wafRules).length ? rulesIn(this.wafRules, this.wafExcludeRules) : { known: [], unknown: [] }; },
    // A scoped session without exclude management sees the lists' tab bar
    // but not the excludes themselves (core.js shouldShow).
    exExcludesShown() { return this.shouldShow("excludes"); },
  },
  watch: {
    // (whose session it is may be known only after the tab was read from the link)
    isScoped: {
      immediate: true,
      handler(scoped) { if (scoped && this.exTab === "rules") this.exTab = "waf"; },
    },
    // A session that cannot manage excludes opens on the tab it can use.
    exExcludesShown: {
      immediate: true,
      handler(shown) { if (!shown && this.exTab !== "trusted") this.exTab = "trusted"; },
    },
  },
  methods: {
    // core.js, after each refresh: who asks is known by then.
    async afterListsRefreshed() { await this.loadWAFRules(); },
    exRuleName: ruleName,
    exRuleDoes: ruleDoes,
    // From a rule in the list to the form, with its number filled in.
    exUseRule(id) {
      this.wafExcludeRules = String(id);
      this.exSetTab("waf");
      this.$nextTick(() => { const f = document.getElementById("ex-waf-value"); if (f) f.focus(); });
    },
    exSkips: wafExcludeSkips,
    exDoes: siteModeDoes,
    exModes(row) { return this.isScoped ? [] : siteModeChoices(row); },
    exWhere: excludeWhere,
    exClients: excludeClients,
    exWhen: excludeWhen,
    exBy: excludeBy,
    exExpires(row) { return excludeExpires(row); },
    exKeptNote() { return TENANT_KEPT_NOTE; },
    exSetTab(key) {
      this.exTab = exceptionTab(key);
      try {
        const u = new URL(window.location.href);
        u.searchParams.set("tab", this.exTab);
        window.history.replaceState(null, "", u.pathname + u.search);
      } catch { /* no history */ }
    },
  },
};
