// The WAF's rules by number, for the pages that show one (Protection's WAF log, Exceptions).
// The list is the installed version's, so it is asked for until it came, then not again;
// only once the page knows who asks (a site owner gets the names alone), and anew where
// that changes.

import { rulesByID, ruleLine, ruleLines } from "./waf-rules-model.js";

export const wafRulesMixin = {
  data() { return { wafRules: {}, wafRulesFor: "", wafRulesFailed: false }; },
  methods: {
    async loadWAFRules() {
      if (!this.meLoaded) return;
      const who = this.isScoped ? "site" : "server";
      if (this.wafRulesFor === who) return;
      this.wafRules = {};
      const got = rulesByID(await this.fetchJSONSafe("v1/waf/rules", null));
      if (who !== (this.isScoped ? "site" : "server")) return;
      this.wafRulesFailed = !Object.keys(got).length;
      if (this.wafRulesFailed) return;
      this.wafRules = got;
      this.wafRulesFor = who;
    },
    wafRuleLine(id) { return ruleLine(this.wafRules, id); },
    wafRuleLines(ids, most) { return ruleLines(this.wafRules, ids, most); },
  },
};
