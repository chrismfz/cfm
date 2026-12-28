package clam

import "strings"

// WAFOutcome is what the edge WAF did with the request whose upload was
// scanned. The edge scans an upload only when the WAF did not block it, so an
// infected verdict without this says nothing about whether the WAF saw it.
type WAFOutcome struct {
	// Action: "none" (the WAF ran, no rule matched), "partial" (the same,
	// but an exclude keeps some of its rules off here), "logonly", "challenge",
	// "challenge_v2", or "off" (the WAF did not inspect the request). Empty:
	// not reported, from an edge older than the field.
	Action string
	RuleID string // the rule behind a logonly / challenge
	Reason string // its reason string
}

// NewWAFOutcome builds the outcome from the edge's fields. An action it does
// not know is not reported, never guessed.
func NewWAFOutcome(action, ruleID, reason string) WAFOutcome {
	switch action = strings.TrimSpace(action); action {
	case "logonly", "challenge", "challenge_v2", "challenge_click":
	case "none", "partial", "off":
		return WAFOutcome{Action: action}
	default:
		return WAFOutcome{}
	}
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" || len(ruleID) > 8 || strings.Trim(ruleID, "0123456789") != "" {
		ruleID = ""
	}
	return WAFOutcome{Action: action, RuleID: ruleID, Reason: strings.TrimSpace(reason)}
}

// Token is the log form: none | partial | off | <action>[:<rule>] | - (not reported).
func (w WAFOutcome) Token() string {
	if w.Action == "" {
		return "-"
	}
	if w.RuleID != "" {
		return w.Action + ":" + w.RuleID
	}
	return w.Action
}

// Text is the alert form.
func (w WAFOutcome) Text() string {
	rule := ""
	if w.RuleID != "" {
		rule = " (rule " + w.RuleID
		if w.Reason != "" {
			rule += ", " + w.Reason
		}
		rule += ")"
	}
	switch w.Action {
	case "none":
		return "not stopped: no rule matched"
	case "partial":
		return "not stopped: no active rule matched (this site has WAF excludes)"
	case "logonly":
		return "not stopped: only logged" + rule
	case "challenge", "challenge_v2", "challenge_click":
		return "challenged: the site gets the upload only if the visitor passes" + rule
	case "off":
		return "not checked: the WAF did not inspect this request"
	}
	return "not reported by the edge"
}
