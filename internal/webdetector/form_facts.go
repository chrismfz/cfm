package webdetector

import (
	"strings"
	"sync"
)

// The edge's form-facts column (cfm-edge's line, column 15, counted from 0: the
// line's 16th field; docs/form-abuse.md
// §4): sent on a POST the edge's form gate takes, which is a superset of the
// form endpoint table. The edge reports facts only; which endpoint the POST
// hit and what it means is decided here.

// maxFormField caps the column (the edge cuts it at 240 bytes).
const maxFormField = 256

// formField is one parsed form-facts column.
type formField struct {
	// BodyRead: the edge had the body to read. When false, Fields is empty
	// and means nothing (a body spooled to disk, a streaming location): an
	// unknown, never "no form fields".
	BodyRead bool
	// Fields: which of the edge's FORM_FIELDS the BODY carried ($_POST, read
	// as PHP reads it), lowercased. Names only, never a value.
	Fields []string
	// LoggedIn: the answer set a real wordpress_logged_in_* cookie (on a
	// WooCommerce registration, an account was created).
	LoggedIn bool
	// AJAX: sent by a page's script (Sec-Fetch-Mode not "navigate",
	// X-Requested-With, or a JSON body), not by a form submit.
	AJAX bool
	// JSON: a JSON body by its media type: an app's call, which cannot
	// solve a challenge. Client-controlled: a reading, never alone a guard.
	JSON bool
	// AjaxAction (the edge's aa=, admin-ajax.php only): the action the BODY
	// carried, when it is one of formAjaxActions. Empty: the body carried no
	// action, an unlisted one, or was not read. A value this build does not
	// list (a newer edge) reads as empty, never as a key.
	AjaxAction string
}

// formAjaxActionPrefix is the endpoint table's pattern for an admin-ajax
// form submit routed by its body: "<prefix><action>", one key, no "&".
const formAjaxActionPrefix = "/*wp-admin/admin-ajax.php?action="

var (
	formAjaxActionsOnce sync.Once
	formAjaxActionSet   map[string]bool
)

// formAjaxActions is the set of admin-ajax actions the edge may write as
// aa= (cfm-edge's modules/cfm_log/src/form.rs ACTIONS): the endpoint table's known lines
// "/*wp-admin/admin-ajax.php?action=<action>", whose kind they take. One
// list: cfm_log_form_test.lua pins the edge's copy to the same lines.
func formAjaxActions() map[string]bool {
	formAjaxActionsOnce.Do(func() {
		formAjaxActionSet = map[string]bool{}
		for _, l := range formEndpointTable {
			if l.Exclude || !strings.HasPrefix(l.Pattern, formAjaxActionPrefix) {
				continue
			}
			a := strings.TrimPrefix(l.Pattern, formAjaxActionPrefix)
			if a != "" && !strings.ContainsAny(a, "&*?=") {
				formAjaxActionSet[a] = true
			}
		}
	})
	return formAjaxActionSet
}

// formAjaxFormKey reports an endpoint key on admin-ajax.php whose routing
// `action` is a listed AJAX form submit (formAjaxActions), keyed from the
// body's aa= or from the query. Its answer says nothing about the submit:
// the plugins answer a rejected one (captcha, nonce, validation) with a 200
// JSON (wp_send_json_error) as they do an accepted one, and a registration
// with a 200 and no login cookie unless the site logs the user in. So the
// ledger counts a success there only from a login cookie, never from the
// status (form_abuse.go, why ok_unknown), and the automatic form arm never
// arms it (formArmBodyRouted).
func formAjaxFormKey(key string) bool {
	p, q, ok := strings.Cut(strings.ToLower(key), "?")
	if !ok || !formAdminAjaxPath(p) {
		return false
	}
	for _, kv := range strings.Split(q, "&") {
		if k, v, _ := strings.Cut(kv, "="); k == "action" && formAjaxActions()[v] {
			return true
		}
	}
	return false
}

// formAdminAjaxPath reports a decoded, lowercased endpoint path that is
// WordPress's admin-ajax.php (a subdirectory install included).
func formAdminAjaxPath(path string) bool {
	return strings.HasSuffix(path, "/wp-admin/admin-ajax.php")
}

// has reports whether the body carried the field name (lowercase).
func (f formField) has(name string) bool {
	for _, n := range f.Fields {
		if n == name {
			return true
		}
	}
	return false
}

// parseFormField reads "b=<0|1>;ac=<0|1>;aj=<0|1>;j=<0|1>[;aa=<action>];f=<a,b>"
// (keys in any order, unknown keys ignored; a daemon one release older
// ignores aa). An empty or malformed value, or one
// without b=, is not a form line.
func parseFormField(s string) (formField, bool) {
	if s == "" || s == "-" {
		return formField{}, false
	}
	var ff formField
	sawB := false
	for _, p := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		switch k {
		case "b":
			sawB = true
			ff.BodyRead = v == "1"
		case "f":
			if v != "" {
				ff.Fields = strings.Split(v, ",")
			}
		case "ac":
			ff.LoggedIn = v == "1"
		case "aj":
			ff.AJAX = v == "1"
		case "j":
			ff.JSON = v == "1"
		case "aa":
			if formAjaxActions()[v] {
				ff.AjaxAction = v
			}
		}
	}
	if !sawB {
		return formField{}, false
	}
	if !ff.BodyRead {
		ff.Fields = nil
		ff.AjaxAction = "" // the edge writes none without the body; never trust one
	}
	return ff, true
}
