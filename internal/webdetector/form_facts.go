package webdetector

import "strings"

// The edge's form-facts column (log-cfm.lua column 15, counted from 0: the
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

// parseFormField reads "b=<0|1>;ac=<0|1>;aj=<0|1>;j=<0|1>;f=<a,b>" (keys in
// any order, unknown keys ignored). An empty or malformed value, or one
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
		}
	}
	if !sawB {
		return formField{}, false
	}
	if !ff.BodyRead {
		ff.Fields = nil
	}
	return ff, true
}
