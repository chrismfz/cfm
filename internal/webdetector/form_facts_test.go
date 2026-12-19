package webdetector

import (
	"strings"
	"testing"
)

const formBase = "1000.0\t203.0.113.9\tx.gr\tPOST\t/my-account/?action=register\tHTTP/2.0\t302\t0\t0.1\t0.1\t-\tMozilla/5.0\tcfm_apache\t0"

func TestParseSocketTSV_FormColumn(t *testing.T) {
	// A form POST that is not a login: column 14 is "-", 15 the facts.
	rec, ok := parseSocketTSV(formBase + "\t-\tb=1;ac=1;aj=0;j=0;f=email,register")
	if !ok || rec.Auth != "" || rec.Form != "b=1;ac=1;aj=0;j=0;f=email,register" {
		t.Fatalf("form line: ok=%v auth=%q form=%q", ok, rec.Auth, rec.Form)
	}
	// wp-login.php?action=register: both.
	rec, _ = parseSocketTSV(formBase + "\tWP_LOGIN;li=0;a=register;l=;c=\tb=1;ac=0;aj=0;j=0;f=user_email,user_login")
	if rec.Auth != "WP_LOGIN;li=0;a=register;l=;c=" || !strings.HasPrefix(rec.Form, "b=1;ac=0") {
		t.Fatalf("login+form line: auth=%q form=%q", rec.Auth, rec.Form)
	}
	// A login line from today's edge (15 columns) is unchanged.
	rec, _ = parseSocketTSV(formBase + "\tWP_LOGIN;li=1;l=/wp-admin/;c=x")
	if rec.Auth != "WP_LOGIN;li=1;l=/wp-admin/;c=x" || rec.Form != "" {
		t.Fatalf("login line: auth=%q form=%q", rec.Auth, rec.Form)
	}
	// 14 columns: neither.
	rec, _ = parseSocketTSV(formBase)
	if rec.Auth != "" || rec.Form != "" || rec.UpstreamName != "cfm_apache" {
		t.Fatalf("plain line: %+v", rec)
	}
	// A 17th column (a newer edge) stays in the form field, cut to the cap.
	rec, _ = parseSocketTSV(formBase + "\t-\t" + strings.Repeat("x", 400))
	if len(rec.Form) != maxFormField {
		t.Fatalf("form field not capped: %d", len(rec.Form))
	}
	// The file tailers never read past the UA.
	rec, _ = parseTSV(formBase + "\t-\tb=1;ac=0;aj=0;j=0;f=email")
	if rec.Form != "" || rec.Auth != "" {
		t.Fatalf("file tailer read a form column: %+v", rec)
	}
}

func TestParseFormField(t *testing.T) {
	ff, ok := parseFormField("b=1;ac=1;aj=0;j=0;f=email,register,woocommerce-register-nonce")
	if !ok || !ff.BodyRead || !ff.LoggedIn || ff.AJAX || ff.JSON || !ff.has("register") || ff.has("login") {
		t.Fatalf("parse: %+v ok=%v", ff, ok)
	}
	ff, ok = parseFormField("b=0;ac=0;aj=1;j=1;f=email")
	if !ok || ff.BodyRead || len(ff.Fields) != 0 || !ff.AJAX || !ff.JSON {
		t.Fatalf("b=0 must drop the fields (unknown, not none): %+v", ff)
	}
	for _, bad := range []string{"", "-", "f=email;ac=1", "garbage"} {
		if _, ok := parseFormField(bad); ok {
			t.Errorf("parseFormField(%q) = ok", bad)
		}
	}
}

// Version skew: the daemon before the form column split socket lines into at
// most 15 columns. A form line that is not a login reaches it as auth
// "-\t<facts>", which its parseAuthField refuses (the tag holds "="); a
// wp-login.php?action=register line keeps its login facts, the form facts
// folding into its cookie names (no name the daemon looks for).
func TestFormColumnOldParserSkew(t *testing.T) {
	oldAuth := func(line string) string {
		f := strings.SplitN(line, "\t", 15)
		if len(f) == 15 {
			return f[14]
		}
		return ""
	}
	if _, ok := parseAuthField(oldAuth(formBase + "\t-\tb=1;ac=1;aj=0;j=0;f=email,register")); ok {
		t.Fatal("an older daemon reads a form-only line as a login")
	}
	af, ok := parseAuthField(oldAuth(formBase + "\tWP_LOGIN;li=0;a=register;l=;c=\tb=1;ac=0;aj=0;j=0;f=user_email"))
	if !ok || af.Tag != "WP_LOGIN" || af.LoggedIn || af.Action != "register" {
		t.Fatalf("an older daemon lost a login line's facts: %+v %v", af, ok)
	}
	// The form's flag is "ac", not "li": a 2FA step (li=2) stays one there.
	af, ok = parseAuthField(oldAuth(formBase + "\tWP_LOGIN;li=2;a=register;l=;c=\tb=1;ac=0;aj=0;j=0;f=user_email"))
	if !ok || !af.MFA {
		t.Fatalf("an older daemon lost li=2 to the form column: %+v %v", af, ok)
	}
}

// The edge's aa= (admin-ajax's body action): only a listed action is a key;
// anything else (a value a newer edge lists and this build does not
// included) reads as none; without the body (b=0) it is never trusted.
func TestParseFormField_AjaxAction(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"b=1;ac=0;aj=1;j=0;aa=wpforms_submit;f=", "wpforms_submit"},
		{"b=1;ac=0;aj=1;j=0;aa=forminator_submit_form_custom-forms;f=email", "forminator_submit_form_custom-forms"},
		{"b=1;ac=0;aj=1;j=0;aa=other;f=ne", ""},
		{"b=1;ac=0;aj=1;j=0;aa=heartbeat;f=", ""},
		{"b=1;ac=0;aj=1;j=0;aa=WPFORMS_SUBMIT;f=", ""},
		{"b=1;ac=0;aj=1;j=0;aa=;f=", ""},
		{"b=0;ac=0;aj=1;j=0;aa=wpforms_submit;f=", ""},
		{"b=1;ac=0;aj=1;j=0;f=email", ""}, // an older edge / no body action
	} {
		ff, ok := parseFormField(c.in)
		if !ok || ff.AjaxAction != c.want {
			t.Errorf("parseFormField(%q).AjaxAction = %q (ok=%v), want %q", c.in, ff.AjaxAction, ok, c.want)
		}
	}
	ff, _ := parseFormField("b=1;ac=0;aj=1;j=0;aa=wpforms_submit;f=email,your-name")
	if !ff.has("email") || !ff.has("your-name") || len(ff.Fields) != 2 {
		t.Fatalf("aa before f must keep the names: %+v", ff)
	}
}

// The aa list is the endpoint table's admin-ajax action lines, each a kind.
func TestFormAjaxActions_FromTheTable(t *testing.T) {
	set := formAjaxActions()
	if len(set) < 9 || !set["wpforms_submit"] || !set["user_registration_user_form_submit"] || set["tnp"] {
		t.Fatalf("formAjaxActions = %v", set)
	}
	for a := range set {
		line, ok := formClassify("/wp-admin/admin-ajax.php", "action="+a)
		if !ok || line.Exclude || (line.Kind != "contact" && line.Kind != "register") {
			t.Errorf("action %s classifies as %+v ok=%v", a, line, ok)
		}
	}
}
