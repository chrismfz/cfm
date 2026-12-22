package takeover

// actions.go — the panel requests that count as "risky": what a thief does
// first with a stolen cPanel login (docs/account-takeover.md "Risky actions").
// Each is matched on the request's path and, for cPanel's API 2 over
// json-api, on the module and function in its query, exactly as cPanel's own
// access_log shows them (orion, Nov–Dec 2026; SSH/import_key as named in
// the 2026-12-21 brief). Add one only from a log line, never from memory.
// A request whose module sits in a POST body (json-api/cpanel without a
// query) cannot be told and is not counted. Only the names are kept: a query's values can carry a password
// or a cron command, and are never logged.

import (
	"net/url"
	"strings"

	"cfm/internal/logins"
)

// Action kinds.
const (
	actUpload     = "upload"      // a file uploaded through the File Manager
	actFileSave   = "file_save"   // a file saved in the File Manager's editor
	actMailPasswd = "mail_passwd" // a mailbox's password changed
	actMailAdd    = "mail_add"    // a mailbox created
	actFTPAdd     = "ftp_add"     // an FTP account created
	actSSHKey     = "ssh_key"     // an SSH key imported or authorized
	actCron       = "cron"        // a cron line added or edited
	actTerminal   = "terminal"    // cPanel's Terminal opened: a shell in the browser
	actSSHLogin   = "ssh_login"   // an ssh login: the shell itself
	actFTPUpload  = "ftp_upload"  // an executable file uploaded over FTP
)

// WordPress's kinds are internal/logins' (WPUpload …): the webdetector reads
// them off the edge's lines (wp_admin_feed.go).

// actionLabels name each kind in a finding ("then: …").
var actionLabels = map[string]string{
	actUpload:     "uploaded a file",
	actFileSave:   "saved a file in the File Manager",
	actMailPasswd: "changed a mailbox password",
	actMailAdd:    "created a mailbox",
	actFTPAdd:     "created an FTP account",
	actSSHKey:     "imported or authorized an SSH key",
	actCron:       "added or edited a cron job",
	actTerminal:   "opened a terminal",
	actSSHLogin:   "logged in over ssh",
	actFTPUpload:  "uploaded a file over FTP",

	logins.WPUpload:  "uploaded a plugin or theme",
	logins.WPInstall: "installed a plugin or theme",
	logins.WPSnippet: "saved a WPCode snippet",
	logins.WPEditor:  "saved a file in the plugin or theme editor",
	logins.WPNewUser: "added a user",
}

// uapiActions: UAPI, /execute/<Module>/<function>.
var uapiActions = map[string]string{
	"Fileman/upload_files":      actUpload,
	"Fileman/save_file_content": actFileSave,
	"Email/passwd_pop":          actMailPasswd,
	"Email/add_pop":             actMailAdd,
	"Ftp/add_ftp":               actFTPAdd,
	"SSH/import_key":            actSSHKey,
}

// api2Actions: cPanel API 2 over json-api, module/function from the query.
var api2Actions = map[string]string{
	"SSH/importkey":  actSSHKey,
	"SSH/authkey":    actSSHKey,
	"Cron/add_line":  actCron,
	"Cron/edit_line": actCron,
}

// classify names the risky action a request is, "" for none. A failed
// request (4xx/5xx) did nothing.
func classify(r request) string {
	if r.Status >= 400 {
		return ""
	}
	p := r.Path
	if i := strings.Index(p, "/execute/"); i >= 0 {
		return uapiActions[strings.TrimSuffix(p[i+len("/execute/"):], "/")]
	}
	if p == "/websocket/Shell" {
		return actTerminal
	}
	if strings.HasSuffix(p, "/json-api/cpanel") && r.Query != "" {
		v, err := url.ParseQuery(r.Query)
		if err != nil {
			return ""
		}
		return api2Actions[v.Get("cpanel_jsonapi_module")+"/"+v.Get("cpanel_jsonapi_func")]
	}
	return ""
}
