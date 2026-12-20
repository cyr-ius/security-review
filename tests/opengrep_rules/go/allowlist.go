// Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
// A request value compared with literals is one of those literals inside the branch.
package main

import (
	"html/template"
	"net/http"
	"os/exec"
)

func forwardedScheme(w http.ResponseWriter, r *http.Request) {
	proto := r.Header.Get("X-Forwarded-Proto")
	if proto == "http" || proto == "https" {
		// ok: secreview.go.taint-xss
		_ = template.URL(proto + "://example.com/")
	}
	// ruleid: secreview.go.taint-xss
	_ = template.URL(proto + "://example.com/")
}

func chooseTool(w http.ResponseWriter, r *http.Request) {
	tool := r.FormValue("tool")
	if tool == "git" {
		// ok: secreview.go.taint-command
		exec.Command(tool, "status").Run()
	}
	// ruleid: secreview.go.taint-command
	exec.Command(tool, "status").Run()
}

func landing(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if next == "/home" || next == "/account" {
		// ok: secreview.go.taint-open-redirect
		http.Redirect(w, r, next, http.StatusSeeOther)
	}
	// ruleid: secreview.go.taint-open-redirect
	http.Redirect(w, r, next, http.StatusSeeOther)
}
