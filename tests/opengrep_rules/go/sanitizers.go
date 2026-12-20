// Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
// Request data made safe for its sink.
package main

import (
	"database/sql"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"al.essio.dev/pkg/shellescape"
	"github.com/lib/pq"
)

var sanitizedDB *sql.DB

func sanitizedHandler(w http.ResponseWriter, r *http.Request) {
	// ok: secreview.go.taint-ssrf
	http.Get("https://api.example.com/users/" + url.PathEscape(r.FormValue("user")))
	// ok: secreview.go.taint-sql
	sanitizedDB.Query("SELECT * FROM users ORDER BY " + pq.QuoteIdentifier(r.FormValue("sort")))
	// ok: secreview.go.taint-command
	exec.Command("sh", "-c", "ls "+shellescape.Quote(r.FormValue("dir"))).Run()
	// ok: secreview.go.taint-path-traversal
	os.ReadFile(filepath.Join("/srv/files", filepath.Clean("/"+r.FormValue("name"))))
}

func isValidHookName(name string) bool { return name != "" }

func validatedPath(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !isValidHookName(name) {
		return
	}
	// ok: secreview.go.taint-path-traversal
	os.ReadFile(filepath.Join("/srv/hooks", name))
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	// ok: secreview.go.taint-path-traversal
	os.ReadFile("/srv/blobs/" + strconv.FormatInt(id, 10))
	// ruleid: secreview.go.taint-path-traversal
	os.ReadFile(filepath.Join("/srv/hooks", r.PathValue("other")))
}

func comparedWithLiterals(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "a.txt" || name == "b.txt" {
		// ok: secreview.go.taint-path-traversal
		os.ReadFile(filepath.Join("/srv/files", name))
	}
	if strings.HasPrefix(name, "public/") || name == "index.txt" {
		// ruleid: secreview.go.taint-path-traversal
		os.ReadFile(filepath.Join("/srv/files", name))
	}
}

func validatedCookie(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("sid")
	if err != nil || !isValidHookName(cookie.Value) {
		return
	}
	// ok: secreview.go.taint-path-traversal
	os.ReadFile(filepath.Join("/srv/sessions", cookie.Value))
}
