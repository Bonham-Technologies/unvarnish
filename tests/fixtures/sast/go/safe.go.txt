// The safe form of each flaw: no rule may report any line. The marks say what each covers.
package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

var allowedHosts = map[string]bool{"api.example.com": true}
var columns = map[string]string{"name": "name", "date": "created_at"}

func safeUsers(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	db.Query("SELECT * FROM users WHERE name = ?", name)                      // SAFE sql-injection
	db.QueryRowContext(r.Context(), "SELECT * FROM users WHERE id = $1", name) // SAFE sql-injection
	limit, err := strconv.Atoi(r.FormValue("limit"))
	if err != nil {
		return
	}
	db.Query("SELECT * FROM users LIMIT " + strconv.Itoa(limit))        // SAFE sql-injection
	db.Query("SELECT * FROM users ORDER BY " + columns[r.FormValue("sort")]) // SAFE sql-injection
	order := r.FormValue("order")
	if !slices.Contains([]string{"asc", "desc"}, order) {
		http.Error(w, "bad order", 400)
		return
	}
	db.Query("SELECT * FROM users ORDER BY name " + order) // SAFE sql-injection
}

func safeGin(c *gin.Context) {
	db.Exec("DELETE FROM users WHERE name = ?", c.Param("name")) // SAFE sql-injection
}

func safeConvert(w http.ResponseWriter, r *http.Request) {
	exec.Command("convert", r.FormValue("file"), "out.png").Run() // SAFE command-injection
	exec.Command("sh", "-c", "uptime").Run()                      // SAFE command-injection
}

func safeFiles(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	os.Open(filepath.Join("/srv/files", filepath.Base(name))) // SAFE path-traversal
	root, err := os.OpenRoot("/srv/files")
	if err != nil {
		return
	}
	root.Open(name) // SAFE path-traversal
	if !filepath.IsLocal(name) {
		http.NotFound(w, r)
		return
	}
	os.Open(filepath.Join("/srv/files", name)) // SAFE path-traversal
}

func safeFetch(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	http.Get("https://api.example.com/users/" + url.PathEscape(name)) // SAFE ssrf
	http.Get(baseURL + "/users/" + name)                              // SAFE ssrf
	target := r.FormValue("url")
	parsed, err := url.Parse(target)
	if err != nil {
		return
	}
	if !allowedHosts[parsed.Hostname()] {
		http.Error(w, "host not allowed", 400)
		return
	}
	http.Get(target) // SAFE ssrf
}

func verified(pool *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: pool, InsecureSkipVerify: false} // SAFE tls-verification-off
}

func safeStore(password string, body []byte) ([]byte, error) {
	md5.Sum(body)         // SAFE weak-password-hash
	sha1.Sum(body)        // SAFE weak-password-hash
	return bcrypt.GenerateFromPassword([]byte(password), 12) // SAFE weak-password-hash
}

func fromSettings(w http.ResponseWriter, r *http.Request) {
	http.Get(cfg.URL + "/users/" + r.FormValue("name")) // SAFE ssrf
}
