// Deliberately flawed: every line marked as a flaw must be reported by the named rule.
package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

func users(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")                   // FLAW sql-injection
	db.QueryRow(fmt.Sprintf("SELECT * FROM users WHERE id = %s", r.FormValue("id"))) // FLAW sql-injection
	query := fmt.Sprintf("DELETE FROM users WHERE name = '%s'", name)
	db.ExecContext(r.Context(), query) // FLAW sql-injection
}

func ginUsers(c *gin.Context) {
	db.Query("SELECT * FROM users ORDER BY " + c.Query("sort")) // FLAW sql-injection
	var input struct{ Name string }
	if err := c.ShouldBindJSON(&input); err != nil {
		return
	}
	db.Exec("DELETE FROM users WHERE name = '" + input.Name + "'") // FLAW sql-injection
}

func convert(w http.ResponseWriter, r *http.Request) {
	file := r.FormValue("file")
	exec.Command("sh", "-c", "convert "+file+" out.png").Run()        // FLAW command-injection
	exec.CommandContext(r.Context(), "/bin/bash", "-c", file).Run()   // FLAW command-injection
	exec.Command(r.URL.Query().Get("tool"), "--version").CombinedOutput() // FLAW command-injection
}

func files(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	os.Open("/srv/files/" + name)                         // FLAW path-traversal
	os.ReadFile(filepath.Join("/srv/files", name))        // FLAW path-traversal
	http.ServeFile(w, r, filepath.Join("/srv/www", name)) // FLAW path-traversal
}

func fetch(w http.ResponseWriter, r *http.Request) {
	var body struct{ URL string }
	json.NewDecoder(r.Body).Decode(&body)
	http.Get(body.URL)                                                 // FLAW ssrf
	http.Get("http://" + r.FormValue("host") + "/status")              // FLAW ssrf
	req, _ := http.NewRequest("GET", r.URL.Query().Get("url"), nil)    // FLAW ssrf
	client := &http.Client{}
	client.Do(req)
	client.Get(body.URL) // FLAW ssrf
}

func unverified() *http.Client {
	config := &tls.Config{}
	config.InsecureSkipVerify = true // FLAW tls-verification-off
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // FLAW tls-verification-off
	}}
}

func store(password string, salt string) {
	md5.Sum([]byte(password))         // FLAW weak-password-hash
	sha1.Sum([]byte(salt + password)) // FLAW weak-password-hash
	hash := sha1.New()
	io.WriteString(hash, password) // FLAW weak-password-hash
	digest := md5.New()
	digest.Write([]byte(password)) // FLAW weak-password-hash
}
