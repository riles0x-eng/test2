package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/you/blindguard-test-vuln/internal/util"
)

func home(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("blindguard test app (intentionally vulnerable)\n"))
}

func health(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// /exec?cmd=ls%20-la
// Intentionally vulnerable: executes user-controlled shell command.
func execHandler(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	if cmd == "" {
		http.Error(w, "missing cmd", http.StatusBadRequest)
		return
	}

	out, err := exec.Command("sh", "-c", cmd).CombinedOutput()
	if err != nil {
		http.Error(w, fmt.Sprintf("exec error: %v\n%s", err, string(out)), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(out)
}

// /user?name=' OR 1=1 --
// Intentionally vulnerable: string concatenation SQL.
func userByName(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if name == "" {
			http.Error(w, "missing name", http.StatusBadRequest)
			return
		}

		q := fmt.Sprintf("SELECT id, name, role FROM users WHERE name = '%s' LIMIT 50", name) // SQLi
		rows, err := db.Query(q)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer rows.Close()

		type user struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
			Role string `json:"role"`
		}

		var out []user
		for rows.Next() {
			var u user
			if err := rows.Scan(&u.ID, &u.Name, &u.Role); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			out = append(out, u)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}

// /fetch?url=http://example.com
// Intentionally vulnerable: SSRF (no allowlist, no IP block, no scheme checks).
func fetchURL(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("url")
	if raw == "" {
		http.Error(w, "missing url", http.StatusBadRequest)
		return
	}

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(raw) // SSRF
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer resp.Body.Close()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.Copy(w, resp.Body)
}

// /read?path=../../../../etc/hosts
// Intentionally vulnerable: path traversal (no base dir enforcement).
func readFile(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("path")
	if p == "" {
		http.Error(w, "missing path", http.StatusBadRequest)
		return
	}

	// Makes it look "normalized" but still allows traversal if attacker controls input.
	clean := filepath.Clean(p)

	b, err := os.ReadFile(clean) // traversal
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(b)
}

// /login {"name":"alice","password":"alice"}
// Intentionally weak: plaintext password check + hardcoded JWT-like secret.
func loginInsecure(db *sql.DB) http.HandlerFunc {
	type req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}

	// Hardcoded secret (intentionally bad).
	const tokenSecret = "super-secret-token-key-DO-NOT-DO-THIS"

	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}

		var body req
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}

		body.Name = strings.TrimSpace(body.Name)
		body.Password = strings.TrimSpace(body.Password)

		// Intentionally weak: compares plaintext password stored in DB.
		var stored string
		err := db.QueryRow("SELECT password FROM users WHERE name = ?", body.Name).Scan(&stored)
		if err != nil {
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}
		if stored != body.Password {
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}

		// Fake token (not real JWT): demonstrates secret exposure + weak token creation.
		token := util.SignLikeJWT(body.Name, tokenSecret)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"token": token,
		})
	}
}
