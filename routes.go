package api

import (
	"database/sql"
	"net/http"
)

func Register(mux *http.ServeMux, db *sql.DB) {
	mux.HandleFunc("/", home)
	mux.HandleFunc("/health", health)

	// Intentionally vulnerable endpoints for security testing:
	mux.HandleFunc("/exec", execHandler)        // command injection
	mux.HandleFunc("/user", userByName(db))     // SQL injection
	mux.HandleFunc("/fetch", fetchURL)          // SSRF
	mux.HandleFunc("/read", readFile)           // path traversal
	mux.HandleFunc("/login", loginInsecure(db)) // hardcoded secret + weak auth
}
