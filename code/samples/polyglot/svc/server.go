package ledger

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
)

var db *sql.DB

func Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /entries", requireStaff(listEntries))
	mux.HandleFunc("GET /statements", downloadStatement)
}

func listEntries(w http.ResponseWriter, r *http.Request) {
	account := r.URL.Query().Get("account")
	rows, err := Entries(db, account)
	if err != nil {
		http.Error(w, "lookup failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	json.NewEncoder(w).Encode(map[string]string{"account": account})
}

func downloadStatement(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	data, err := os.ReadFile("/var/statements/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Write(data)
}
