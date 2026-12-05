package ledger

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
)

func Entries(db *sql.DB, account string) (*sql.Rows, error) {
	return db.Query(fmt.Sprintf("SELECT id, amount FROM entries WHERE account = '%s'", account))
}

func EntriesSafe(db *sql.DB, account string) (*sql.Rows, error) {
	return db.Query("SELECT id, amount FROM entries WHERE account = $1", account)
}

func Fingerprint(record []byte) [16]byte {
	return md5.Sum(record)
}

func PartnerClient() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}
