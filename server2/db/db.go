package db

import (
	"database/sql"
	"encoding/json"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

var DB *sql.DB

func Init(path string) error {
	var err error
	DB, err = sql.Open("sqlite3", path)
	if err != nil {
		return err
	}

	schema := `
    CREATE TABLE IF NOT EXISTS agents (
        id          TEXT PRIMARY KEY,
        info        TEXT,
        created     INTEGER,
        last_seen   INTEGER,
        ip          TEXT
    );`
	_, err = DB.Exec(schema)
	return err
}

func AgentExists(id string) bool {
	var one int
	err := DB.QueryRow("SELECT 1 FROM agents WHERE id = ?", id).Scan(&one)
	return err == nil
}

func AgentCreate(id string, info map[string]interface{}, ip string) error {
	now := time.Now().Unix()
	infoJSON, _ := json.Marshal(info)
	_, err := DB.Exec(
		"INSERT INTO agents (id, info, created, last_seen, ip) VALUES (?, ?, ?, ?, ?)",
		id, string(infoJSON), now, now, ip,
	)
	return err
}

func AgentUpdateInfo(id string, info map[string]interface{}, ip string) error {
	now := time.Now().Unix()

	var oldInfoStr sql.NullString
	err := DB.QueryRow("SELECT info FROM agents WHERE id = ?", id).Scan(&oldInfoStr)
	if err != nil {
		return err
	}

	old := make(map[string]interface{})
	if oldInfoStr.Valid && oldInfoStr.String != "" {
		json.Unmarshal([]byte(oldInfoStr.String), &old)
	}
	for k, v := range info {
		old[k] = v
	}

	merged, _ := json.Marshal(old)
	_, err = DB.Exec(
		"UPDATE agents SET info = ?, last_seen = ?, ip = COALESCE(?, ip) WHERE id = ?",
		string(merged), now, ip, id,
	)
	return err
}
