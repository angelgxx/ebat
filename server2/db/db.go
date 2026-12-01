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
    );
    CREATE TABLE IF NOT EXISTS tasks (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id    TEXT NOT NULL,
        payload     TEXT NOT NULL,
        created     INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_tasks_agent_id ON tasks(agent_id);
    CREATE TABLE IF NOT EXISTS results (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id    TEXT NOT NULL,
        output      TEXT,
        created     INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_results_agent_id ON results(agent_id);`
	_, err = DB.Exec(schema)
	return err
}

type Agent struct {
	ID       string
	Info     string
	Created  int64
	LastSeen int64
	IP       string
}

func AgentList() ([]Agent, error) {
	rows, err := DB.Query("SELECT id, info, created, last_seen, ip FROM agents ORDER BY last_seen DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var agents []Agent
	for rows.Next() {
		var a Agent
		var info sql.NullString
		var ip sql.NullString

		if err := rows.Scan(&a.ID, &info, &a.Created, &a.LastSeen, &ip); err != nil {
			return nil, err
		}
		if info.Valid {
			a.Info = info.String
		}
		if ip.Valid {
			a.IP = ip.String
		}
		agents = append(agents, a)
	}

	return agents, rows.Err()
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

func AgentTouch(id, ip string) error {
	now := time.Now().Unix()
	var nullIP sql.NullString
	if ip != "" {
		nullIP = sql.NullString{String: ip, Valid: true}
	}

	_, err := DB.Exec(
		"UPDATE agents SET last_seen = ?, ip = COALESCE(?, ip) WHERE id = ?",
		now, nullIP, id,
	)
	return err
}

func ResultAdd(agentID, output string) error {
	now := time.Now().Unix()
	_, err := DB.Exec(
		"INSERT INTO results (agent_id, output, created) VALUES (?, ?, ?)",
		agentID, output, now,
	)
	return err
}
