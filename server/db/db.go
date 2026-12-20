package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

var DB *sql.DB
var dbPath string

// Path returns the absolute path of the SQLite database in use.
func Path() string { return dbPath }

func Init(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	dbPath = abs

	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return fmt.Errorf("create db dir %s: %w", filepath.Dir(abs), err)
	}

	// Fail early and clearly if the DB is not writable (for example an old
	// root-owned c2.db next to the binary while the server runs as a normal
	// user). Previously sql.Open succeeded and every write failed later with
	// "attempt to write a readonly database".
	f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return fmt.Errorf("database %s is not writable: %w (fix ownership/permissions or set C2_DB to a writable path)", abs, err)
	}
	_ = f.Close()

	dsn := "file:" + filepath.ToSlash(abs) + "?_busy_timeout=5000&_journal_mode=WAL"
	DB, err = sql.Open("sqlite3", dsn)
	if err != nil {
		return err
	}
	DB.SetMaxOpenConns(1)

	_, err = DB.Exec("PRAGMA busy_timeout = 5000;")
	if err != nil {
		return fmt.Errorf("sqlite busy_timeout: %w", err)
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
    CREATE INDEX IF NOT EXISTS idx_results_agent_id ON results(agent_id);

    CREATE TABLE IF NOT EXISTS listeners (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT UNIQUE NOT NULL,
        host        TEXT NOT NULL,
        port        INTEGER NOT NULL,
        protocol    TEXT NOT NULL DEFAULT 'https',
        cert_file   TEXT,
        key_file    TEXT,
        status      TEXT NOT NULL DEFAULT 'stopped',
        created     INTEGER NOT NULL,
        started_at  INTEGER DEFAULT 0,
        stopped_at  INTEGER DEFAULT 0,
        error_msg   TEXT DEFAULT ''
    );

    -- Глобальные задачи: рассылаются каждому агенту ровно один раз
    -- (в т.ч. новым, зарегистрировавшимся позже). dedupe_hash — чтобы
    -- при старте сервера не дублировать одну и ту же задачу.
    CREATE TABLE IF NOT EXISTS global_tasks (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        payload     TEXT NOT NULL,
        dedupe_hash TEXT NOT NULL UNIQUE,
        created     INTEGER NOT NULL
    );

    -- Учёт доставки глобальной задачи конкретному агенту.
    CREATE TABLE IF NOT EXISTS global_delivered (
        task_id     INTEGER NOT NULL,
        agent_id    TEXT NOT NULL,
        created     INTEGER NOT NULL,
        PRIMARY KEY (task_id, agent_id)
    );`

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

type Result struct {
	ID      int64  `json:"id"`
	AgentID string `json:"agent_id"`
	Output  string `json:"output"`
	Created int64  `json:"created"`
}

func ResultList(agentID string) ([]Result, error) {
	rows, err := DB.Query(
		"SELECT id, agent_id, output, created FROM results WHERE agent_id = ? ORDER BY id ASC",
		agentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []Result
	for rows.Next() {
		var r Result
		if err := rows.Scan(&r.ID, &r.AgentID, &r.Output, &r.Created); err != nil {
			return nil, err
		}
		results = append(results, r)
	}
	return results, rows.Err()
}

func ClearAll() error {
	tx, err := DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec("DELETE FROM tasks"); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM agents"); err != nil {
		return err
	}
	tx.Exec("DELETE FROM sqlite_sequence WHERE name='tasks'")
	tx.Exec("DELETE FROM sqlite_sequence WHERE name='agents'")
	return tx.Commit()
}

type GlobalTask struct {
	ID         int64
	Payload    string
	DedupeHash string
	Created    int64
}

func GlobalTaskAdd(payloadJSON, dedupeHash string) (int64, bool, error) {
	now := time.Now().Unix()
	res, err := DB.Exec(
		"INSERT OR IGNORE INTO global_tasks (payload, dedupe_hash, created) VALUES (?, ?, ?)",
		payloadJSON, dedupeHash, now,
	)
	if err != nil {
		return 0, false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {

		var id int64
		_ = DB.QueryRow("SELECT id FROM global_tasks WHERE dedupe_hash = ?", dedupeHash).Scan(&id)
		return id, false, nil
	}
	id, _ := res.LastInsertId()
	return id, true, nil
}

func GlobalTasksPending(agentID string) ([]map[string]any, error) {
	rows, err := DB.Query(
		`SELECT g.id, g.payload FROM global_tasks g
         WHERE NOT EXISTS (
             SELECT 1 FROM global_delivered d
             WHERE d.task_id = g.id AND d.agent_id = ?
         )
         ORDER BY g.id ASC`, agentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type pending struct {
		id      int64
		payload string
	}
	var list []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.payload); err != nil {
			return nil, err
		}
		list = append(list, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	out := make([]map[string]any, 0, len(list))
	for _, p := range list {

		_, err := DB.Exec(
			"INSERT OR IGNORE INTO global_delivered (task_id, agent_id, created) VALUES (?, ?, ?)",
			p.id, agentID, now,
		)
		if err != nil {
			return nil, err
		}
		var item map[string]any
		if err := json.Unmarshal([]byte(p.payload), &item); err != nil {
			continue
		}
		out = append(out, item)
	}
	return out, nil
}

func GlobalTaskList() ([]GlobalTask, error) {
	rows, err := DB.Query("SELECT id, payload, dedupe_hash, created FROM global_tasks ORDER BY id ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []GlobalTask
	for rows.Next() {
		var g GlobalTask
		if err := rows.Scan(&g.ID, &g.Payload, &g.DedupeHash, &g.Created); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func GlobalTaskClear() error {
	if _, err := DB.Exec("DELETE FROM global_tasks"); err != nil {
		return err
	}
	_, err := DB.Exec("DELETE FROM global_delivered")
	return err
}

type Listener struct {
	ID        int64
	Name      string
	Host      string
	Port      int
	Protocol  string
	CertFile  string
	KeyFile   string
	Status    string
	Created   int64
	StartedAt int64
	StoppedAt int64
	ErrorMsg  string
}

func ListenerCreate(name, host string, port int, protocol, cert, key string) (int64, error) {
	if name == "" {
		return 0, fmt.Errorf("name is required")
	}
	if host == "" {
		return 0, fmt.Errorf("host is required")
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port: %d", port)
	}
	protocol = strings.ToLower(protocol)
	if protocol != "http" && protocol != "https" {
		return 0, fmt.Errorf("invalid protocol: %s (use http or https)", protocol)
	}

	var one int
	err := DB.QueryRow("SELECT 1 FROM listeners WHERE name = ?", name).Scan(&one)
	if err == nil {
		return 0, fmt.Errorf("listener with name %q already exists", name)
	}
	if err != sql.ErrNoRows {
		return 0, err
	}

	err = DB.QueryRow("SELECT 1 FROM listeners WHERE host = ? AND port = ?", host, port).Scan(&one)
	if err == nil {
		return 0, fmt.Errorf("listener on %s:%d already exists", host, port)
	}
	if err != sql.ErrNoRows {
		return 0, err
	}

	if protocol == "https" {
		if cert == "" || key == "" {
			return 0, fmt.Errorf("https requires cert and key")
		}
		if _, err := os.Stat(cert); err != nil {
			return 0, fmt.Errorf("cert file not found: %s", cert)
		}
		if _, err := os.Stat(key); err != nil {
			return 0, fmt.Errorf("key file not found: %s", key)
		}
	} else {
		cert = ""
		key = ""
	}

	now := time.Now().Unix()
	res, err := DB.Exec(
		`INSERT INTO listeners
         (name, host, port, protocol, cert_file, key_file, status, created)
         VALUES (?, ?, ?, ?, ?, ?, 'stopped', ?)`,
		name, host, port, protocol, cert, key, now,
	)
	if err != nil {
		return 0, err
	}

	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}

	return id, nil
}

func ListenerGetByName(name string) (*Listener, error) {
	var l Listener

	err := DB.QueryRow(
		`SELECT id, name, host, port, protocol, cert_file, key_file,
                status, created, started_at, stopped_at, error_msg
         FROM listeners WHERE name = ?`,
		name,
	).Scan(
		&l.ID, &l.Name, &l.Host, &l.Port, &l.Protocol,
		&l.CertFile, &l.KeyFile, &l.Status,
		&l.Created, &l.StartedAt, &l.StoppedAt, &l.ErrorMsg,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &l, nil
}

func ListenerGetByID(id int64) (*Listener, error) {
	var l Listener

	err := DB.QueryRow(
		`SELECT id, name, host, port, protocol, cert_file, key_file,
                status, created, started_at, stopped_at, error_msg
         FROM listeners WHERE id = ?`,
		id,
	).Scan(
		&l.ID, &l.Name, &l.Host, &l.Port, &l.Protocol,
		&l.CertFile, &l.KeyFile, &l.Status,
		&l.Created, &l.StartedAt, &l.StoppedAt, &l.ErrorMsg,
	)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	return &l, nil
}

func ListenerList() ([]Listener, error) {
	rows, err := DB.Query(
		`SELECT id, name, host, port, protocol, cert_file, key_file,
                status, created, started_at, stopped_at, error_msg
         FROM listeners ORDER BY id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var result []Listener
	for rows.Next() {
		var l Listener
		if err := rows.Scan(
			&l.ID, &l.Name, &l.Host, &l.Port, &l.Protocol,
			&l.CertFile, &l.KeyFile, &l.Status,
			&l.Created, &l.StartedAt, &l.StoppedAt, &l.ErrorMsg,
		); err != nil {
			return nil, err
		}
		result = append(result, l)
	}

	if err := rows.Err(); err != nil {
		return nil, err
	}

	return result, nil
}

func ListenerUpdateStatus(id int64, status, errorMsg string) error {
	now := time.Now().Unix()

	switch status {
	case "active":
		_, err := DB.Exec(
			`UPDATE listeners SET status = ?, started_at = ?, stopped_at = 0, error_msg = '' WHERE id = ?`,
			status, now, id,
		)
		return err

	case "stopped":
		_, err := DB.Exec(
			`UPDATE listeners SET status = ?, stopped_at = ?, error_msg = '' WHERE id = ?`,
			status, now, id,
		)
		return err

	case "error":
		_, err := DB.Exec(
			`UPDATE listeners SET status = ?, stopped_at = ?, error_msg = ? WHERE id = ?`,
			status, now, errorMsg, id,
		)
		return err

	default:
		_, err := DB.Exec(
			`UPDATE listeners SET status = ?, error_msg = ? WHERE id = ?`,
			status, errorMsg, id,
		)
		return err
	}
}

func ListenerDelete(id int64) error {
	_, err := DB.Exec("DELETE FROM listeners WHERE id = ?", id)
	return err
}

func ListenerExists(name string) bool {
	var one int
	err := DB.QueryRow("SELECT 1 FROM listeners WHERE name = ?", name).Scan(&one)
	return err == nil
}
