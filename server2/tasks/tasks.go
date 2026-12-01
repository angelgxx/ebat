package tasks

import (
	"encoding/json"
	"time"

	"server/db"
)

func TaskAdd(agentID string, task map[string]any) error {
	raw, err := json.Marshal(task)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = db.DB.Exec(
		"INSERT INTO tasks (agent_id, payload, created) VALUES (?, ?, ?)",
		agentID, string(raw), now,
	)
	return err
}

func TasksPop(agentID string) ([]map[string]any, error) {
	tx, err := db.DB.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(
		"SELECT id, payload FROM tasks WHERE agent_id = ? ORDER BY id ASC",
		agentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []int64
	tasks := make([]map[string]any, 0)

	for rows.Next() {
		var id int64
		var payloadStr string
		if err := rows.Scan(&id, &payloadStr); err != nil {
			return nil, err
		}

		var item map[string]any
		if err := json.Unmarshal([]byte(payloadStr), &item); err != nil {
			return nil, err
		}
		tasks = append(tasks, item)
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if len(ids) > 0 {
		for _, id := range ids {
			if _, err := tx.Exec("DELETE FROM tasks WHERE id = ?", id); err != nil {
				return nil, err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return tasks, nil
}
