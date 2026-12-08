package db

import (
	"encoding/json"
	"testing"
)

func setupGlobalDB(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := Init(dir + "/test.db"); err != nil {
		t.Fatal(err)
	}
}

func TestGlobalTaskDeliveryOncePerAgent(t *testing.T) {
	setupGlobalDB(t)

	payload := `{"shell":{"action":"exec","data":"whoami"}}`
	id, isNew, err := GlobalTaskAdd(payload, "h1")
	if err != nil {
		t.Fatal(err)
	}
	if !isNew {
		t.Fatal("first add must be new")
	}

	id2, isNew2, _ := GlobalTaskAdd(payload, "h1")
	if isNew2 || id2 != id {
		t.Fatalf("dedupe failed: id=%d isNew=%v", id2, isNew2)
	}

	got, err := GlobalTasksPending("agent-A")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("agent A first beacon: want 1 task, got %d", len(got))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(payload), &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := got[0]["shell"]; !ok {
		t.Fatalf("unexpected payload: %v", got[0])
	}

	got, err = GlobalTasksPending("agent-A")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("agent A second beacon: want 0, got %d", len(got))
	}

	got, err = GlobalTasksPending("agent-B")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("agent B first beacon: want 1, got %d", len(got))
	}

	GlobalTaskAdd(`{"shell":{"action":"stop"}}`, "h2")
	gotA, _ := GlobalTasksPending("agent-A")
	if len(gotA) != 1 {
		t.Fatalf("agent A after new task: want 1, got %d", len(gotA))
	}
	gotB, _ := GlobalTasksPending("agent-B")
	if len(gotB) != 1 {
		t.Fatalf("agent B after new task: want 1, got %d", len(gotB))
	}
}

func TestGlobalTaskListAndClear(t *testing.T) {
	setupGlobalDB(t)
	GlobalTaskAdd(`{"a":1}`, "x")
	GlobalTaskAdd(`{"b":2}`, "y")

	list, err := GlobalTaskList()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("list: want 2, got %d", len(list))
	}

	if err := GlobalTaskClear(); err != nil {
		t.Fatal(err)
	}
	list, _ = GlobalTaskList()
	if len(list) != 0 {
		t.Fatalf("after clear: want 0, got %d", len(list))
	}

	GlobalTaskAdd(`{"c":3}`, "z")
	got, _ := GlobalTasksPending("agent-A")
	if len(got) != 1 {
		t.Fatalf("after clear+add: want 1, got %d", len(got))
	}
}
