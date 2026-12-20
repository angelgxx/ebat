package api

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type buildJob struct {
	mu       sync.Mutex
	ID       string
	Kind     string
	Status   string
	Output   string
	Result   map[string]any
	Error    string
	Started  time.Time
	Finished time.Time
}

func (j *buildJob) Write(p []byte) (int, error) {
	j.mu.Lock()
	j.Output += string(p)
	j.mu.Unlock()
	return len(p), nil
}

func (j *buildJob) snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := map[string]any{
		"id":      j.ID,
		"kind":    j.Kind,
		"status":  j.Status,
		"output":  j.Output,
		"started": j.Started.Unix(),
	}
	if !j.Finished.IsZero() {
		out["finished"] = j.Finished.Unix()
	}
	if j.Result != nil {
		out["result"] = j.Result
	}
	if j.Error != "" {
		out["error"] = j.Error
	}
	return out
}

var (
	jobsMu sync.Mutex
	jobs   = map[string]*buildJob{}
	active = map[string]bool{}
)

func newJobID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return time.Now().Format("20060102150405.000000000")
	}
	return hex.EncodeToString(b[:])
}

func acquireKind(kind string) bool {
	jobsMu.Lock()
	defer jobsMu.Unlock()
	if active[kind] {
		return false
	}
	active[kind] = true
	cutoff := time.Now().Add(-30 * time.Minute)
	for id, j := range jobs {
		j.mu.Lock()
		fin := j.Finished
		j.mu.Unlock()
		if !fin.IsZero() && fin.Before(cutoff) {
			delete(jobs, id)
		}
	}
	return true
}

func releaseKind(kind string) {
	jobsMu.Lock()
	delete(active, kind)
	jobsMu.Unlock()
}

func startBuildJob(kind string, fn func(io.Writer) (map[string]any, error)) (string, bool) {
	if !acquireKind(kind) {
		return "", false
	}
	id := newJobID()
	job := &buildJob{ID: id, Kind: kind, Status: "running", Started: time.Now()}
	jobsMu.Lock()
	jobs[id] = job
	jobsMu.Unlock()

	go func() {
		defer releaseKind(kind)
		result, err := fn(job)
		job.mu.Lock()
		job.Finished = time.Now()
		if err != nil {
			job.Status = "error"
			job.Error = err.Error()
		} else {
			job.Status = "done"
			if result == nil {
				result = map[string]any{}
			}
			job.Result = result
		}
		job.mu.Unlock()
	}()
	return id, true
}

func getBuildJob(id string) *buildJob {
	jobsMu.Lock()
	defer jobsMu.Unlock()
	return jobs[id]
}

// respondBuild runs a build either asynchronously (default, returns job_id) or
// synchronously when ?sync=1 is passed. Async builds avoid long-held HTTP
// requests that can be dropped by proxies/browsers during compilation.
func (s *Server) respondBuild(w http.ResponseWriter, r *http.Request, kind string, fn func(io.Writer) (map[string]any, error)) {
	syncMode := r.URL.Query().Get("sync")
	if syncMode == "1" || syncMode == "true" {
		if !acquireKind(kind) {
			fail(w, http.StatusConflict, "build already running: "+kind)
			return
		}
		defer releaseKind(kind)
		var buf bytes.Buffer
		result, err := fn(&buf)
		out := buf.String()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"ok": false, "error": err.Error(), "output": out,
			})
			return
		}
		if result == nil {
			result = map[string]any{}
		}
		result["ok"] = true
		result["output"] = out
		writeJSON(w, http.StatusOK, result)
		return
	}

	id, ok := startBuildJob(kind, fn)
	if !ok {
		fail(w, http.StatusConflict, "build already running: "+kind)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "job_id": id, "status": "running",
	})
}

func (s *Server) buildJobStatus(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		fail(w, http.StatusBadRequest, "id is required")
		return
	}
	job := getBuildJob(id)
	if job == nil {
		fail(w, http.StatusNotFound, "job not found")
		return
	}
	writeJSON(w, http.StatusOK, job.snapshot())
}
