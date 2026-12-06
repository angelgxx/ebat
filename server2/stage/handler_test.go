package stage

import (
	"bytes"
	"net/http/httptest"
	"os"
	"testing"
)

// Проверяет, что HTTP-обработчик отдаёт image/jpeg и валидное тело с маркером.
func TestHandlerServesImage(t *testing.T) {
	dir := t.TempDir()
	if err := Init(dir); err != nil {
		t.Fatal(err)
	}
	// сбрасываем кэш между тестами
	cacheOK = false

	if err := os.WriteFile(PayloadPath(), bytes.Repeat([]byte("PAYLOAD!"), 100), 0o644); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/img/logo.jpg", nil)
	Handler(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "image/jpeg" {
		t.Fatalf("content-type = %q", ct)
	}
	body := rec.Body.Bytes()
	if !bytes.HasPrefix(body, []byte{0xFF, 0xD8, 0xFF}) {
		t.Fatal("body is not a JPEG")
	}
	if !bytes.Contains(body, []byte(Marker)) {
		t.Fatal("body has no <<PAYLOAD>> marker")
	}
}
