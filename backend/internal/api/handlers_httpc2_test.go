package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The editor's Save button must fail loudly on a body without config.name
// (400, not a confusing 500 from the teamserver).
func TestSaveHTTPC2ProfileValidatesName(t *testing.T) {
	cases := []string{
		`{}`,
		`{"config":{}}`,
		`{"config":{"Name":""}}`,
		`{"overwrite":true}`,
	}
	for _, body := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/http-c2-profiles", strings.NewReader(body))
		(&Server{}).handleSaveHTTPC2Profile(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s -> %d, want 400", body, rec.Code)
		}
	}
}

func TestSaveHTTPC2ProfileInvalidJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/http-c2-profiles", strings.NewReader("{not json"))
	(&Server{}).handleSaveHTTPC2Profile(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d, want 400", rec.Code)
	}
}
