package api

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// tinyPE builds a minimal PE32+ image (no resources) for the inspect handler.
func tinyPE() []byte {
	b := make([]byte, 0x400)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	bin := b[0x44:]
	binary.LittleEndian.PutUint16(bin[0:], 0x8664)
	binary.LittleEndian.PutUint16(bin[2:], 1)
	binary.LittleEndian.PutUint16(bin[16:], 0xF0)
	opt := b[0x58:]
	binary.LittleEndian.PutUint16(opt[0:], 0x20b)
	binary.LittleEndian.PutUint16(opt[68:], 3)
	copy(b[0x58+0xF0:], ".rsrc")
	copy(b[0x200:], "x")
	return b
}

func postInspect(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	srv := New()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/spoof/inspect", strings.NewReader(body))
	srv.handleSpoofInspect(rec, req)
	return rec
}

func TestSpoofInspectValidation(t *testing.T) {
	if rec := postInspect(t, `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty body = %d", rec.Code)
	}
	if rec := postInspect(t, `{"data_b64":"!!!!"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad base64 = %d", rec.Code)
	}
	notPE := base64.StdEncoding.EncodeToString([]byte("just text"))
	if rec := postInspect(t, `{"data_b64":"`+notPE+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("non-PE = %d", rec.Code)
	}
}

func TestSpoofInspectReportsDonor(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString(tinyPE())
	rec := postInspect(t, `{"data_b64":"`+b64+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var rep struct {
		IsPE     bool     `json:"is_pe"`
		Machine  string   `json:"machine"`
		Warnings []string `json:"warnings"`
		Version  struct {
			Found bool `json:"found"`
		} `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.IsPE || rep.Machine != "amd64" {
		t.Fatalf("report = %+v", rep)
	}
	// No .rsrc in this fixture: the UI must warn before the operator clones nothing.
	joined := strings.Join(rep.Warnings, "\n")
	if !strings.Contains(joined, "no .rsrc") || !strings.Contains(joined, "no RT_VERSION") {
		t.Fatalf("warnings = %v", rep.Warnings)
	}
	if rep.Version.Found {
		t.Fatal("fixture has no version resource")
	}
}
