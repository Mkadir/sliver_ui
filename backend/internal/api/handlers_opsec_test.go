package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"sliverui/internal/manifest"
	"sliverui/internal/sliver"
)

// HTTP(S) is the only transport that carries an HTTP C2 profile; the rest
// ignore the field entirely.
func TestHTTPProtocolsAndAutoBlend(t *testing.T) {
	mk := func(protocol, profile string) *sliver.GenerateRequest {
		req := &sliver.GenerateRequest{Name: "lab-1", HTTPC2Profile: profile}
		req.C2 = append(req.C2, struct {
			Address  string `json:"address"`
			Protocol string `json:"protocol"`
		}{Address: "example.com:443", Protocol: protocol})
		return req
	}
	if httpProtocols(mk("mtls", "")) {
		t.Error("mtls is not an HTTP transport")
	}
	for _, p := range []string{"http", "HTTPS", " https "} {
		if !httpProtocols(mk(p, "")) {
			t.Errorf("%q should count as HTTP", p)
		}
	}
	for _, profile := range []string{"", "default", "DEFAULT", " Default "} {
		if !needsAutoBlend(mk("https", profile)) {
			t.Errorf("profile %q must trigger auto-blend", profile)
		}
	}
	for _, profile := range []string{"blend-updater-abc", "ms-update"} {
		if needsAutoBlend(mk("https", profile)) {
			t.Errorf("explicit profile %q must be respected", profile)
		}
	}
	if needsAutoBlend(mk("mtls", "")) {
		t.Error("mtls never needs an HTTP profile")
	}
}

func TestOpsecScoreEndpoint(t *testing.T) {
	t.Setenv("SLIVER_IMPLANT_PROFILE", "lite")
	srv := New()
	body := `{"protocols":["https"],"interval":5,"jitter":0,"beacon":true,"format":"exe","debug":true,"http_c2_profile":"default"}`
	rec := httptest.NewRecorder()
	srv.handleOpsecScore(rec, httptest.NewRequest(http.MethodPost, "/api/opsec/score", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var rep struct {
		Score    int    `json:"score"`
		Level    string `json:"level"`
		Findings []struct {
			ID    string `json:"id"`
			Level string `json:"level"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Score >= 60 || rep.Level != "poor" {
		t.Fatalf("report = %+v", rep)
	}
	ids := map[string]bool{}
	for _, f := range rep.Findings {
		ids[f.ID] = true
	}
	for _, want := range []string{"http-profile-stock", "interval-fast", "jitter-low", "debug-build"} {
		if !ids[want] {
			t.Errorf("missing finding %q", want)
		}
	}
}

// The audit trail distinguishes the loud actions (layer 5): process dump, token
// theft, injection and remote service creation get a HIGH-NOISE tag so "why did
// this host light up" is answerable from the log alone.
func TestIsHighNoise(t *testing.T) {
	for _, p := range []string{
		"/api/sessions/abc/process-dump",
		"/api/sessions/abc/getsystem",
		"/api/sessions/abc/psexec",
		"/api/sessions/abc/make-token",
		"/api/sessions/abc/migrate",
		"/api/sessions/abc/spawn-dll",
	} {
		if !isHighNoise(p) {
			t.Errorf("%q should be HIGH-NOISE", p)
		}
	}
	for _, p := range []string{
		"/api/sessions",
		"/api/sessions/abc/exec",
		"/api/builders",
		"/api/sessions/abc/ifconfig",
		"/api/opsec/score",
	} {
		if isHighNoise(p) {
			t.Errorf("%q must not be HIGH-NOISE", p)
		}
	}
}

func TestStage0HardeningEndpoint(t *testing.T) {
	srv := New()
	body := `{"primitive":"powershell-download","download":"browser","from_temp":true,"staged":true}`
	rec := httptest.NewRecorder()
	srv.handleStage0Hardening(rec, httptest.NewRequest(http.MethodPost, "/api/stage0/hardening", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Report struct {
			Risk     string   `json:"risk"`
			Findings []string `json:"findings"`
		} `json:"report"`
		Presets []struct {
			ID   string `json:"id"`
			Risk string `json:"risk"`
		} `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Report.Risk != "high" {
		t.Fatalf("risk = %q", out.Report.Risk)
	}
	joined := strings.Join(out.Report.Findings, "\n")
	for _, want := range []string{"4104", "Mark-of-the-Web", "%TEMP%"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %v", want, out.Report.Findings)
		}
	}
	if len(out.Presets) < 4 || out.Presets[0].Risk != "low" {
		t.Fatalf("presets = %+v", out.Presets)
	}
}

func TestBuildManifestEndpoint(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SLIVER_UI_DATA", dir)
	srv := New()

	list := func() []manifest.Entry {
		rec := httptest.NewRecorder()
		srv.handleBuildManifest(rec, httptest.NewRequest(http.MethodGet, "/api/build-manifest?limit=10", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		var got struct {
			Builds []manifest.Entry `json:"builds"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got.Builds
	}

	if got := list(); len(got) != 0 {
		t.Fatalf("empty manifest = %+v", got)
	}
	// A successful generate is recorded by the handler path.
	recordBuild(&sliver.GenerateRequest{
		Name: "lab-1", OS: "windows", Arch: "amd64", Format: "exe",
		Interval: 60, Jitter: 30, IsBeacon: true, HTTPC2Profile: "blend-updater-abc",
	}, map[string]any{"sha256": "abc123", "size": float64(8281600)})

	got := list()
	if len(got) != 1 {
		t.Fatalf("manifest = %+v", got)
	}
	e := got[0]
	if e.Name != "lab-1" || e.SHA256 != "abc123" || e.Size != 8281600 || e.Score == 0 || e.Level == "" {
		t.Fatalf("entry = %+v", e)
	}
	if e.TrimProfile == "" {
		t.Fatal("trim profile should be recorded")
	}
}
