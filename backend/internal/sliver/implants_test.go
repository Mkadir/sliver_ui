package sliver

import (
	"strings"
	"testing"
)

func TestBuildImplantConfigBeaconDurations(t *testing.T) {
	cfg := buildImplantConfig(&GenerateRequest{
		OS:       "windows",
		Arch:     "amd64",
		Format:   "shellcode",
		IsBeacon: true,
		Interval: 60,
		Jitter:   20,
	}, true)
	wantI := durationSeconds(60)
	wantJ := durationSeconds(20)
	if cfg.BeaconInterval != wantI || cfg.BeaconJitter != wantJ {
		t.Fatalf("beacon duration = %d/%d, want %d/%d (nanoseconds)", cfg.BeaconInterval, cfg.BeaconJitter, wantI, wantJ)
	}
	view := configToView(cfg, "lab")
	if view.Interval != 60 || view.Jitter != 20 || view.BeaconInt != 60 || view.BeaconJit != 20 {
		t.Fatalf("view still in nanos: %+v", view)
	}
}

func TestBuildImplantConfigSessionReconnect(t *testing.T) {
	cfg := buildImplantConfig(&GenerateRequest{OS: "windows", Interval: 45, IsBeacon: false}, false)
	if cfg.ReconnectInterval != durationSeconds(45) {
		t.Fatalf("reconnect = %d", cfg.ReconnectInterval)
	}
}

// Sliver's own 1000 default kills an implant after ~17 h without the
// teamserver (a switched-off lab laptop). The UI leaves the field alone, so the
// backend default must keep implants retrying far longer; an explicit value wins.
func TestBuildImplantConfigMaxConnectionErrors(t *testing.T) {
	def := buildImplantConfig(&GenerateRequest{OS: "windows", IsBeacon: true}, true)
	if def.MaxConnectionErrors != uint32(defaultMaxConnectionErrors) {
		t.Fatalf("default = %d, want %d", def.MaxConnectionErrors, defaultMaxConnectionErrors)
	}
	if defaultMaxConnectionErrors <= 1000 {
		t.Fatalf("default %d must be above sliver's 1000", defaultMaxConnectionErrors)
	}
	explicit := buildImplantConfig(&GenerateRequest{OS: "windows", IsBeacon: true, MaxErrors: 7}, true)
	if explicit.MaxConnectionErrors != 7 {
		t.Fatalf("explicit = %d, want 7", explicit.MaxConnectionErrors)
	}
}

func TestBuildC2URL_WithScheme(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		{"mtls://1.2.3.4:8888", "mtls://1.2.3.4:8888"},
		{"https://example.com", "https://example.com"},
		{"dns://dns.example.com", "dns://dns.example.com"},
	}
	for _, tc := range cases {
		if got := buildC2URL(tc.addr, ""); got != tc.want {
			t.Errorf("buildC2URL(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

func TestNormalizeCanaryDomains(t *testing.T) {
	got := normalizeCanaryDomains([]string{" Example.COM.", "dns://foo.net", "example.com", " bar.org,baz.org "})
	want := []string{"example.com", "foo.net", "bar.org", "baz.org"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestBuildC2URL_WithoutScheme(t *testing.T) {
	cases := []struct {
		addr     string
		protocol string
		want     string
	}{
		{"1.2.3.4:8888", "mtls", "mtls://1.2.3.4:8888"},
		{"example.com:443", "https", "https://example.com:443"},
		{"1.2.3.4:80", "http", "http://1.2.3.4:80"},
		{"dns.example.com", "dns", "dns://dns.example.com"},
		{"1.2.3.4", "wireguard", "wg://1.2.3.4"},
		{"1.2.3.4:8888", "", "mtls://1.2.3.4:8888"},
		{"1.2.3.4:8888", "unknown", "mtls://1.2.3.4:8888"},
	}
	for _, tc := range cases {
		if got := buildC2URL(tc.addr, tc.protocol); got != tc.want {
			t.Errorf("buildC2URL(%q, %q) = %q, want %q", tc.addr, tc.protocol, got, tc.want)
		}
	}
}

func TestNewImplantResultSize(t *testing.T) {
	raw := make([]byte, 3*1024*1024)
	out := newImplantResult("lab.exe", raw, "windows", "amd64")
	if out["success"] != true || out["name"] != "lab.exe" {
		t.Fatalf("result = %+v", out)
	}
	if out["size"] != len(raw) {
		t.Fatalf("size = %v, want %d", out["size"], len(raw))
	}
	if out["data"] == "" {
		t.Fatal("base64 data missing")
	}
	if msg, _ := out["message"].(string); !strings.Contains(msg, "windows/amd64") || !strings.Contains(msg, "3.0 MB") {
		t.Fatalf("message = %q", msg)
	}
}

func TestNewImplantResultEmpty(t *testing.T) {
	out := newImplantResult("lab", nil, "linux", "amd64")
	if out["size"] != 0 || out["data"] != "" {
		t.Fatalf("result = %+v", out)
	}
}

func TestCollapseDuplicateExt(t *testing.T) {
	cases := []struct{ in, want string }{
		{"lab.exe.exe", "lab.exe"},
		{"lab.bin.bin", "lab.bin"},
		{"lab.exe", "lab.exe"},
		{"lab.tar.gz", "lab.tar.gz"},
		{"lab", "lab"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := collapseDuplicateExt(tc.in); got != tc.want {
			t.Errorf("collapseDuplicateExt(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHumanArtifactSize(t *testing.T) {
	cases := []struct {
		n    int
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{2048, "2.0 KB"},
		{3 * 1024 * 1024, "3.0 MB"},
	}
	for _, tc := range cases {
		if got := humanArtifactSize(tc.n); got != tc.want {
			t.Errorf("humanArtifactSize(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
}
