package httpc2profile

import (
	"strings"
	"testing"

	"github.com/bishopfox/sliver/protobuf/clientpb"
)

// Blend must be deterministic for a seed and clean under Validate for every
// preset: the whole point is "press one button, get a non-stock profile".
func TestBlendIsDeterministicAndClean(t *testing.T) {
	for _, preset := range Presets() {
		a := Blend("seed-abc", preset)
		b := Blend("seed-abc", preset)
		if a.Name != b.Name || a.ImplantConfig.UserAgent != b.ImplantConfig.UserAgent {
			t.Fatalf("%s: blend is not deterministic (%q/%q)", preset, a.Name, b.Name)
		}
		c := Blend("seed-xyz", preset)
		if a.Name == c.Name && a.ImplantConfig.UserAgent == c.ImplantConfig.UserAgent &&
			len(a.ImplantConfig.PathSegments) == len(c.ImplantConfig.PathSegments) &&
			a.ImplantConfig.PathSegments[0].Value == c.ImplantConfig.PathSegments[0].Value {
			t.Fatalf("%s: different seeds produced the same profile", preset)
		}
		if w := Validate(a); len(w) != 0 {
			t.Fatalf("%s: blend output is not clean:\n%s", preset, strings.Join(w, "\n"))
		}
		if a.ImplantConfig.NonceQueryLength < 6 {
			t.Errorf("%s: nonce length %d is too short", preset, a.ImplantConfig.NonceQueryLength)
		}
		if len(a.ImplantConfig.Extensions) == 0 || len(a.ImplantConfig.PathSegments) == 0 {
			t.Errorf("%s: blend produced an empty profile", preset)
		}
	}
}

// The stock Sliver default must be reported as such (nonce 1, .php/.js,
// empty UA) — that is the profile the UI blocks from generating.
func TestValidateRejectsStockDefault(t *testing.T) {
	cfg := &clientpb.HTTPC2Config{
		Name: "default",
		ImplantConfig: &clientpb.HTTPC2ImplantConfig{
			NonceQueryLength: 1,
			Extensions:       []string{".php", ".js", ".png", ".woff"},
			PathSegments:     []*clientpb.HTTPC2PathSegment{{Value: "news"}},
		},
	}
	w := strings.Join(Validate(cfg), "\n")
	for _, want := range []string{
		"user-agent is empty",
		"public default fingerprint",
		"nonce query length 1",
	} {
		if !strings.Contains(w, want) {
			t.Errorf("missing %q in:\n%s", want, w)
		}
	}
}

func TestValidateStructuralChecks(t *testing.T) {
	cfg := Blend("x", PresetAPI)
	cfg.ImplantConfig.Extensions = []string{"json"} // no dot
	cfg.ImplantConfig.NonceQueryLength = 0
	cfg.ImplantConfig.MaxPathGen, cfg.ImplantConfig.MinPathGen = 1, 3
	cfg.ImplantConfig.Headers = append(cfg.ImplantConfig.Headers, &clientpb.HTTPC2Header{Name: "X-Empty", Probability: 0})
	cfg.ImplantConfig.PathSegments = append(cfg.ImplantConfig.PathSegments, &clientpb.HTTPC2PathSegment{Value: " "})
	cfg.ServerConfig = nil

	w := strings.Join(Validate(cfg), "\n")
	for _, want := range []string{
		"should start with a dot",
		"nonce query length is 0",
		"max path gen is below min path gen",
		"probability 0",
		"path segment 4 is empty",
		"server config is missing",
	} {
		if !strings.Contains(w, want) {
			t.Errorf("missing %q in:\n%s", want, w)
		}
	}
}

func TestValidateNilConfig(t *testing.T) {
	if w := Validate(nil); len(w) != 1 {
		t.Fatalf("nil config = %v", w)
	}
	// Missing implant config short-circuits with a single clear warning.
	if w := Validate(&clientpb.HTTPC2Config{Name: "x"}); len(w) == 0 {
		t.Fatal("missing implant config must warn")
	}
}

func TestNormalizePreset(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", PresetUpdater}, {"updater", PresetUpdater}, {" CDN ", PresetCDN},
		{"api", PresetAPI}, {"cdn", PresetCDN}, {"packer", PresetUpdater},
	} {
		if got := NormalizePreset(tc.in); got != tc.want {
			t.Errorf("NormalizePreset(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
