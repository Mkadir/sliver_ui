package stage0

import (
	"strings"
	"testing"
)

func TestPresetsOrderedByRisk(t *testing.T) {
	all := Presets()
	if len(all) < 4 {
		t.Fatalf("expected several presets, got %d", len(all))
	}
	rank := map[string]int{RiskLow: 0, RiskMedium: 1, RiskHigh: 2}
	last := -1
	for _, p := range all {
		if p.ID == "" || p.Label == "" || p.Telemetry == "" {
			t.Errorf("preset missing fields: %+v", p)
		}
		if rank[p.Risk] < last {
			t.Errorf("presets must be ordered quietest-first, %s broke it", p.ID)
		}
		last = rank[p.Risk]
	}
}

func TestAssessQuietPrimitive(t *testing.T) {
	rep := Assess(Input{Primitive: "signed-host-sideload", Download: "installer", Staged: true})
	if rep.Risk != RiskLow {
		t.Fatalf("risk = %s, want low: %+v", rep.Risk, rep)
	}
	joined := strings.Join(rep.Findings, "\n")
	if !strings.Contains(joined, "signed EXE starts") {
		t.Errorf("telemetry missing: %v", rep.Findings)
	}
	if !strings.Contains(joined, "staged fetch") {
		t.Errorf("staged note missing: %v", rep.Findings)
	}
}

func TestAssessLoudCombination(t *testing.T) {
	rep := Assess(Input{
		Primitive:  "powershell-download",
		Download:   "browser",
		FromTemp:   true,
		ReusedName: true,
	})
	if rep.Risk != RiskHigh {
		t.Fatalf("risk = %s, want high", rep.Risk)
	}
	joined := strings.Join(rep.Findings, "\n")
	for _, want := range []string{
		"4104",
		"ASR may block this",
		"Mark-of-the-Web",
		"%TEMP%",
		"filename was used before",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in:\n%s", want, joined)
		}
	}
}

func TestAssessUnknownPrimitiveIsLoud(t *testing.T) {
	rep := Assess(Input{})
	if rep.Risk != RiskHigh {
		t.Fatalf("unknown primitive = %s, want high", rep.Risk)
	}
	if !strings.Contains(strings.Join(rep.Findings, "\n"), "not specified") {
		t.Fatalf("findings = %v", rep.Findings)
	}
	// mshta from a share stays high; the ASR rule is named.
	mshta := Assess(Input{Primitive: "mshta-rundll32", Download: "network-share"})
	if mshta.Risk != RiskHigh || !strings.Contains(strings.Join(mshta.Findings, "\n"), "impersonated system tools") {
		t.Fatalf("mshta = %+v", mshta)
	}
}
