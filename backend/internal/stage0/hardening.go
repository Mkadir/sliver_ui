// Package stage0 scores *delivery* choices (layer 3 of docs/EVASION_REALITY.md):
// which primitive starts the implant, where the bytes arrive from, and what the
// resulting telemetry looks like. Guidance, not a bypass: every entry is
// something a SOC can alert on, ordered by how much noise it makes.
//
// Pure logic: no teamserver, no filesystem, no network.
package stage0

import (
	"fmt"
	"strings"
)

// Risk levels.
const (
	RiskLow    = "low"
	RiskMedium = "medium"
	RiskHigh   = "high"
)

// Preset is one delivery primitive.
type Preset struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	Risk      string   `json:"risk"`
	Layer     int      `json:"layer"`
	Telemetry string   `json:"telemetry"`
	ASR       []string `json:"asr,omitempty"`
	Notes     string   `json:"notes,omitempty"`
}

// presets is ordered from the quietest primitive to the loudest.
var presets = []Preset{
	{
		ID: "signed-host-sideload", Label: "Signed host + DLL sideload", Risk: RiskLow, Layer: 3,
		Telemetry: "the vendor's own signed EXE starts (its parent chain, its path); your DLL loads as an image",
		Notes:     "needs a signed app on the target with a hijackable DLL name; the cleanest primitive available",
	},
	{
		ID: "installer", Label: "Trusted installer / MSI", Risk: RiskLow, Layer: 3,
		Telemetry: "msiexec.exe (signed, Service Pack path) starts the payload; Program Files write",
		Notes:     "good with a signed sibling binary; an unsigned MSI still trips prevalence rules",
	},
	{
		ID: "com-hijack", Label: "COM hijack (HKCU CLSID)", Risk: RiskMedium, Layer: 3,
		Telemetry: "a signed app loads your DLL through a user-writable CLSID (the registry write is the signal)",
		ASR:       []string{"Block persistence through WMI event subscription"},
		Notes:     "registry write + unsigned DLL into a signed process is a high-signal pair",
	},
	{
		ID: "csharp-stub", Label: "Compiled C# / Go fetch stub", Risk: RiskMedium, Layer: 1,
		Telemetry: "an unsigned, new-to-the-estate EXE runs a download+exec sequence",
		Notes:     "keeps the multi-MB implant off disk; still a first-seen binary",
	},
	{
		ID: "powershell-download", Label: "PowerShell download+exec", Risk: RiskHigh, Layer: 2,
		Telemetry: "Script Block Logging 4104, AMSI scan of the deobfuscated script, DownloadString/Invoke-Expression",
		ASR: []string{
			"Block execution of potentially obfuscated scripts",
			"Block process creations originating from PSExec and WMI commands",
		},
		Notes: "the most-detected stager style in existence; fine for a lab demo, poor on a monitored estate",
	},
	{
		ID: "mshta-rundll32", Label: "mshta / rundll32 / regsvr32", Risk: RiskHigh, Layer: 3,
		Telemetry: "signed system binary started from a user path with a URL/DLL argument",
		ASR: []string{
			"Block use of copied or impersonated system tools",
			"Block executable files from running unless they meet a prevalence, age, or trusted list criterion",
		},
		Notes: "copied/renamed system tools are an explicit ASR target",
	},
}

// Presets returns the delivery presets (quietest first).
func Presets() []Preset {
	out := make([]Preset, len(presets))
	copy(out, presets)
	return out
}

// Input describes the planned delivery.
type Input struct {
	// Primitive is a preset ID ("signed-host-sideload", "installer", "com-hijack",
	// "csharp-stub", "powershell-download", "mshta-rundll32") or "" (unknown).
	Primitive string `json:"primitive"`
	// Download is how the bytes reach the host: "network-share" | "browser" |
	// "email" | "installer" | "" (unknown).
	Download string `json:"download"`
	// Staged is true when the implant is fetched at runtime by a stage-0 stub
	// (keeps the multi-MB payload off disk).
	Staged bool `json:"staged"`
	// FromTemp is true when the launcher runs from %TEMP%/%APPDATA%/Downloads.
	FromTemp bool `json:"from_temp"`
	// ReusedName is true when the delivered filename matches a previous drop.
	ReusedName bool `json:"reused_name"`
}

// Report is the assessment.
type Report struct {
	Risk     string   `json:"risk"`
	Findings []string `json:"findings"`
	Summary  string   `json:"summary"`
}

// Assess scores the delivery choices and explains the telemetry they create.
func Assess(in Input) Report {
	f := make([]string, 0, 6)
	risk := RiskHigh // unknown primitive: assume the loudest

	if p, ok := lookup(in.Primitive); ok {
		risk = p.Risk
		f = append(f, fmt.Sprintf("%s → %s", p.Label, p.Telemetry))
		for _, asr := range p.ASR {
			f = append(f, fmt.Sprintf("Defender ASR may block this: %q", asr))
		}
	} else {
		f = append(f, "delivery primitive not specified: assume the loudest (unsigned EXE from a user path)")
	}

	switch strings.ToLower(strings.TrimSpace(in.Download)) {
	case "browser":
		f = append(f, "browser download stamps Mark-of-the-Web → SmartScreen prompt for a new, unsigned file")
		risk = worse(risk, RiskHigh)
	case "email":
		f = append(f, "email attachment: ASR \"Block executable content from email client and webmail\" applies, and MOTW is set")
		risk = worse(risk, RiskHigh)
	case "network-share":
		f = append(f, "network share delivery avoids MOTW, but an unsigned binary started from a share is itself unusual")
		risk = worse(risk, RiskMedium)
	case "installer":
		f = append(f, "installer delivery: signed parent + Program Files path — the least suspicious transport")
	}

	if in.FromTemp {
		f = append(f, "launcher runs from %TEMP%/%APPDATA%/Downloads: prevalence ASR rules and every EDR key on user-writable paths")
		risk = worse(risk, RiskHigh)
	}
	if in.Staged {
		f = append(f, "staged fetch: the multi-MB implant never lands on disk, only the small stub does (the disk-side win)")
	} else {
		f = append(f, "payload delivered as one file: the gzip download and loader paths exist to avoid the full-size drop")
	}
	if in.ReusedName {
		f = append(f, "the delivered filename was used before: prevalence/filename correlation links the hosts")
	}
	return Report{Risk: risk, Findings: f, Summary: fmt.Sprintf("%s risk, %d finding(s)", risk, len(f))}
}

func lookup(id string) (Preset, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, p := range presets {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

func worse(a, b string) string {
	rank := map[string]int{RiskLow: 0, RiskMedium: 1, RiskHigh: 2}
	if rank[b] > rank[a] {
		return b
	}
	return a
}
