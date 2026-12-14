package api

import (
	"net/http"
	"os"
	"strings"
)

// ImplantProfile describes the feature surface the running teamserver compiles
// into new implants. The "lite" profile (Docker default, SLIVER_TRIM=1) replaces
// seven upstream packages with API-compatible stubs, so the matching UI surfaces
// can only return a server-side error. The UI reads this to grey them out and to
// show a banner instead of letting the operator wait for a guaranteed failure.
//
// The profile cannot be detected from the gRPC client at runtime (the wire
// protocol is identical), so it is configured next to the teamserver image:
//
//	SLIVER_IMPLANT_PROFILE=lite | full   (default: lite)
type ImplantProfile struct {
	Profile  string          `json:"profile"`
	Trim     bool            `json:"trim"`
	Features map[string]bool `json:"features"`
}

// liteDisabledFeatures are the keys turned off by the trim profile. Keep in sync
// with backend/internal/sliverfork/generator.go (trim-* patch IDs).
//
// Note: .NET execute-assembly is NOT here. The trim stub only replaces
// taskrunner.LoadAssembly; the UI path (ExecuteAssembly) injects a server-side
// Donut payload into a sacrificial process and still works in the lite image.
var liteDisabledFeatures = []string{
	"wasm",       // trim-wasm
	"ssh",        // trim-ssh
	"screenshot", // trim-screenshot-win/linux
	"extensions", // trim-coco-extensions (COFF/ELF in-memory loaders)
	"tunnels",    // trim-tunnels (SOCKS5, portfwd, rportfwd)
	"pivots",     // trim-pivots
}

// CurrentImplantProfile resolves the profile from the environment. Exported for
// the route-table tests.
func CurrentImplantProfile() ImplantProfile {
	name := strings.ToLower(strings.TrimSpace(os.Getenv("SLIVER_IMPLANT_PROFILE")))
	switch name {
	case "full":
	case "minimal":
	case "minimal+", "minimalplus", "minimal-plus", "minimal_plus":
		name = "minimal+"
	default:
		name = "lite"
	}
	features := make(map[string]bool, len(liteDisabledFeatures)+2)
	for _, f := range liteDisabledFeatures {
		features[f] = true
	}
	trim := name != "full"
	if trim {
		for _, f := range liteDisabledFeatures {
			features[f] = false
		}
	}
	switch name {
	case "minimal", "minimal+":
		// minimal = lite + process dump / debugger probe compiled out.
		features["procdump"] = false
	default:
		features["procdump"] = true
	}
	// minimal+ also drops the AMSI/ETW patch routines (execute-shellcode with a
	// bypass flag no longer patches anything).
	features["amsi_patch"] = name != "minimal+"
	return ImplantProfile{Profile: name, Trim: trim, Features: features}
}

func (s *Server) handleImplantProfile(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, CurrentImplantProfile())
}
