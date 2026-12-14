package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestImplantProfileDefaultsToLite(t *testing.T) {
	t.Setenv("SLIVER_IMPLANT_PROFILE", "")
	srv := New()
	rec := httptest.NewRecorder()
	srv.handleImplantProfile(rec, httptest.NewRequest(http.MethodGet, "/api/config/implant-profile", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got ImplantProfile
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Profile != "lite" || !got.Trim {
		t.Fatalf("profile = %+v, want lite/trim", got)
	}
	if len(got.Features) != len(liteDisabledFeatures)+2 {
		t.Fatalf("features = %+v", got.Features)
	}
	for _, f := range liteDisabledFeatures {
		if got.Features[f] {
			t.Fatalf("feature %q must be disabled in lite: %+v", f, got.Features)
		}
	}
	if !got.Features["procdump"] {
		t.Fatalf("lite keeps process dump: %+v", got.Features)
	}
	if !got.Features["amsi_patch"] {
		t.Fatalf("lite keeps the AMSI/ETW patch path: %+v", got.Features)
	}
}

func TestImplantProfileFull(t *testing.T) {
	t.Setenv("SLIVER_IMPLANT_PROFILE", "FULL")
	got := CurrentImplantProfile()
	if got.Profile != "full" || got.Trim {
		t.Fatalf("profile = %+v, want full", got)
	}
	for _, f := range liteDisabledFeatures {
		if !got.Features[f] {
			t.Fatalf("feature %q must be enabled in full: %+v", f, got.Features)
		}
	}
	if !got.Features["procdump"] {
		t.Fatalf("full profile must keep process dump: %+v", got.Features)
	}
}

// minimal = lite + process dump / debugger probe compiled out.
func TestImplantProfileMinimal(t *testing.T) {
	t.Setenv("SLIVER_IMPLANT_PROFILE", "minimal")
	got := CurrentImplantProfile()
	if got.Profile != "minimal" || !got.Trim {
		t.Fatalf("profile = %+v, want minimal+trim", got)
	}
	for _, f := range liteDisabledFeatures {
		if got.Features[f] {
			t.Fatalf("feature %q must be disabled in minimal: %+v", f, got.Features)
		}
	}
	if got.Features["procdump"] {
		t.Fatalf("minimal must report process dump as unavailable: %+v", got.Features)
	}
	if !got.Features["amsi_patch"] {
		t.Fatalf("minimal still keeps the AMSI patch path: %+v", got.Features)
	}
}

// minimal+ = minimal + the AMSI/ETW patch path compiled out.
func TestImplantProfileMinimalPlus(t *testing.T) {
	for _, alias := range []string{"minimal+", "minimalplus", " MINIMAL-PLUS "} {
		t.Setenv("SLIVER_IMPLANT_PROFILE", alias)
		got := CurrentImplantProfile()
		if got.Profile != "minimal+" || !got.Trim {
			t.Fatalf("%q -> profile = %+v", alias, got)
		}
		if got.Features["procdump"] || got.Features["amsi_patch"] {
			t.Fatalf("%q: procdump/amsi_patch must be off: %+v", alias, got.Features)
		}
		for _, f := range liteDisabledFeatures {
			if got.Features[f] {
				t.Fatalf("%q: feature %q must be disabled", alias, f)
			}
		}
	}
}
