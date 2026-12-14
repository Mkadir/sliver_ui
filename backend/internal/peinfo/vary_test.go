package peinfo

import (
	"bytes"
	"testing"
)

// Two builds cloning the same donor must not share identical version numbers,
// and the rewrite must stay inside the existing UTF-16 slots (VERSIONINFO block
// lengths cannot change).
func TestVaryVersionSameLength(t *testing.T) {
	rsrc := buildRsrc([]resType{
		{16, mkVersion("Contoso Ltd.", "Contoso Update Service", "4.2.1.0")},
		{24, mkManifest("asInvoker")},
	})
	donor := mkPE(rsrc, true)
	before, err := Inspect(donor)
	if err != nil {
		t.Fatal(err)
	}
	if before.Version.ProductVersion != "4.2.1.0" {
		t.Skipf("fixture version = %q", before.Version.ProductVersion)
	}

	out, changes, err := VaryVersion(donor, "lab-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(donor) {
		t.Fatalf("length changed: %d -> %d", len(donor), len(out))
	}
	if len(changes) == 0 {
		t.Fatal("no version strings were rewritten")
	}
	after, err := Inspect(out)
	if err != nil {
		t.Fatalf("varied donor no longer parses: %v", err)
	}
	if after.Version.ProductVersion == before.Version.ProductVersion {
		t.Fatalf("version not varied: %q", after.Version.ProductVersion)
	}
	if len(after.Version.ProductVersion) != len(before.Version.ProductVersion) {
		t.Fatalf("version length changed: %q -> %q", before.Version.ProductVersion, after.Version.ProductVersion)
	}
	for _, ch := range changes {
		if len(ch.Old) != len(ch.New) {
			t.Fatalf("%s: %q -> %q length differs", ch.Key, ch.Old, ch.New)
		}
		if !numericVersion.MatchString(ch.Old) || !numericVersion.MatchString(ch.New) {
			t.Fatalf("%s: not a numeric version (%q -> %q)", ch.Key, ch.Old, ch.New)
		}
	}
	// Same seed is deterministic, different seed differs.
	again, _, err := VaryVersion(donor, "lab-1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, out) {
		t.Fatal("VaryVersion is not deterministic for a seed")
	}
	other, otherChanges, err := VaryVersion(donor, "lab-2")
	if err != nil {
		t.Fatal(err)
	}
	if len(otherChanges) > 0 && bytes.Equal(other, out) {
		t.Fatal("different seeds produced identical output")
	}
}

func TestVaryVersionRejectsDonorWithoutVersion(t *testing.T) {
	if _, _, err := VaryVersion(mkPE(nil, false), "x"); err == nil {
		t.Fatal("donor without RT_VERSION must be rejected")
	}
	if _, _, err := VaryVersion([]byte("not a PE"), "x"); err == nil {
		t.Fatal("non-PE must be rejected")
	}
}
