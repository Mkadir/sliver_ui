package peinfo

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// pad4 pads b with NUL bytes to a 4-byte boundary (VERSIONINFO/RESOURCE layout).
func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// wide appends a UTF-16LE NUL-terminated string.
func wide(dst []byte, s string) []byte {
	dst = append(dst, utf16le(s)...)
	return append(dst, 0, 0)
}

// mkVersion builds a VS_VERSIONINFO-shaped blob: each string key/value pair is
// DWORD-aligned, which is what parseVersion expects.
func mkVersion(company, desc, ver string) []byte {
	b := make([]byte, 0, 512)
	b = pad4(wide(b, "VS_VERSION_INFO"))
	b = append(b, make([]byte, 52)...) // VS_FIXEDFILEINFO (contents unused)
	for _, kv := range [][2]string{
		{"CompanyName", company},
		{"FileDescription", desc},
		{"ProductName", desc},
		{"ProductVersion", ver},
	} {
		b = pad4(wide(b, kv[0]))
		b = pad4(wide(b, kv[1]))
	}
	return b
}

func mkManifest(level string) []byte {
	return []byte(strings.Join([]string{
		`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`,
		`<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">`,
		`  <trustInfo><security><requestedPrivileges>`,
		`    <requestedExecutionLevel level="` + level + `" uiAccess="false"/>`,
		`  </requestedPrivileges></security></trustInfo>`,
		`</assembly>`,
	}, "\n"))
}

type resType struct {
	id   uint32
	data []byte
}

// buildRsrc lays out root dir -> type dir -> name dir -> lang dir -> data entry
// -> blob, the shape every Windows PE writer produces.
func buildRsrc(types []resType) []byte {
	const hdr, ent, dataEnt = 16, 8, 16
	perType := hdr*3 + ent*3 + dataEnt // three dirs, three entries, one leaf
	total := hdr + ent*len(types)
	for _, t := range types {
		total += perType + len(pad4(append([]byte{}, t.data...)))
	}
	b := make([]byte, total)
	putDir := func(off, n int) {
		binary.LittleEndian.PutUint16(b[off+14:], uint16(n))
	}
	putEnt := func(off int, name uint32, child int, subdir bool) {
		binary.LittleEndian.PutUint32(b[off:], name)
		v := uint32(child)
		if subdir {
			v |= 0x80000000
		}
		binary.LittleEndian.PutUint32(b[off+4:], v)
	}

	putDir(0, len(types))
	cur := hdr + ent*len(types)
	for i, t := range types {
		putEnt(hdr+i*ent, t.id, cur, true)

		putDir(cur, 1)
		putEnt(cur+hdr, 1, cur+hdr+ent, true) // name/id = 1
		nameDir := cur + hdr + ent
		putDir(nameDir, 1)
		putEnt(nameDir+hdr, 1033, nameDir+hdr+ent, true) // language
		langDir := nameDir + hdr + ent
		putDir(langDir, 1)
		leaf := langDir + hdr + ent
		dataOff := leaf + dataEnt
		putEnt(langDir+hdr, 1033, leaf, false)
		binary.LittleEndian.PutUint32(b[leaf:], 0x1000+uint32(dataOff))
		binary.LittleEndian.PutUint32(b[leaf+4:], uint32(len(t.data)))
		copy(b[dataOff:], t.data)
		cur = dataOff + len(pad4(append([]byte{}, t.data...)))
	}
	return b
}

// mkPE wraps a .rsrc blob in a minimal PE32+ image (one section, optional
// Authenticode table when signed). A signed fixture pads the file to the end of
// the certificate table and writes a WIN_CERTIFICATE header, so the donor looks
// like a genuinely signed binary (a dangling directory is a truncation, and
// peinfo reports that as an error).
func mkPE(rsrc []byte, signed bool) []byte {
	const hdrSize = 0x200
	const certSize = 1024
	rsrcRaw := len(pad4(append([]byte{}, rsrc...)))
	certOff := (hdrSize + rsrcRaw + 7) &^ 7
	size := hdrSize + rsrcRaw
	if signed {
		size = certOff + certSize
	}
	b := make([]byte, size)
	copy(b[0:], "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	bin := b[0x44:]
	binary.LittleEndian.PutUint16(bin[0:], 0x8664) // amd64
	binary.LittleEndian.PutUint16(bin[2:], 1)      // sections
	binary.LittleEndian.PutUint16(bin[16:], 0xF0)  // optional header size (PE32+)
	opt := b[0x58:]
	binary.LittleEndian.PutUint16(opt[0:], 0x20b) // PE32+ magic
	binary.LittleEndian.PutUint16(opt[68:], 3)    // WINDOWS_CUI
	dd := opt[112:]
	if len(rsrc) > 0 {
		binary.LittleEndian.PutUint32(dd[2*8:], 0x1000)
		binary.LittleEndian.PutUint32(dd[2*8+4:], uint32(len(rsrc)))
	}
	if signed {
		binary.LittleEndian.PutUint32(dd[4*8:], uint32(certOff))
		binary.LittleEndian.PutUint32(dd[4*8+4:], certSize)
		binary.LittleEndian.PutUint32(b[certOff:], certSize) // dwLength
		binary.LittleEndian.PutUint16(b[certOff+4:], 0x0200) // wRevision
		binary.LittleEndian.PutUint16(b[certOff+6:], 0x0002) // wCertificateType
	}
	sec := b[0x58+0xF0:]
	copy(sec[0:], ".rsrc")
	binary.LittleEndian.PutUint32(sec[8:], uint32(len(rsrc)))
	binary.LittleEndian.PutUint32(sec[12:], 0x1000)
	binary.LittleEndian.PutUint32(sec[16:], uint32(rsrcRaw))
	binary.LittleEndian.PutUint32(sec[20:], hdrSize)
	copy(b[hdrSize:], rsrc)
	return b
}

func TestInspectRejectsNonPE(t *testing.T) {
	if _, err := Inspect([]byte("not a windows binary\n")); err == nil {
		t.Fatal("non-PE input must be rejected")
	}
	if _, err := Inspect([]byte{'M', 'Z'}); err == nil {
		t.Fatal("truncated MZ must be rejected")
	}
}

func TestInspectSyntheticDonor(t *testing.T) {
	rsrc := buildRsrc([]resType{
		{16, mkVersion("Contoso Ltd.", "Contoso Update Service", "4.2.1.0")},
		{24, mkManifest("asInvoker")},
		{14, []byte{0, 0, 1, 0, 1, 0}}, // group icon header
	})
	rep, err := Inspect(mkPE(rsrc, true))
	if err != nil {
		t.Fatal(err)
	}
	if !rep.IsPE || rep.Machine != "amd64" || rep.Subsystem != "WINDOWS_CUI" {
		t.Fatalf("header = %+v", rep)
	}
	if !rep.Version.Found {
		t.Fatalf("version info not found: %+v", rep.Version)
	}
	if rep.Version.CompanyName != "Contoso Ltd." {
		t.Errorf("company = %q", rep.Version.CompanyName)
	}
	if rep.Version.FileDescription != "Contoso Update Service" {
		t.Errorf("description = %q", rep.Version.FileDescription)
	}
	if rep.Version.ProductVersion != "4.2.1.0" {
		t.Errorf("version = %q", rep.Version.ProductVersion)
	}
	if !rep.Manifest.Present || rep.Manifest.RequestedExecutionLevel != "asInvoker" {
		t.Errorf("manifest = %+v", rep.Manifest)
	}
	if rep.Icons == 0 {
		t.Error("group icon not counted")
	}
	if !rep.Signed || rep.CertSize != 1024 {
		t.Errorf("signature = %v size %d", rep.Signed, rep.CertSize)
	}
	for _, want := range []string{"VERSION", "MANIFEST", "GROUP_ICON"} {
		if !containsStr(rep.ResourceTypes, want) {
			t.Errorf("resource types = %v, missing %s", rep.ResourceTypes, want)
		}
	}
	if len(rep.Warnings) != 0 {
		t.Errorf("clean donor should not warn: %v", rep.Warnings)
	}
	if !strings.Contains(rep.Summary, "Contoso") {
		t.Errorf("summary = %q", rep.Summary)
	}
}

func TestInspectElevationAndEmptyDonor(t *testing.T) {
	rsrc := buildRsrc([]resType{
		{16, mkVersion("Acme", "Acme Installer", "1.0.0.0")},
		{24, mkManifest("requireAdministrator")},
	})
	rep, err := Inspect(mkPE(rsrc, false))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Manifest.RequestedExecutionLevel != "requireAdministrator" {
		t.Fatalf("manifest = %+v", rep.Manifest)
	}
	joined := strings.Join(rep.Warnings, "\n")
	if !strings.Contains(joined, "requireAdministrator") || !strings.Contains(joined, "UAC") {
		t.Errorf("elevation warning missing: %v", rep.Warnings)
	}
	if !strings.Contains(joined, "no Authenticode table") {
		t.Errorf("unsigned warning missing: %v", rep.Warnings)
	}

	empty, err := Inspect(mkPE(nil, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(empty.ResourceTypes) != 0 || empty.Version.Found {
		t.Fatalf("empty donor report = %+v", empty)
	}
	if !strings.Contains(strings.Join(empty.Warnings, "\n"), "no .rsrc") {
		t.Fatalf("missing no-.rsrc warning: %v", empty.Warnings)
	}
}

// Malformed resource trees must not panic (donors come from disk).
func TestWalkResourcesTruncated(t *testing.T) {
	full := buildRsrc([]resType{{16, mkVersion("A", "B", "1.0")}})
	for cut := 0; cut < len(full); cut += 7 {
		got := walkResources(full[:cut], 0, func(rva uint32) int { return int(rva) - 0x1000 })
		if len(got) > 1 {
			t.Fatalf("truncated walk returned %d resources", len(got))
		}
	}
}

// TestInspectFile inspects a real PE from disk; used to sanity-check the parser
// against windres/Go syso output:
//
//	SLIVER_PEINFO_FILE=/tmp/app.exe go test ./internal/peinfo -run TestInspectFile -v
func TestInspectFile(t *testing.T) {
	path := os.Getenv("SLIVER_PEINFO_FILE")
	if path == "" {
		t.Skip("set SLIVER_PEINFO_FILE to inspect a real PE")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Skip(err)
	}
	rep, err := Inspect(data)
	if err != nil {
		t.Fatalf("inspect %s: %v", path, err)
	}
	raw, _ := json.MarshalIndent(rep, "", "  ")
	t.Logf("%s:\n%s", path, raw)
}

func TestParseManifestVariants(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`<requestedExecutionLevel level="asInvoker" uiAccess="false"/>`, "asInvoker"},
		{`<requestedExecutionLevel  level = "highestAvailable" uiAccess="true" />`, "highestAvailable"},
		{`<assembly/>`, ""},
	} {
		if got := parseManifest([]byte(tc.in)); got.RequestedExecutionLevel != tc.want {
			t.Errorf("level(%q) = %q, want %q", tc.in, got.RequestedExecutionLevel, tc.want)
		}
	}
	if m := parseManifest([]byte(`<requestedExecutionLevel level="asInvoker" uiAccess="true"/>`)); !m.UIAccess {
		t.Error("uiAccess not detected")
	}
}

// A dangling Authenticode directory (truncated copy, stripped signature) makes
// the teamserver's PE reader fail mid-spoof; Inspect must flag it up front.
func TestInspectFlagsTruncatedCertTable(t *testing.T) {
	rsrc := buildRsrc([]resType{{16, mkVersion("Contoso Ltd.", "Contoso Update", "2.0.0.0")}})
	donor := mkPE(rsrc, true)
	rep, err := Inspect(donor)
	if err != nil {
		t.Fatalf("well-formed donor: %v", err)
	}
	if rep.CertError != "" {
		t.Fatalf("well-formed signed donor flagged: %q", rep.CertError)
	}
	cut := donor[:len(donor)-512]
	rep, err = Inspect(cut)
	if err != nil {
		t.Fatalf("truncated donor still parses structurally: %v", err)
	}
	if rep.CertError == "" {
		t.Fatal("truncated certificate table not detected")
	}
	if joined := strings.Join(rep.Warnings, "\n"); !strings.Contains(joined, "certificate table is truncated") {
		t.Fatalf("warning missing: %v", rep.Warnings)
	}
}
