// Package peinfo inspects a Windows PE without executing it: it answers "what
// would be copied if this file is used as a spoof-metadata donor?" (version
// info, manifest, icons, Authenticode table) and flags donors that would make
// the artifact *more* suspicious (no resources, elevation-forcing manifest,
// unsigned donor, ...).
//
// Read-only and dependency-free: no new module, no execution, no network. The
// clone itself happens on the teamserver (server/generate/spoof.go).
package peinfo

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// VersionInfo is the RT_VERSION string table a reviewer sees in Properties.
type VersionInfo struct {
	Found            bool   `json:"found"`
	CompanyName      string `json:"company_name,omitempty"`
	FileDescription  string `json:"file_description,omitempty"`
	ProductName      string `json:"product_name,omitempty"`
	ProductVersion   string `json:"product_version,omitempty"`
	FileVersion      string `json:"file_version,omitempty"`
	OriginalFilename string `json:"original_filename,omitempty"`
	LegalCopyright   string `json:"legal_copyright,omitempty"`
	InternalName     string `json:"internal_name,omitempty"`
}

// ManifestInfo is the RT_MANIFEST the elevation decision comes from.
type ManifestInfo struct {
	Present                 bool   `json:"present"`
	RequestedExecutionLevel string `json:"requested_execution_level,omitempty"`
	UIAccess                bool   `json:"ui_access,omitempty"`
}

// Resource is one leaf of the resource tree.
type Resource struct {
	TypeID uint32
	Type   string
	Name   string
	Lang   uint32
	Size   int
	// Off is the file offset of the resource data (0 when the blob was not
	// mapped, e.g. a truncated donor).
	Off  int
	Data []byte
}

// Report is everything the UI needs to describe a donor PE.
type Report struct {
	IsPE          bool   `json:"is_pe"`
	Machine       string `json:"machine,omitempty"`
	Subsystem     string `json:"subsystem,omitempty"`
	TimeDateStamp uint32 `json:"timestamp"`
	Sections      int    `json:"sections"`
	Signed        bool   `json:"signed"`
	CertSize      int    `json:"cert_size,omitempty"`
	// CertError is set when the Authenticode directory points past EOF, which
	// makes the teamserver's PE reader fail (and spoof-metadata with it).
	CertError     string       `json:"cert_error,omitempty"`
	Version       VersionInfo  `json:"version"`
	Manifest      ManifestInfo `json:"manifest"`
	Icons         int          `json:"icons"`
	ResourceTypes []string     `json:"resource_types"`
	ResourceBytes int          `json:"resource_bytes"`
	Warnings      []string     `json:"warnings"`
	Summary       string       `json:"summary"`
}

var resourceTypeNames = map[uint32]string{
	1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING",
	9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE", 12: "GROUP_CURSOR",
	14: "GROUP_ICON", 16: "VERSION", 23: "HTML", 24: "MANIFEST",
}

// Inspect parses data and returns a donor report. A non-PE input is an error;
// a PE without resources is a valid (but warned-about) report.
func Inspect(data []byte) (*Report, error) {
	rep := &Report{Warnings: []string{}, ResourceTypes: []string{}}
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("not a PE image (no MZ header)")
	}
	e := int(binary.LittleEndian.Uint32(data[0x3c:]))
	if e <= 0 || e+24 > len(data) || data[e] != 'P' || data[e+1] != 'E' || data[e+2] != 0 || data[e+3] != 0 {
		return nil, fmt.Errorf("not a PE image (bad e_lfanew)")
	}
	rep.IsPE = true
	rep.Machine = machineName(binary.LittleEndian.Uint16(data[e+4:]))
	nsec := int(binary.LittleEndian.Uint16(data[e+6:]))
	rep.TimeDateStamp = binary.LittleEndian.Uint32(data[e+8:])
	optsz := int(binary.LittleEndian.Uint16(data[e+20:]))
	rep.Sections = nsec

	opt := e + 24
	if opt+70 > len(data) {
		return rep, fmt.Errorf("truncated optional header")
	}
	magic := binary.LittleEndian.Uint16(data[opt:])
	var dd int
	switch magic {
	case 0x10b:
		dd = opt + 96
	case 0x20b:
		dd = opt + 112
	default:
		return rep, fmt.Errorf("unknown optional header magic 0x%x", magic)
	}
	rep.Subsystem = subsystemName(binary.LittleEndian.Uint16(data[opt+68:]))
	if dd+8*16 <= len(data) {
		resRVA := binary.LittleEndian.Uint32(data[dd+2*8:])
		certOff := binary.LittleEndian.Uint32(data[dd+4*8:])
		certSize := binary.LittleEndian.Uint32(data[dd+4*8+4:])
		rep.Signed = certOff != 0 && certSize != 0
		rep.CertSize = int(certSize)
		// The teamserver parses the certificate table with a real PE reader; a
		// table pointing past EOF (truncated copy, stripped signature) makes
		// spoof-metadata fail with "unexpected EOF", so flag it up front.
		if rep.Signed && uint64(certOff)+uint64(certSize) > uint64(len(data)) {
			rep.CertError = fmt.Sprintf("certificate table %d+%d exceeds file size %d",
				certOff, certSize, len(data))
		}

		sections := readSections(data, e+24+optsz, nsec)
		if off := rvaToOffset(sections, resRVA); resRVA != 0 && off >= 0 && off < len(data) {
			for _, r := range walkResources(data, off, func(rva uint32) int { return rvaToOffset(sections, rva) }) {
				rep.ResourceBytes += r.Size
				if r.Type != "" && !containsStr(rep.ResourceTypes, r.Type) {
					rep.ResourceTypes = append(rep.ResourceTypes, r.Type)
				}
				switch r.TypeID {
				case 16:
					if v := parseVersion(r.Data); v.Found {
						rep.Version = v
					}
				case 24:
					rep.Manifest = parseManifest(r.Data)
				case 3, 14:
					rep.Icons++
				}
			}
		}
	}
	rep.Warnings = donorWarnings(rep)
	rep.Summary = summarize(rep)
	return rep, nil
}

func donorWarnings(r *Report) []string {
	w := make([]string, 0, 6)
	if len(r.ResourceTypes) == 0 {
		w = append(w, "no .rsrc: nothing to clone (the artifact keeps its own empty resource section)")
	}
	if !r.Version.Found {
		w = append(w, "no RT_VERSION: Properties shows no company/description, which is itself a tell")
	}
	if !r.Manifest.Present {
		w = append(w, "no RT_MANIFEST: no requestedExecutionLevel declared")
	}
	switch strings.ToLower(r.Manifest.RequestedExecutionLevel) {
	case "", "asinvoker":
	default:
		w = append(w, fmt.Sprintf("manifest requests %q: the loader will trigger a UAC prompt",
			r.Manifest.RequestedExecutionLevel))
	}
	if !r.Signed {
		w = append(w, "donor has no Authenticode table: cloning it does not make the artifact look signed")
	}
	if r.CertError != "" {
		w = append(w, "donor certificate table is truncated ("+r.CertError+"): the teamserver cannot parse this donor")
	}
	if r.Icons == 0 {
		w = append(w, "no icon: the artifact keeps the default blank icon")
	}
	return w
}

func summarize(r *Report) string {
	if !r.Version.Found {
		return "donor has no version info resource"
	}
	name := r.Version.FileDescription
	if name == "" {
		name = r.Version.ProductName
	}
	if name == "" {
		name = r.Version.OriginalFilename
	}
	parts := make([]string, 0, 3)
	if name != "" {
		parts = append(parts, name)
	}
	if r.Version.CompanyName != "" {
		parts = append(parts, r.Version.CompanyName)
	}
	if r.Version.ProductVersion != "" {
		parts = append(parts, "v"+r.Version.ProductVersion)
	}
	if len(parts) == 0 {
		return "version info present (no description fields)"
	}
	return strings.Join(parts, " — ")
}
