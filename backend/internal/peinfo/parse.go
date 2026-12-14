package peinfo

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf16"
)

type section struct {
	va, vsize, ptr, rawSize uint32
}

func readSections(data []byte, table, n int) []section {
	out := make([]section, 0, n)
	for i := 0; i < n; i++ {
		o := table + i*40
		if o+40 > len(data) {
			break
		}
		out = append(out, section{
			vsize:   binary.LittleEndian.Uint32(data[o+8:]),
			va:      binary.LittleEndian.Uint32(data[o+12:]),
			rawSize: binary.LittleEndian.Uint32(data[o+16:]),
			ptr:     binary.LittleEndian.Uint32(data[o+20:]),
		})
	}
	return out
}

func rvaToOffset(secs []section, rva uint32) int {
	if rva == 0 {
		return -1
	}
	for _, s := range secs {
		size := s.vsize
		if size == 0 || s.rawSize < size {
			size = s.rawSize
		}
		if rva >= s.va && rva < s.va+size {
			return int(s.ptr + (rva - s.va))
		}
	}
	return -1
}

// walkResources flattens the resource tree: type -> name/id -> language -> leaf.
// Every offset is bounds-checked: donor files come from the operator's disk, so
// a malformed file must produce a short report, never a panic.
func walkResources(data []byte, rsrc int, rvaToOff func(uint32) int) []Resource {
	const dirSize, entSize = 16, 8
	var out []Resource
	var walk func(off, depth int, typeID uint32, name string, lang uint32)
	appendLeaf := func(entryOff int, typeID uint32, name string, lang uint32) {
		if entryOff < 0 || entryOff+16 > len(data) {
			return
		}
		rva := binary.LittleEndian.Uint32(data[entryOff:])
		size := binary.LittleEndian.Uint32(data[entryOff+4:])
		if rva == 0 || size == 0 || size > 32<<20 {
			return
		}
		res := Resource{TypeID: typeID, Type: resourceTypeNames[typeID], Name: name, Lang: lang, Size: int(size)}
		if doff := rvaToOff(rva); doff >= 0 && doff+int(size) <= len(data) {
			res.Off = doff
			res.Data = data[doff : doff+int(size)]
		}
		out = append(out, res)
	}
	walk = func(off, depth int, typeID uint32, name string, lang uint32) {
		if depth > 3 || off < 0 || off+dirSize > len(data) {
			return
		}
		n := int(binary.LittleEndian.Uint16(data[off+12:])) + int(binary.LittleEndian.Uint16(data[off+14:]))
		for i := 0; i < n; i++ {
			ent := off + dirSize + i*entSize
			if ent+entSize > len(data) {
				return
			}
			nameField := binary.LittleEndian.Uint32(data[ent:])
			offField := binary.LittleEndian.Uint32(data[ent+4:])
			subdir := offField&0x80000000 != 0
			child := rsrc + int(offField&0x7fffffff)
			switch depth {
			case 0:
				if nameField&0x80000000 != 0 || !subdir {
					continue // string-named types are not used by PE writers in practice
				}
				walk(child, 1, nameField, name, lang)
			case 1:
				label := fmt.Sprintf("%d", nameField)
				if nameField&0x80000000 != 0 {
					label = readResourceString(data, rsrc+int(nameField&0x7fffffff))
				}
				if subdir {
					walk(child, 2, typeID, label, lang)
				}
			case 2:
				// Name level. Writers either point straight at the data entry or
				// keep an explicit language directory; handle both.
				if subdir {
					walk(child, 3, typeID, name, nameField&0x7fffffff)
					continue
				}
				appendLeaf(child, typeID, name, lang)
			default:
				// Language directory: the entry points at the leaf data entry.
				if subdir {
					continue
				}
				appendLeaf(child, typeID, name, lang)
			}
		}
	}
	walk(rsrc, 0, 0, "", 0)
	return out
}

// readResourceString reads a length-prefixed UTF-16 string (used for names).
func readResourceString(data []byte, off int) string {
	if off < 0 || off+2 > len(data) {
		return ""
	}
	n := int(binary.LittleEndian.Uint16(data[off:]))
	off += 2
	if n == 0 || off+2*n > len(data) {
		return ""
	}
	var b strings.Builder
	for i := 0; i < n; i++ {
		r := rune(binary.LittleEndian.Uint16(data[off+2*i:]))
		if r == 0 {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:], v)
	}
	return out
}

var (
	levelRE = regexp.MustCompile(`(?i)requestedExecutionLevel[^>]*level\s*=\s*"([^"]*)"`)
	uiRE    = regexp.MustCompile(`(?i)requestedExecutionLevel[^>]*uiAccess\s*=\s*"([^"]*)"`)
)

// parseVersion extracts the VERSIONINFO string table. The block is a tree of
// length-prefixed structures; instead of walking every level we locate each
// known key as UTF-16 and read the aligned string that follows, which holds for
// MSVC, MinGW and Go .syso writers alike.
func parseVersion(blob []byte) VersionInfo {
	v := VersionInfo{}
	for _, k := range versionFields(&v) {
		if s := utf16Value(blob, k.key); s != "" {
			*k.dst = s
			v.Found = true
		}
	}
	if !v.Found && indexOf(blob, utf16le("VS_VERSION_INFO")) >= 0 {
		v.Found = true // version resource present, no strings inside
	}
	return v
}

func versionFields(v *VersionInfo) []struct {
	key string
	dst *string
} {
	return []struct {
		key string
		dst *string
	}{
		{"CompanyName", &v.CompanyName},
		{"FileDescription", &v.FileDescription},
		{"ProductName", &v.ProductName},
		{"ProductVersion", &v.ProductVersion},
		{"FileVersion", &v.FileVersion},
		{"OriginalFilename", &v.OriginalFilename},
		{"LegalCopyright", &v.LegalCopyright},
		{"InternalName", &v.InternalName},
	}
}

func utf16Value(blob []byte, key string) string {
	needle := utf16le(key)
	idx := indexOf(blob, needle)
	if idx < 0 {
		return ""
	}
	// The value starts after the key's NUL terminator, DWORD-aligned; probe the
	// next few offsets instead of assuming one exact pad length.
	start := idx + len(needle)
	limit := start + 8
	if limit > len(blob) {
		limit = len(blob)
	}
	for p := start; p < limit; p++ {
		if p%2 != 0 {
			continue // UTF-16 is 2-byte aligned; an odd start yields mojibake
		}
		if s := decodeWide(blob[p:]); s != "" {
			return s
		}
	}
	return ""
}

// decodeWide reads a NUL-terminated UTF-16 string; returns "" for non-printable
// or implausible values so a mis-aligned read does not produce garbage.
func decodeWide(b []byte) string {
	var sb strings.Builder
	for i := 0; i+1 < len(b); i += 2 {
		r := rune(binary.LittleEndian.Uint16(b[i:]))
		if r == 0 {
			break
		}
		if r < 0x20 || (r > 0x7e && r < 0xa0) {
			return ""
		}
		sb.WriteRune(r)
		if sb.Len() > 512 {
			return ""
		}
	}
	return sb.String()
}

func parseManifest(data []byte) ManifestInfo {
	m := ManifestInfo{Present: len(data) > 0}
	text := strings.TrimPrefix(string(data), "\ufeff")
	if g := levelRE.FindStringSubmatch(text); len(g) == 2 {
		m.RequestedExecutionLevel = g[1]
	}
	if g := uiRE.FindStringSubmatch(text); len(g) == 2 {
		m.UIAccess = strings.EqualFold(g[1], "true")
	}
	return m
}

func machineName(m uint16) string {
	switch m {
	case 0x14c:
		return "x86"
	case 0x8664:
		return "amd64"
	case 0xaa64:
		return "arm64"
	case 0x1c4:
		return "arm"
	default:
		return fmt.Sprintf("0x%x", m)
	}
}

func subsystemName(s uint16) string {
	switch s {
	case 2:
		return "WINDOWS_GUI"
	case 3:
		return "WINDOWS_CUI"
	default:
		return fmt.Sprintf("0x%x", s)
	}
}

func indexOf(hay, needle []byte) int {
	if len(needle) == 0 || len(hay) < len(needle) {
		return -1
	}
	for i := 0; i+len(needle) <= len(hay); i++ {
		if hay[i] == needle[0] && string(hay[i:i+len(needle)]) == string(needle) {
			return i
		}
	}
	return -1
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
