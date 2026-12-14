package peinfo

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"regexp"
)

// Change is one in-place string rewrite (same byte length by construction).
type Change struct {
	Key string `json:"key"`
	Old string `json:"old"`
	New string `json:"new"`
}

// numericVersion matches "1.2.3.4" style prefixes so only digits are rewritten.
var numericVersion = regexp.MustCompile(`^(\d+(?:\.\d+){0,2}\.)(\d{1,5})`)

// VaryVersion rewrites the last numeric component of FileVersion/ProductVersion
// *in place* (same UTF-16 length, digits only, '.' left where it was) so two
// builds that clone the same donor do not share identical version metadata.
//
// In-place + same length is a hard requirement: the VERSIONINFO block lengths
// must not change or the resource tree becomes invalid. Values without a safe
// numeric tail are left untouched.
func VaryVersion(data []byte, seed string) ([]byte, []Change, error) {
	if _, err := Inspect(data); err != nil {
		return nil, nil, err
	}
	off, size := versionBlob(data)
	if off < 0 || size <= 0 {
		return nil, nil, fmt.Errorf("donor has no RT_VERSION resource")
	}
	out := append([]byte(nil), data...)
	h := sha256.Sum256([]byte(seed))
	changes := make([]Change, 0, 2)
	for i, key := range []string{"FileVersion", "ProductVersion"} {
		voff, ok := valueOffset(out[off:off+size], key)
		if !ok {
			continue
		}
		abs := off + voff
		cur := decodeWide(out[abs:])
		m := numericVersion.FindStringSubmatch(cur)
		if len(m) != 3 {
			continue
		}
		oldTail := m[2]
		newTail := fmt.Sprintf("%0*d", len(oldTail), int(h[i])%intPow10(len(oldTail)))
		if newTail == oldTail {
			continue
		}
		putWide(out, abs+len(utf16le(m[1])), newTail)
		changes = append(changes, Change{
			Key: key,
			Old: cur,
			New: m[1] + newTail + cur[len(m[1])+len(oldTail):],
		})
	}
	return out, changes, nil
}

func intPow10(n int) int {
	v := 1
	for i := 0; i < n && v < 1<<30; i++ {
		v *= 10
	}
	return v
}

// putWide overwrites a UTF-16LE string in place (caller guarantees the length).
func putWide(dst []byte, off int, s string) {
	b := utf16le(s)
	if off < 0 || off+len(b) > len(dst) {
		return
	}
	copy(dst[off:], b)
}

// versionBlob returns the file offset and size of the RT_VERSION resource.
func versionBlob(data []byte) (int, int) {
	e := int(binary.LittleEndian.Uint32(data[0x3c:]))
	if e <= 0 || e+24 > len(data) {
		return -1, 0
	}
	optsz := int(binary.LittleEndian.Uint16(data[e+20:]))
	nsec := int(binary.LittleEndian.Uint16(data[e+6:]))
	opt := e + 24
	dd := opt + 96
	if binary.LittleEndian.Uint16(data[opt:]) == 0x20b {
		dd = opt + 112
	}
	if dd+8*16 > len(data) {
		return -1, 0
	}
	resRVA := binary.LittleEndian.Uint32(data[dd+2*8:])
	secs := readSections(data, e+24+optsz, nsec)
	rsrc := rvaToOffset(secs, resRVA)
	if rsrc < 0 || rsrc >= len(data) {
		return -1, 0
	}
	for _, r := range walkResources(data, rsrc, func(rva uint32) int { return rvaToOffset(secs, rva) }) {
		if r.TypeID == 16 && r.Size > 0 && r.Off > 0 {
			return r.Off, r.Size
		}
	}
	return -1, 0
}

// valueOffset returns the offset (within blob) of the UTF-16 value after key.
func valueOffset(blob []byte, key string) (int, bool) {
	needle := utf16le(key)
	idx := indexOf(blob, needle)
	if idx < 0 {
		return 0, false
	}
	start := idx + len(needle)
	limit := start + 8
	if limit > len(blob) {
		limit = len(blob)
	}
	for p := start; p < limit; p++ {
		if p%2 != 0 {
			continue
		}
		if decodeWide(blob[p:]) != "" {
			return p, true
		}
	}
	return 0, false
}
