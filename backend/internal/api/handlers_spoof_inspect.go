package api

import (
	"encoding/base64"
	"net/http"

	"sliverui/internal/peinfo"
)

const donorMaxJSON = 32 << 20

// handleSpoofVary rewrites the donor's FileVersion/ProductVersion tail in place
// (same UTF-16 length) so builds that clone one donor do not share identical
// version metadata. The operator applies the returned donor with the usual
// spoof-metadata call.
func (s *Server) handleSpoofVary(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, donorMaxJSON)
	var req struct {
		DataB64 string `json:"data_b64"`
		Seed    string `json:"seed"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil || len(data) == 0 {
		writeErr(w, http.StatusBadRequest, "data_b64 is not valid base64")
		return
	}
	out, changes, err := peinfo.VaryVersion(data, req.Seed)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data_b64": base64.StdEncoding.EncodeToString(out),
		"changes":  changes,
	})
}

// teamserver: what version info / manifest / icons would be cloned, and which
// properties would make the artifact *more* suspicious (elevation manifest,
// unsigned donor, no resources at all).
func (s *Server) handleSpoofInspect(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, donorMaxJSON)
	var req struct {
		DataB64 string `json:"data_b64"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.DataB64 == "" {
		writeErr(w, http.StatusBadRequest, "data_b64 is required")
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil || len(data) == 0 {
		writeErr(w, http.StatusBadRequest, "data_b64 is not valid base64")
		return
	}
	rep, err := peinfo.Inspect(data)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}
