package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"sliverui/internal/httpc2profile"
)

func (s *Server) handleListHTTPC2Profiles(w http.ResponseWriter, r *http.Request) {
	c := s.requireClient(w)
	if c == nil {
		return
	}
	profiles, err := c.ListHTTPC2Profiles()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles})
}

func (s *Server) handleGetHTTPC2Profile(w http.ResponseWriter, r *http.Request) {
	c := s.requireClient(w)
	if c == nil {
		return
	}
	profile, err := c.GetHTTPC2Profile(r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, profile)
}

func (s *Server) handleSaveHTTPC2Profile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Overwrite *bool                  `json:"overwrite"`
		Config    *clientpb.HTTPC2Config `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Config == nil || req.Config.Name == "" {
		// Validate before the connection check so a malformed body is a 400
		// even when no teamserver is connected.
		writeErr(w, http.StatusBadRequest, "config.name is required")
		return
	}
	c := s.requireClient(w)
	if c == nil {
		return
	}
	// The editor's Save button is an upsert by default (create the blend, then
	// keep updating it). overwrite=false opts into create-only semantics.
	var err error
	if req.Overwrite != nil && !*req.Overwrite {
		err = c.SaveHTTPC2Profile(req.Config, false)
	} else {
		err = c.UpsertHTTPC2Profile(req.Config)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

// handleBlendHTTPC2Profile generates a non-stock profile for the editor. Pure
// logic: it needs no teamserver connection, so the UI can build a profile while
// the operator is still picking a listener.
func (s *Server) handleBlendHTTPC2Profile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Seed   string `json:"seed"`
		Preset string `json:"preset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	cfg := httpc2profile.Blend(req.Seed, req.Preset)
	writeJSON(w, http.StatusOK, map[string]any{
		"config":   cfg,
		"warnings": httpc2profile.Validate(cfg),
		"presets":  httpc2profile.Presets(),
		"preset":   httpc2profile.NormalizePreset(req.Preset),
	})
}

// handleValidateHTTPC2Profile reports why a profile would still be detectable
// (structural problems + the server-side "looks like Sliver default" check).
func (s *Server) handleValidateHTTPC2Profile(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Config *clientpb.HTTPC2Config `json:"config"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Config == nil {
		writeErr(w, http.StatusBadRequest, "config is required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"warnings": httpc2profile.Validate(req.Config),
	})
}

func (s *Server) handleListTrafficEncoders(w http.ResponseWriter, r *http.Request) {
	c := s.requireClient(w)
	if c == nil {
		return
	}
	encoders, err := c.ListTrafficEncoders()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"encoders": encoders})
}

func (s *Server) handleAddTrafficEncoder(w http.ResponseWriter, r *http.Request) {
	c := s.requireClient(w)
	if c == nil {
		return
	}
	var req struct {
		Name      string `json:"name"`
		WasmB64   string `json:"wasm_b64"`
		SkipTests bool   `json:"skip_tests"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.WasmB64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid wasm_b64")
		return
	}
	result, err := c.AddTrafficEncoder(req.Name, data, req.SkipTests)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleRemoveTrafficEncoder(w http.ResponseWriter, r *http.Request) {
	c := s.requireClient(w)
	if c == nil {
		return
	}
	if err := c.RemoveTrafficEncoder(r.PathValue("name")); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}
