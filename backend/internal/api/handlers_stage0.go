package api

import (
	"net/http"

	"sliverui/internal/stage0"
)

// handleStage0Hardening returns the delivery presets plus an assessment of the
// planned primitive. Offline: pure logic, no teamserver needed.
func (s *Server) handleStage0Hardening(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var in stage0.Input
	if !decodeBody(w, r, &in) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"report":  stage0.Assess(in),
		"presets": stage0.Presets(),
	})
}
