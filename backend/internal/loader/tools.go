package loader

// ToolchainStatus reports which loader compilers this host can run, so the UI
// can explain (and disable) builds instead of failing with "Go toolchain not
// found". The Docker image ships without a compiler; `make dev` uses the host's.
func ToolchainStatus() (goOK, mingwOK bool) {
	if _, err := lookGo(); err == nil {
		goOK = true
	}
	if _, err := lookMingw("amd64"); err == nil {
		mingwOK = true
	}
	return goOK, mingwOK
}
