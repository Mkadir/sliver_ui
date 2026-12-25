BIN      ?= sliver-ui
GO       ?= go
NPM      ?= npm

# On Windows the binary is linked as a GUI subsystem so it starts without a
# cmd console window. Extra ldflags can be appended via GO_LDFLAGS.
GOOS       := $(shell $(GO) env GOOS)
GO_LDFLAGS ?=
ifeq ($(GOOS),windows)
GO_LDFLAGS += -H=windowsgui
endif

.PHONY: all frontend-build backend-build build test vet run dev up clean sliver-server sliverpatch pack-bundle docker-build docker-up docker-teamserver-up docker-teamserver-full docker-teamserver-mingw docker-down docker-logs detect-scan detect-diff desktop-deps desktop-run desktop-dist

all: build

## frontend-build: install deps, build the web client, copy output into the
## embedded backend directory (backend/web/dist).
frontend-build:
	cd frontend && $(NPM) ci && $(NPM) run build
	rm -rf backend/web/dist
	mkdir -p backend/web/dist
	cp -r frontend/dist/* backend/web/dist/

## backend-build: build the single Go binary (trimpath, no VCS stamp — safer for bundles).
backend-build:
	cd backend && CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags "-s -w $(GO_LDFLAGS)" -o ../$(BIN) .

## build: full single-binary production build (frontend embedded in backend).
build: frontend-build backend-build

## desktop-deps: install Electron + electron-builder for desktop/ (first run ~150 MB).
desktop-deps:
	cd desktop && npm install

## desktop-run: start the desktop app from source. Needs `make build` first so
## the backend binary exists at ./sliver-ui (or set SLIVER_UI_BIN).
desktop-run:
	cd desktop && npm start

## desktop-dist: build the backend + package the desktop app for this OS into
## desktop/dist/ (dmg+zip on macOS, NSIS on Windows, AppImage on Linux).
desktop-dist: build
	cd desktop && npm install && npm run dist

## test: run frontend and backend tests.
test:
	cd frontend && $(NPM) test
	cd backend && $(GO) test ./...

## e2e: end-to-end smoke against a running UI (default: the dev server on :5173).
## Exercises auth, OPSEC, stage-0, HTTP C2 blend, generate+manifest, spoof,
## loaders, stage, listeners and the events socket; exits 1 on any failure.
##   E2E_BASE=http://127.0.0.1:8099 E2E_NO_TOOLCHAIN=1 make e2e
e2e:
	python3 scripts/e2e_smoke.py

## vet: run go vet on the backend.
vet:
	cd backend && $(GO) vet ./...

## run: build and start the single binary.
run: build
	./$(BIN) --addr 0.0.0.0:8080

## dev: start the API server and the Vite dev server (frontend proxies /api).
dev:
	cd backend && $(GO) run . --addr 0.0.0.0:8080 &
	cd frontend && $(NPM) run dev

## dev-local: run from source against a running teamserver, with a profile that
## is rewritten to the published port (docker/sliver-client profiles point at the
## compose service name). Picks a free API port when :8080 is taken and points
## the Vite proxy at it. Ctrl-C stops both. See scripts/dev-local.sh.
dev-local:
	bash scripts/dev-local.sh

## dev-lan: same stack bound to 0.0.0.0 so another device on the network can
## open http://<lan-ip>:5173. Prints the LAN URL, and warns when the teamserver
## port is still loopback-only (set SLIVER_TEAMSERVER_BIND=0.0.0.0 in .env so
## implants and a second operator/UI can dial <lan-ip>:31337).
dev-lan:
	LAN=1 bash scripts/dev-local.sh

## lan-profile: write docker/sliver-client/<name>-lan.json with lhost=<lan-ip>
## so another device (second UI / sliver-client) can dial the teamserver over
## the LAN. Requires SLIVER_TEAMSERVER_BIND=0.0.0.0 on the teamserver.
lan-profile:
	bash scripts/lan-profile.sh $(LAN_IP)

## sliverpatch: apply generator patches to third_party/sliver (fetch first).
sliverpatch:
	bash scripts/fetch-sliver.sh
	cd backend && $(GO) run ./cmd/sliverpatch -root ../third_party/sliver -generator

## sliver-server: fetch v1.7.3, patch generator, build sliver-server + sliver-client.
sliver-server:
	bash scripts/build-sliver-server.sh

## pack-bundle: offline tar.gz under dist/ (binaries + setup.sh; no GitHub required on target).
pack-bundle:
	bash scripts/pack-release-bundle.sh

## docker-build: build the local UI image (patched Sliver sources built inside).
docker-build:
	docker build -t sliver-ui:local .

## docker-build-loaders: UI image + Go toolchain inside, so Loaders → Build
## executable works in the container too (+~240 MB; the plain image is
## compiler-free and answers "Go toolchain not found").
docker-build-loaders: docker-build
	docker build -t sliver-ui:loaders -f Dockerfile.loaders .
	@echo "[*] switch with: SLIVER_UI_IMAGE=sliver-ui:loaders docker compose up -d --force-recreate sliver-ui"

## docker-up: start the UI container on http://localhost:8080 (copies .env.example if missing).
docker-up:
	@if [ ! -f .env ] && [ -f .env.example ]; then cp .env.example .env; echo "[*] wrote .env from .env.example — edit SLIVER_UI_PASS"; fi
	docker compose up -d --build

## up: first run on a fresh host — build the images, start the teamserver, wait
## for the operator profile it writes, then start the UI already connected.
##   git clone <repo> && cd sliver_ui && make up
## Prints the UI URL and the generated password (written to .env).
up:
	@if [ ! -f .env ]; then \
		cp .env.example .env; \
		pw=$$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))'); \
		sed -i.bak "s|^SLIVER_UI_PASS=.*|SLIVER_UI_PASS=$$pw|" .env && rm -f .env.bak; \
		echo "[*] wrote .env with a random SLIVER_UI_PASS: $$pw"; \
	fi
	docker compose --profile teamserver up -d --build sliver-teamserver
	@bash scripts/wait-profile.sh
	@profile=$$(bash scripts/wait-profile.sh | head -1); \
		if ! grep -qE '^SLIVER_PROFILE=.+' .env; then \
			sed -i.bak "s|^SLIVER_PROFILE=.*|SLIVER_PROFILE=$$profile|" .env && rm -f .env.bak; \
			echo "[*] SLIVER_PROFILE=$$profile (written to .env)"; \
		fi
	docker compose up -d --build sliver-ui
	@port=$$(grep -E '^SLIVER_UI_PORT=' .env | cut -d= -f2); user=$$(grep -E '^SLIVER_UI_USER=' .env | cut -d= -f2); \
		echo; echo "[*] UI: http://localhost:$${port:-8080}  (login $$user / SLIVER_UI_PASS from .env)"; \
		sleep 3; docker compose ps --format 'table {{.Name}}\t{{.Status}}'

## docker-teamserver-up: start the optional patched teamserver too (slow first build).
docker-teamserver-up:
	@if [ ! -f .env ] && [ -f .env.example ]; then cp .env.example .env; echo "[*] wrote .env from .env.example — edit SLIVER_UI_PASS"; fi
	docker compose --profile teamserver up -d --build

## docker-teamserver-full: build the full-feature teamserver image (no implant trim).
docker-teamserver-full:
	docker build --build-arg SLIVER_TRIM=0 -t sliver-teamserver:full -f Dockerfile.teamserver .
	@echo "[*] switch with: SLIVER_TEAMSERVER_IMAGE=sliver-teamserver:full docker compose --profile teamserver up -d"

## docker-teamserver-mingw: lite teamserver + MinGW, so windows `shared` (DLL)
## implants can be built (+~200 MB image). exe/service/shellcode do not need it.
docker-teamserver-mingw:
	docker build --build-arg SLIVER_TRIM=1 --build-arg SLIVER_MINGW=1 -t sliver-teamserver:mingw -f Dockerfile.teamserver .
	@echo "[*] switch with: SLIVER_TEAMSERVER_IMAGE=sliver-teamserver:mingw docker compose --profile teamserver up -d"

## detect-scan: offline static self-check of built artifacts (entropy, trimmed
## libs, branding strings). Exits 1 if a branding string survived.
##   DETECT_FILES="implant.exe implant.bin" make detect-scan
detect-scan:
	@test -n "$(DETECT_FILES)" || { echo 'usage: DETECT_FILES="file..." make detect-scan' >&2; exit 2; }
	python3 scripts/av_selfcheck.py $(DETECT_FILES)

## detect-diff: compare two artifacts and exit 1 on a static regression
## (branding back, trim lost, size growth > MAX_GROWTH%, entropy +MAX_ENTROPY).
##   OLD=build/lite-old.exe NEW=build/lite-new.exe make detect-diff
MAX_GROWTH ?= 5
MAX_ENTROPY ?= 0.2
detect-diff:
	@test -n "$(OLD)" -a -n "$(NEW)" || { echo 'usage: OLD=old.exe NEW=new.exe make detect-diff' >&2; exit 2; }
	python3 scripts/av_selfcheck.py --diff --max-size-growth $(MAX_GROWTH) \
		--max-entropy-delta $(MAX_ENTROPY) "$(OLD)" "$(NEW)"

## docker-down: stop the UI container (keeps the data volume).
docker-down:
	docker compose down

## docker-logs: follow the UI container logs.
docker-logs:
	docker compose logs -f sliver-ui

## clean: remove build artifacts (keeps backend/web/dist/.gitkeep for go:embed).
clean:
	rm -f $(BIN) sliver-server sliver-client
	rm -rf frontend/dist
	rm -rf backend/web/dist/*
	touch backend/web/dist/.gitkeep
