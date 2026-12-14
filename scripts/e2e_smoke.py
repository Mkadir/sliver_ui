#!/usr/bin/env python3
"""End-to-end smoke test for Sliver UI — exercises every feature the UI exposes.

Talks to a running UI over HTTP with the same calls the frontend makes and
checks outcomes (not just status codes): login, read endpoints, OPSEC scorecard,
stage-0 hardening, HTTP C2 blend/validate/save, implant generation + manifest +
duplicate warnings, donor inspect/vary/spoof-metadata, loader builds (Go engine;
MinGW section packing is covered by `go test ./internal/loader`), stage
generation, listeners, shellcode encoders, regenerate, operator notes, and the
events WebSocket.

    # dev stack (Vite proxy -> backend on :8090)
    python3 scripts/e2e_smoke.py

    # container image (no Go toolchain inside -> --no-toolchain)
    python3 scripts/e2e_smoke.py --base http://127.0.0.1:8099 --no-toolchain

Exit code 0 = every check passed. Artifacts (implant exe, loader exe, stage blob)
are written to a temp dir (or --artifacts DIR) so they can be fed to
`make detect-scan` / `make detect-diff` / `scripts/results.py`.

The donor PE is synthesized in-process (RT_VERSION + RT_MANIFEST + a well-formed
Authenticode table), so the spoof checks need no MinGW toolchain.
"""
import argparse
import base64
import http.cookiejar
import json
import os
import socket
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.request


# --------------------------------------------------------------------- donor

def _pad4(b):
    return b + b"\x00" * (-len(b) % 4)


def _wide(s):
    return s.encode("utf-16-le") + b"\x00\x00"


def _mk_version(company, desc, ver):
    b = _pad4(_wide("VS_VERSION_INFO"))
    b += b"\x00" * 52  # VS_FIXEDFILEINFO (contents unused by Inspect)
    for k, v in (("CompanyName", company), ("FileDescription", desc),
                 ("ProductName", desc), ("ProductVersion", ver)):
        b = _pad4(_wide(k)) + _pad4(_wide(v))
    return b


def _mk_manifest(level):
    return "\n".join([
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">',
        "  <trustInfo><security><requestedPrivileges>",
        f'    <requestedExecutionLevel level="{level}" uiAccess="false"/>',
        "  </requestedPrivileges></security></trustInfo>",
        "</assembly>",
    ]).encode()


def _build_rsrc(types):
    """root dir -> type dir -> name dir -> lang dir -> data entry -> blob."""
    hdr, ent, dent = 16, 8, 16
    per = hdr * 3 + ent * 3 + dent
    total = hdr + ent * len(types) + sum(per + 4 * -(-len(d) // 4) for _, d in types)
    b = bytearray(total)

    def put_dir(off, n):
        struct.pack_into("<H", b, off + 14, n)

    def put_ent(off, name, child, subdir):
        struct.pack_into("<II", b, off, name, child | (0x80000000 if subdir else 0))

    put_dir(0, len(types))
    cur = hdr + ent * len(types)
    for i, (tid, data) in enumerate(types):
        put_ent(hdr + i * ent, tid, cur, True)
        put_dir(cur, 1)
        put_ent(cur + hdr, 1, cur + hdr + ent, True)
        name_dir = cur + hdr + ent
        put_dir(name_dir, 1)
        put_ent(name_dir + hdr, 1033, name_dir + hdr + ent, True)
        lang_dir = name_dir + hdr + ent
        put_dir(lang_dir, 1)
        leaf = lang_dir + hdr + ent
        data_off = leaf + dent
        put_ent(lang_dir + hdr, 1033, leaf, False)
        struct.pack_into("<II", b, leaf, 0x1000 + data_off, len(data))
        b[data_off:data_off + len(data)] = data
        cur = data_off + 4 * -(-len(data) // 4)
    return bytes(b)


def make_donor(path, signed=True):
    """Write a minimal PE32+ donor (RT_VERSION, RT_MANIFEST, cert table)."""
    rsrc = _build_rsrc([
        (16, _mk_version("Contoso Ltd.", "Contoso Update Service", "4.2.1.0")),
        (24, _mk_manifest("asInvoker")),
    ])
    hdr_size, cert_size = 0x200, 1024
    rsrc_raw = 4 * -(-len(rsrc) // 4)
    cert_off = (hdr_size + rsrc_raw + 7) & ~7
    size = cert_off + cert_size if signed else hdr_size + rsrc_raw
    b = bytearray(size)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x40)
    b[0x40:0x44] = b"PE\x00\x00"
    bin_ = 0x44
    struct.pack_into("<HHH", b, bin_, 0x8664, 1, 0)
    struct.pack_into("<H", b, bin_ + 16, 0xF0)  # SizeOfOptionalHeader (PE32+)
    opt = 0x58
    struct.pack_into("<H", b, opt, 0x20B)       # PE32+ magic
    struct.pack_into("<H", b, opt + 68, 3)      # WINDOWS_CUI
    dd = opt + 112
    struct.pack_into("<II", b, dd + 2 * 8, 0x1000, len(rsrc))
    if signed:
        struct.pack_into("<II", b, dd + 4 * 8, cert_off, cert_size)
        struct.pack_into("<IHH", b, cert_off, cert_size, 0x0200, 0x0002)
    sec = 0x58 + 0xF0
    b[sec:sec + 8] = b".rsrc\x00\x00\x00"
    struct.pack_into("<IIIII", b, sec + 8, len(rsrc), 0x1000, rsrc_raw, hdr_size, 0)
    b[hdr_size:hdr_size + len(rsrc)] = rsrc
    with open(path, "wb") as fh:
        fh.write(bytes(b))
    return path


# -------------------------------------------------------------------- client

class E2E:
    def __init__(self, base, user, password, artifacts, no_toolchain):
        self.base = base.rstrip("/")
        self.user = user
        self.password = password
        self.artifacts = artifacts
        self.no_toolchain = no_toolchain
        self.results = []
        jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        self.jar = jar

    def check(self, name, ok, detail=""):
        self.results.append((name, bool(ok), detail))
        print(("PASS" if ok else "FAIL") + f"  {name}" + (f"\n      {detail}" if detail and not ok else ""),
              flush=True)

    def call(self, method, path, body=None, timeout=900, opener=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"content-type": "application/json"})
        try:
            with (opener or self.opener).open(req, timeout=timeout) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw or b"{}")
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw or b"{}")
            except Exception:
                return e.code, {"raw": raw[:400].decode("utf-8", "replace")}
        except urllib.error.URLError as e:
            print(f"cannot reach {self.base}: {e}", file=sys.stderr)
            raise SystemExit(2)

    def ws_status(self, path):
        hostport = self.base.split("//", 1)[1].split("/")[0]
        host, _, port = hostport.partition(":")
        sock = socket.create_connection((host, int(port or 80)), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        cookie = "; ".join(f"{c.name}={c.value}" for c in self.jar)
        req = (f"GET {path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
               f"Sec-WebSocket-Version: 13\r\nCookie: {cookie}\r\n\r\n").encode()
        sock.sendall(req)
        line = sock.recv(64).split(b"\r\n", 1)[0].decode("utf-8", "replace")
        sock.close()
        try:
            return int(line.split()[1])
        except Exception:
            return 0

    def save(self, name, b64):
        if not b64:
            return ""
        path = os.path.join(self.artifacts, name)
        with open(path, "wb") as fh:
            fh.write(base64.b64decode(b64))
        return path



# --------------------------------------------------------------------- suite

def run(e2e, donor_path):
    call, check = e2e.call, e2e.check

    # auth --------------------------------------------------------------
    code, body = call("POST", "/api/auth/login", {"username": e2e.user, "password": "wrong"})
    check("auth: wrong password rejected", code == 401, f"{code} {body}")
    code, body = call("POST", "/api/auth/login", {"username": e2e.user, "password": e2e.password})
    check("auth: login", code == 200, f"{code} {body}")
    code, me = call("GET", "/api/auth/me")
    check("auth: me", code == 200 and me.get("authenticated") is True and me.get("user") == e2e.user,
          f"{code} {me}")
    anon = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    code, _ = call("GET", "/api/info", opener=anon)
    check("auth: 401 without cookie", code == 401, f"{code}")

    # basics ------------------------------------------------------------
    code, info = call("GET", "/api/info")
    check("info: connected", code == 200 and info.get("connected") is True, f"{code} {info}")
    code, cfg = call("GET", "/api/config/implant-profile")
    check("config: profile known",
          code == 200 and cfg.get("profile") in ("lite", "minimal", "minimal+", "full"), f"{code} {cfg}")
    check("config: amsi_patch flag present",
          isinstance(cfg.get("features", {}).get("amsi_patch"), bool), f"{cfg}")

    reads = [
        "/api/overview", "/api/profiles", "/api/builders", "/api/external-builders",
        "/api/implant-profiles", "/api/jobs", "/api/events", "/api/sessions",
        "/api/beacons", "/api/hosts", "/api/loot", "/api/canaries", "/api/operators",
        "/api/compiler", "/api/http-c2-profiles", "/api/traffic-encoders",
        "/api/stage-listeners", "/api/aliases", "/api/armory", "/api/websites",
        "/api/portfwd", "/api/socks", "/api/build-manifest",
        "/api/operator/notes", "/api/operator/locks", "/api/operator/reactions",
        "/api/operator/reaction-log", "/api/operator/audit", "/api/wg/config",
    ]
    bad = []
    for path in reads:
        code, body = call("GET", path)
        # /api/armory proxies the GitHub API; a rate-limited lab IP is not a UI
        # regression (the handler already surfaces it as a 502).
        if code == 502 and path == "/api/armory" and "rate limit" in str(body):
            continue
        if code != 200:
            bad.append(f"{path}={code} {body}")
    check(f"read endpoints ({len(reads)})", not bad, "\n      ".join(bad))


    # opsec -------------------------------------------------------------
    code, good = call("POST", "/api/opsec/score", {
        "protocols": ["mtls"], "beacon": True, "interval": 60, "jitter": 30,
        "format": "exe", "donor_used": True, "canary_domains": 1,
        "limit_hostname": "lab-01", "trim_profile": "minimal+",
        "evasion": True, "obfuscate": True, "name": "e2e-clean",
    })
    check("opsec: clean plan scores 100", code == 200 and good.get("score") == 100, f"{code} {good}")
    code, badp = call("POST", "/api/opsec/score", {
        "protocols": ["https"], "beacon": True, "interval": 5, "jitter": 0,
        "format": "exe", "debug": True, "replace_existing": True,
        "http_c2_profile": "default", "persistence": "runkey_hkcu",
    })
    ids = {f["id"] for f in badp.get("findings", [])}
    want = {"http-profile-stock", "interval-fast", "jitter-low", "debug-build",
            "replace-existing", "persistence-on"}
    check("opsec: bad plan flagged",
          code == 200 and badp.get("score", 100) < 60 and want <= ids,
          f"{code} score={badp.get('score')} missing={sorted(want - ids)}")

    # stage0 ------------------------------------------------------------
    code, loud = call("POST", "/api/stage0/hardening", {
        "primitive": "mshta-rundll32", "download": "browser", "from_temp": True, "staged": False,
    })
    rep = loud.get("report", {})
    joined = "\n".join(rep.get("findings", []))
    check("stage0: loud combo is high risk",
          code == 200 and rep.get("risk") == "high" and "Mark-of-the-Web" in joined
          and "impersonated system tools" in joined, f"{code} {rep}")
    presets = loud.get("presets", [])
    check("stage0: presets ordered quietest-first",
          len(presets) >= 6 and presets[0]["risk"] == "low" and presets[-1]["risk"] == "high",
          f"{len(presets)} {[p['risk'] for p in presets]}")
    code, quiet = call("POST", "/api/stage0/hardening", {
        "primitive": "signed-host-sideload", "download": "installer", "staged": True,
    })
    check("stage0: signed sideload is low risk",
          code == 200 and quiet.get("report", {}).get("risk") == "low", f"{code} {quiet}")

    # httpc2 ------------------------------------------------------------
    blended = None
    for preset in ("updater", "cdn", "api"):
        code, b = call("POST", "/api/http-c2-profiles/blend", {"seed": f"e2e-{preset}", "preset": preset})
        ccfg = b.get("config") or {}
        ic = ccfg.get("ImplantConfig") or {}
        ok = (code == 200 and str(ccfg.get("Name", "")).startswith("blend-")
              and not b.get("warnings") and ic.get("NonceQueryLength", 0) >= 6 and ic.get("extensions"))
        check(f"httpc2: blend {preset}", ok, f"{code} {b}")
        if preset == "updater":
            blended = ccfg
    code, val = call("POST", "/api/http-c2-profiles/validate", {"config": blended})
    check("httpc2: blended profile validates clean", code == 200 and val.get("warnings") == [],
          f"{code} {val}")
    stock = {"Name": "default", "ImplantConfig": {
        "NonceQueryLength": 1, "extensions": [".php", ".js", ".png", ".woff"],
        "PathSegments": [{"Value": "news"}]}}
    code, val = call("POST", "/api/http-c2-profiles/validate", {"config": stock})
    joined = "\n".join(val.get("warnings", []))
    check("httpc2: stock default rejected with reasons",
          code == 200 and "public default fingerprint" in joined and "nonce" in joined, f"{code} {val}")
    code, saved = call("POST", "/api/http-c2-profiles", {"overwrite": True, "config": blended})
    check("httpc2: blended profile saved (upsert)", code == 200 and saved.get("success"),
          f"{code} {saved}")


    # generate ----------------------------------------------------------
    gen_cfg = {"name": "e2e-mtls", "os": "windows", "arch": "amd64", "format": "exe",
               "c2": [{"address": "sliver-teamserver:31337", "protocol": "mtls"}],
               "interval": 45, "jitter": 25, "replace_existing": True}
    t0 = time.time()
    code, gen = call("POST", "/api/generate", gen_cfg)
    take = time.time() - t0
    check("generate: mtls exe", code == 200 and gen.get("success") and gen.get("size", 0) > 7_000_000
          and len(gen.get("sha256", "")) == 64, f"{code} {str(gen)[:400]}")
    print(f"      (mtls build {take:.1f}s, {gen.get('size')} bytes, sha {str(gen.get('sha256'))[:12]})")
    e2e.save("implant.exe", gen.get("data"))

    code, gen2 = call("POST", "/api/generate", dict(gen_cfg, name="e2e-mtls"))
    check("generate: duplicate name warns", code == 200 and bool(gen2.get("manifest_warnings")),
          f"{code} {gen2.get('manifest_warnings')}")
    code, man = call("GET", "/api/build-manifest?limit=50")
    entry = next((e for e in man.get("builds", []) if e["name"] == "e2e-mtls"), {})
    check("manifest: entry recorded with score",
          code == 200 and entry.get("sha256") and entry.get("score", 0) > 0 and entry.get("trim_profile"),
          f"{code} {entry}")

    # https without a profile must auto-blend instead of failing
    code, auto = call("POST", "/api/generate", {
        "name": "e2e-autoblend", "os": "windows", "arch": "amd64", "format": "exe",
        "c2": [{"address": "sliver-teamserver:443", "protocol": "https"}],
        "interval": 60, "jitter": 30, "replace_existing": True, "auto_blend_preset": "cdn",
    })
    check("generate: https auto-blends a profile", code == 200 and auto.get("success"),
          f"{code} {str(auto)[:400]}")
    code, man = call("GET", "/api/build-manifest?limit=50")
    autoentry = next((e for e in man.get("builds", []) if e["name"] == "e2e-autoblend"), {})
    check("generate: auto-blend profile recorded",
          str(autoentry.get("http_c2_profile", "")).startswith("blend-"), f"{autoentry}")

    # spoof ---------------------------------------------------------------
    donor = open(donor_path, "rb").read()
    b64 = base64.b64encode(donor).decode()
    code, rep = call("POST", "/api/spoof/inspect", {"data_b64": b64})
    ver = rep.get("version") or {}
    check("spoof: donor inspected (version + manifest)",
          code == 200 and ver.get("found") and rep.get("manifest", {}).get("present")
          and ver.get("product_version"), f"{code} {str(rep)[:400]}")
    code, var = call("POST", "/api/spoof/vary", {"data_b64": b64, "seed": "e2e"})
    varied = base64.b64decode(var.get("data_b64", "") or "")
    check("spoof: version varied same-length",
          code == 200 and bool(var.get("changes")) and len(varied) == len(donor),
          f"{code} changes={var.get('changes')} len={len(varied)} vs {len(donor)}")
    code, rep2 = call("POST", "/api/spoof/inspect", {"data_b64": var.get("data_b64", "")})
    v2 = rep2.get("version") or {}
    check("spoof: varied donor has new version",
          code == 200 and v2.get("product_version") not in (None, ver.get("product_version")),
          f"{ver} -> {v2}")
    bad_pe = base64.b64encode(b"MZ" + b"\x00" * 200).decode()
    code, _ = call("POST", "/api/spoof/inspect", {"data_b64": bad_pe})
    check("spoof: non-PE rejected", code == 400, f"{code}")

    # loader --------------------------------------------------------------
    payload = (b"\x90" * (3 << 20)) + os.urandom(1 << 20)
    pl_b64 = base64.b64encode(payload).decode()
    code, comp = call("POST", "/api/loaders/build",
                      {"data_b64": pl_b64, "os": "windows", "arch": "amd64", "name": "e2e-loader"})
    if e2e.no_toolchain:
        check("loader: no toolchain -> clear 500",
              code == 500 and "toolchain not found" in str(comp), f"{code} {comp}")
    else:
        art = base64.b64decode(comp.get("data_b64", "") or "")
        check("loader: go build compressed",
              code == 200 and art[:2] == b"MZ" and comp.get("size", 0) < len(payload),
              f"{code} {str(comp)[:300]}")
        print(f"      (go loader {comp.get('size')} bytes for {comp.get('payload_size')} payload, "
              f"engine={comp.get('engine')})")
        e2e.save("loader.exe", comp.get("data_b64"))
        code, raw = call("POST", "/api/loaders/build",
                         {"data_b64": pl_b64, "os": "windows", "arch": "amd64",
                          "name": "e2e-loader-raw", "no_compress": True})
        check("loader: no_compress is larger",
              code == 200 and raw.get("size", 0) > comp.get("size", 0),
              f"{code} {raw.get('size')} vs {comp.get('size')}")
        code, legacy = call("POST", "/api/loaders/build",
                            {"data_b64": pl_b64, "os": "windows", "arch": "amd64",
                             "name": "e2e-legacy", "embed_mode": "overlay", "force_go": True})
        check("loader: legacy embed_mode accepted on go engine", code == 200,
              f"{code} {str(legacy)[:300]}")
        code, elfx = call("POST", "/api/loaders/build",
                          {"data_b64": pl_b64, "os": "linux", "arch": "amd64",
                           "name": "e2e-loader-linux"})
        elf = base64.b64decode(elfx.get("data_b64", "") or "")
        check("loader: linux ELF wrap", code == 200 and elf[:4] == b"\x7fELF",
              f"{code} {str(elfx)[:300]}")
    code, _ = call("POST", "/api/loaders/build",
                   {"data_b64": pl_b64, "os": "windows", "arch": "amd64",
                    "name": "e2e-bad", "embed_mode": "packer"})
    check("loader: invalid embed_mode rejected", code == 400, f"{code}")


    # stage ---------------------------------------------------------------
    # Stage builds are row-per-name on the teamserver (no replace flag), so each
    # run needs a fresh name; the profile is reused on purpose.
    stage_name = "e2e-stage-" + time.strftime("%H%M%S")
    code, _ = call("POST", "/api/implant-profiles",
                   {"name": "e2e-prof", "is_beacon": True,
                    "config": dict(gen_cfg, name="e2e-prof")})
    check("stage: profile saved", code == 200, f"{code}")
    code, st = call("POST", "/api/stage/generate",
                    {"profile": "e2e-prof", "name": stage_name, "aes_key": "0123456789abcdef"})
    check("stage: encrypted stage generated",
          code == 200 and st.get("size", 0) > 100_000 and st.get("encrypted") is True, f"{code} {st}")
    e2e.save("stage.bin", st.get("data_b64"))
    code, dup = call("POST", "/api/stage/generate",
                     {"profile": "e2e-prof", "name": stage_name, "aes_key": "0123456789abcdef"})
    check("stage: duplicate name -> actionable 500",
          code == 500 and "already exists" in str(dup) and "pick another name" in str(dup),
          f"{code} {dup}")

    # advanced ------------------------------------------------------------
    code, sm = call("POST", "/api/implant-builds/e2e-mtls/spoof-metadata",
                    {"source_name": "donor.exe", "source_b64": b64})
    check("spoof-metadata: donor applied to build", code == 200, f"{code} {sm}")
    code, regen = call("POST", "/api/regenerate", {"implantName": "e2e-mtls"})
    regen_sha = regen.get("sha256") or regen.get("sha") or ""
    check("regenerate: new bytes for same name",
          code == 200 and regen_sha and regen_sha != gen.get("sha256"), f"{code} {str(regen)[:300]}")
    e2e.save("implant-regen.exe", regen.get("data"))
    sc = (b"\xc3" * 64) + os.urandom(64)
    code, enc = call("POST", "/api/shellcode/encode",
                     {"data_b64": base64.b64encode(sc).decode(),
                      "encoder": "xor", "arch": "amd64", "iterations": 2})
    out = base64.b64decode(enc.get("data_b64", "") or "")
    check("shellcode: xor encoder round trip",
          code == 200 and len(out) >= len(sc) and out != sc, f"{code} {str(enc)[:300]}")

    # listener ------------------------------------------------------------
    code, ls = call("POST", "/api/listeners", {"type": "mtls", "addr": "0.0.0.0", "port": 40044})
    check("listener: start mtls", code == 200, f"{code} {ls}")
    code, jobs = call("GET", "/api/jobs")
    check("listener: visible in jobs",
          code == 200 and any("40044" in json.dumps(j) for j in jobs.get("jobs", [])),
          f"{str(jobs)[:300]}")
    lid = ls.get("job_id") or ls.get("id") or ""
    if lid:
        code, _ = call("DELETE", f"/api/listeners/{lid}")
        check("listener: stopped", code == 200, f"{code}")
        code, jobs = call("GET", "/api/jobs")
        check("listener: gone from jobs",
              not any("40044" in json.dumps(j) for j in jobs.get("jobs", [])), f"{str(jobs)[:300]}")

    # operator notes -------------------------------------------------------
    code, _ = call("PUT", "/api/operator/notes/e2e-note",
                   {"kind": "session", "tags": ["e2e"], "comment": "smoke", "campaign": "e2e"})
    check("notes: put", code == 200, f"{code}")
    code, note = call("GET", "/api/operator/notes/e2e-note")
    check("notes: get", code == 200 and note.get("comment") == "smoke", f"{code} {note}")
    code, _ = call("DELETE", "/api/operator/notes/e2e-note")
    check("notes: delete", code == 200, f"{code}")

    # events websocket -----------------------------------------------------
    check("ws: /ws/events upgrades", e2e.ws_status("/ws/events") == 101, "handshake")

    failed = [r for r in e2e.results if not r[1]]
    print(f"\n{len(e2e.results) - len(failed)}/{len(e2e.results)} checks passed")
    if failed:
        for name, _, _ in failed:
            print(f"FAILED: {name}")
        return 1
    print(f"artifacts: {e2e.artifacts}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", default=os.environ.get("E2E_BASE", "http://127.0.0.1:5173"),
                    help="UI base URL (default: Vite dev server)")
    ap.add_argument("--user", default=os.environ.get("E2E_USER", "admin"))
    ap.add_argument("--password", default=os.environ.get("E2E_PASS", "change-me"))
    ap.add_argument("--artifacts", default=os.environ.get("E2E_ARTIFACTS", ""),
                    help="directory for built artifacts (default: a temp dir)")
    ap.add_argument("--donor", default=os.environ.get("E2E_DONOR", ""),
                    help="donor PE to use instead of the synthesized fixture")
    ap.add_argument("--no-toolchain", action="store_true",
                    default=os.environ.get("E2E_NO_TOOLCHAIN") == "1",
                    help="expect loader builds to fail (the container image has no Go)")
    args = ap.parse_args()
    artifacts = args.artifacts or tempfile.mkdtemp(prefix="sliverui-e2e-")
    os.makedirs(artifacts, exist_ok=True)
    donor = args.donor or os.path.join(artifacts, "donor.exe")
    if not os.path.exists(donor):
        make_donor(donor)
    e2e = E2E(args.base, args.user, args.password, artifacts, args.no_toolchain)
    print(f"e2e against {e2e.base} (artifacts in {artifacts})\n")
    return run(e2e, donor)


if __name__ == "__main__":
    raise SystemExit(main())

