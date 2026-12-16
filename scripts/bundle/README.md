# Offline bundle

Server install (only steps required):

```bash
tar xzf sliver-ui-bundle-linux-amd64-*.tar.gz
cd sliver-ui-bundle-linux-amd64-*
sudo bash setup.sh
```

## What setup.sh does

1. Installs OS deps (`git`, `curl`, …) needed for implant generate
2. On low-RAM hosts, creates a 2 GiB swapfile when missing
3. **Replaces** previous `sliver-server` / `sliver-ui` binaries and systemd units
4. **Keeps `~/.sliver` by default** so existing sessions / DB survive the upgrade  
   (factory reset: `sudo bash setup.sh --wipe-sessions`)
5. Keeps UI login + operator profile when present (same CA as sessions)
6. Starts UI on `0.0.0.0:8080` (no reverse proxy)
7. Requires both `:31337` and `:8080` before printing ready
8. Seeds a non-default HTTP C2 profile when possible; writes `CREDENTIALS.txt`

Does **not** download source or releases from the internet beyond OS packages.

## Optional flags

```bash
bash setup.sh --addr 127.0.0.1:8080   # localhost only
bash setup.sh --user admin --pass '…'
bash setup.sh --wipe-sessions         # delete ~/.sliver (sessions)
bash setup.sh --wipe-creds            # rotate UI password
bash setup.sh --skip-systemd          # nohup instead of systemd
```

## After setup

Open `http://<server-ip>:8080/` (or `http://127.0.0.1:8080/`).  
Login is printed by setup and saved under `~/.local/share/sliver-ui/CREDENTIALS.txt`.

Prefer hosts with **≥2 GB RAM** for implant generation.
