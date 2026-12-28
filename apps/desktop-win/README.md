# VeilMesh Windows Desktop Shell

Lightweight Windows launcher for the VeilMesh local daemon and isolated Web UI window.

## Files

- `run-gui.vbs` — Pure-ASCII, BOM-free VBScript launcher using 8.3 `ShortPath` to invoke `run.ps1` without a visible console window.
- `run.ps1` — Probes `http://127.0.0.1:<port>/api/health` for HTTP `200` and app signature `"veilmesh"`, starts `veilmesh-daemon.exe` if present and not running, then opens an isolated Edge/Chrome `--app=` window with `SW_SHOWNORMAL` and a private `--user-data-dir` under `data/browser-profile/`.
- `stop.ps1` — Reads `data/daemon.pid`, verifies process identity matches `veilmesh`, stops it cleanly, and removes the stale PID file only after exit is confirmed.

## Usage

```powershell
# Inspect resolved paths, health URL, and browser command without launching anything
.\run.ps1 -DryRun

# Launch against a running daemon (default port 18920)
.\run.ps1 -Port 18920

# Stop the daemon cleanly
.\stop.ps1
```

Double-click `run-gui.vbs` for detached desktop launch without a terminal window.

## `/api/health` Contract

`GET http://127.0.0.1:<port>/api/health` must return HTTP `200 OK` with JSON containing either:

```json
{ "app": "veilmesh", "status": "ok" }
```

or `{ "service": "veilmesh", "status": "ok" }`.
