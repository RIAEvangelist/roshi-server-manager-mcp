![Roshi's Server Manager MCP](assets/roshi-server-manager-mcp-header.png)

# Roshi's Server Manager MCP (`roshi.servers.local`)

**Cross-platform (Windows, macOS, Linux) local server & port manager, `roshi.<service>.local` hostname router, exposure scanner, live network traffic monitor, behavioral threat detector, and Roshi's Keisaku warning & remediation guardian.**

Built with **first-class support for Hermes, OpenClaw, goose, Cline, Continue, VS Code / GitHub Copilot, Ollama / local open-source AI stacks, Antigravity, Codex, and Claude Code** — exposing standard `stdio` MCP (`bootstrap_mcp.py`), a standalone CLI (`roshi-servers`), and a localhost REST + SSE API (`http://127.0.0.1:8790` / `roshi.servers.local`) with zero vendor lock-in. Integrates natively with **Roshi's Agent Board** (`roshi.board.local` / `http://127.0.0.1:8785`), **Roshi's Speech MCP** (`roshi.speech.local`), and **Roshi's Model Manager** (`roshi.models.local`).

## What It Does

1. **Server & Port Management**
   - Register servers with custom **avatars/images** (14 built-in SVG emblems, auto-matched service icons, uploaded images, or custom URLs) and **blurbs** describing what each server does.
   - Start, stop, restart, tail logs, run TCP/HTTP health checks, auto-restart crashed servers, prevent port conflicts, and auto-allocate free ports.
   - One-click **Adopt & Register** for discovered running servers on your system.

2. **Cross-Platform Port Discovery & Exposure Audit**
   - Continuously discovers listening TCP & UDP ports and classifies every server as:
     - **`local_only`** — bound to loopback (`127.0.0.1` / `::1`, this computer only)
     - **`intranet`** — bound to a LAN interface or wildcard (`0.0.0.0` / `::`), reachable on your local network
     - **`exposed_internet`** — directly bound to a public IP, forwarded through your router via **UPnP IGD**, or tunneled out via **`cloudflared` / `ngrok` / `tailscale funnel` / `ssh -R` / `frpc` / `bore`**
   - Cross-platform OS firewall inspection across **Windows Firewall (`netsh`)**, **macOS Application Firewall (`socketfilterfw`) + PF**, and **Linux (`ufw`, `firewalld`, `nft`, `iptables`)**.

3. **Live Network Traffic (Local vs Intranet vs Internet)**
   - Live dashboard page showing loopback vs network throughput rates, an animated connection history sparkline, per-server & per-process Local/Intranet/Internet connection splits, and live active connections with asynchronous reverse-DNS lookups.

4. **Security & Threat Watch + Roshi's Keisaku (警策)**
   - Continuously watches for:
     - **C2 Beaconing** — periodic, low-jitter outbound callbacks to external IPs
     - **Reverse Shells & LOLBins** — shells/scripts (`powershell`, `cmd`, `bash`, `sh`, `nc`, `mshta`, `rundll32`, `osascript`, etc.) holding active internet sockets
     - **Known C2 / Backdoor / RAT / Crypto-Miner Ports & Threat-Intel IOCs** — classic C2/miner ports + optional cached Abuse.ch Feodo Tracker C2 IP blocklist
     - **Suspicious Temp/Staging Binaries** — processes running out of `/tmp`, `/dev/shm`, `AppData\Local\Temp`, etc. making network connections or opening ports
     - **Surprise / Unauthorized Listeners & Exposure Mismatches** — unregistered new LAN/internet listeners or registered servers exceeding their allowed exposure
     - **Exfiltration / Scan Fan-Out Bursts** — non-browser processes contacting many distinct external IPs/ports rapidly
   - When a threat fires, Roshi throws up a **blatant, always-on-top desktop Keisaku warning popup** (plus live dashboard banner and optional Roshi Speech MCP spoken alert) giving you three immediate choices:
     - **Strike with the Keisaku** — captures a full JSON forensic snapshot to `~/RoshiServers/forensics/`, terminates the offending process tree, and optionally blocks it via your OS firewall (elevation-aware across Windows/macOS/Linux).
     - **Let It Pass** — snoozes the alert for 30 minutes (configurable) while continuing to watch.
     - **Not a Threat** — adds a structured allowlist rule (pinned to executable SHA-256 when available) so it stops alerting.

> **Honest security note:** Roshi's Server Manager is a user-space cross-platform server & network guardian using behavioral heuristics, socket/process telemetry, and threat-intel indicators. It complements—rather than replaces—a kernel-level antivirus/EDR.

## Quick Start

### Windows (PowerShell)
```powershell
.\setup.ps1
.\.venv\Scripts\roshi-servers.exe dashboard
```

### macOS / Linux
```bash
chmod +x setup.sh && ./setup.sh
.venv/bin/roshi-servers dashboard
```

The live web dashboard runs at **`http://127.0.0.1:8790/`** by default.

### Enable Always-On Login Autostart
- Via Dashboard: **Settings & Forensics → Enable OS Login Autostart**
- Via CLI: `roshi-servers daemon install-autostart` (installs Windows Startup launcher, macOS LaunchAgent, or Linux `systemd --user` unit)
- Via MCP: `manage_daemon(action="install_autostart")`

## Private Data Locations
- State DB, logs, settings, cached threat intel: `~/.roshi-server-manager-mcp/`
- Uploaded server avatars & Keisaku forensic snapshots: `~/RoshiServers/`
