---
name: roshi-server-manager-mcp
description: Cross-platform local server & port manager with exposure detection (local only vs intranet vs exposed to internet), server cards with avatars & blurbs, live network traffic breakdown (local vs LAN vs internet), behavioral threat detection (beacons, C2, reverse shells, LOLBins, suspicious listeners), always-on daemon + web dashboard, and Roshi's Keisaku desktop warning & strike system. Use when registering, starting, stopping, or auditing local servers/ports, checking exposure or network traffic, or responding to threat alerts.
---

# Roshi's Server Manager MCP

Cross-platform (Windows, macOS, Linux) control plane for managing registered servers & ports, discovering open listeners and their real network exposure, monitoring local vs intranet vs internet traffic, and watching for server/network threats with Roshi's Keisaku alert & remediation workflow.

## 1. Preflight & Live Dashboard

- Call `server_manager_doctor()` to inspect OS/firewall adapters, active daemon health, registered server count, open port exposure summary, and open security alerts.
- Call `manage_daemon(action="dashboard_url"|"start"|"status"|"install_autostart")` to launch the always-on daemon, open the live dashboard (`https://roshi.servers.local/`), or configure OS login autostart (Windows Task Scheduler, macOS LaunchAgent, Linux systemd user service).

## 2. Server Registration, Avatars, Ports & Lifecycle

- Call `register_server(...)` to register a server with a name, blurb, command/args, working directory, port(s), bind policy (`local_only` / `intranet` / `exposed_internet`), avatar preset/image/URL, health check URL, and auto-restart policy.
- Call `list_servers()`, `start_server(server_id)`, `stop_server(server_id)`, `restart_server(server_id)`, `unregister_server(server_id)`, or `allocate_free_port(...)` to manage server lifecycle and prevent port collisions.

## 3. Port Discovery & Exposure Audit

- Call `scan_ports_and_servers(include_upnp=True, include_firewall=True)` to discover every listening port and running server across the machine and classify each as `local_only`, `intranet`, or `exposed_internet` with explicit reasons (bind IP, NIC public IP, UPnP IGD port forwarding, tunnels like `cloudflared`/`ngrok`/`tailscale funnel`/`ssh -R`, and OS firewall posture).

## 4. Network Traffic (Local vs Intranet vs Internet)

- Call `get_network_traffic(scope="all"|"local"|"intranet"|"internet")` to inspect live connections, per-server/per-process traffic breakdown, remote hosts/ports, and bytes/sec rates split between loopback, intranet LAN, and external internet.

## 5. Threat Detection & Roshi's Keisaku

- Call `list_threat_alerts(status="open"|"all")` to review active detections (C2 beaconing cadence, reverse shells / LOLBin external sockets, known C2/miner ports & IOCs, suspicious temp-dir executables, surprise exposed listeners, exfiltration/connection bursts).
- Call `resolve_threat_alert(alert_id, decision="strike"|"pass"|"not_a_threat", block_firewall=False, dry_run=True)` to act on an alert:
  - **`strike`**: Captures a forensic snapshot, kills the offending process, and optionally adds a cross-platform OS firewall block rule (Windows Firewall / ufw / firewalld / nft / macOS ALF).
  - **`pass`**: Snoozes the alert for the configured window while continuing to observe.
  - **`not_a_threat`**: Adds a structured allowlist rule so the process/endpoint stops alerting.
- Call `trigger_test_keisaku_alert()` to preview Roshi's always-on-top Keisaku desktop warning popup.
