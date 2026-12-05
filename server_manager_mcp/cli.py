"""CLI entrypoint (`roshi-servers`) for managing Roshi's Server Manager daemon, servers, ports, traffic, and alerts."""

from __future__ import annotations

import argparse
import json
import webbrowser

from .client import ServerManagerClient
from .config import load_config
from .daemon import is_daemon_running, start_daemon_background, stop_daemon_background
from .platform_net import install_os_autostart, remove_os_autostart


def main() -> int:
    parser = argparse.ArgumentParser(prog="roshi-servers", description="Roshi's Server Manager CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Inspect host, firewall, ports, traffic, and alerts")
    sub.add_parser("dashboard", help="Ensure daemon is running and open the live web dashboard")

    p_d = sub.add_parser("daemon", help="Control always-on background daemon")
    p_d.add_argument("action", choices=["start", "stop", "status", "restart", "install-autostart", "remove-autostart"])

    sub.add_parser("scan", help="Scan open ports and running servers with exposure classification")
    p_tr = sub.add_parser("traffic", help="Show live local vs intranet vs internet traffic")
    p_tr.add_argument("--scope", default="all", choices=["all", "local", "intranet", "internet"])

    sub.add_parser("servers", help="List registered servers")
    p_start = sub.add_parser("start", help="Start a registered server")
    p_start.add_argument("server_id")
    p_stop = sub.add_parser("stop", help="Stop a registered server")
    p_stop.add_argument("server_id")

    p_alerts = sub.add_parser("alerts", help="List security alerts")
    p_alerts.add_argument("--status", default="open", choices=["open", "snoozed", "resolved", "all"])
    sub.add_parser("test-keisaku", help="Trigger a safe simulated Keisaku desktop warning popup")

    args = parser.parse_args()
    cfg = load_config()
    client = ServerManagerClient(cfg, auto_start=True)

    if args.cmd == "doctor":
        print(json.dumps(client.get("/api/v1/doctor"), indent=2))
        return 0
    if args.cmd == "dashboard":
        start_daemon_background(cfg)
        print(cfg.daemon_base_url)
        webbrowser.open(cfg.daemon_base_url)
        return 0
    if args.cmd == "daemon":
        if args.action == "start":
            print(json.dumps(start_daemon_background(cfg), indent=2))
        elif args.action == "stop":
            print(json.dumps(stop_daemon_background(cfg), indent=2))
        elif args.action == "restart":
            stop_daemon_background(cfg)
            print(json.dumps(start_daemon_background(cfg), indent=2))
        elif args.action == "status":
            up, info = is_daemon_running(cfg)
            print(json.dumps({"running": up, "dashboard_url": cfg.daemon_base_url, **info}, indent=2))
        elif args.action == "install-autostart":
            print(json.dumps(install_os_autostart(cfg), indent=2))
        elif args.action == "remove-autostart":
            print(json.dumps(remove_os_autostart(), indent=2))
        return 0
    if args.cmd == "scan":
        print(json.dumps(client.post("/api/v1/scan", {"force_refresh": True}), indent=2))
        return 0
    if args.cmd == "traffic":
        print(json.dumps(client.get("/api/v1/traffic", params={"scope": args.scope}), indent=2))
        return 0
    if args.cmd == "servers":
        print(json.dumps(client.get("/api/v1/servers"), indent=2))
        return 0
    if args.cmd == "start":
        print(json.dumps(client.post(f"/api/v1/servers/{args.server_id}/start"), indent=2))
        return 0
    if args.cmd == "stop":
        print(json.dumps(client.post(f"/api/v1/servers/{args.server_id}/stop"), indent=2))
        return 0
    if args.cmd == "alerts":
        print(json.dumps(client.get("/api/v1/alerts", params={"status": args.status}), indent=2))
        return 0
    if args.cmd == "test-keisaku":
        print(json.dumps(client.post("/api/v1/alerts/test", {"launch_popup": True}), indent=2))
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
