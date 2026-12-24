"""Cross-platform port & running server discovery with exposure classification (local_only / intranet / exposed_internet)."""

from __future__ import annotations

import socket
import time
from typing import Any

import psutil

from .avatars import auto_match_avatar, resolve_avatar_url
from .db import ServerManagerDB
from .platform_net import (
    classify_ip_scope,
    detect_active_tunnels,
    discover_upnp_port_mappings,
    get_firewall_posture,
    get_local_interfaces,
)

WELL_KNOWN_SERVICES: dict[int, tuple[str, str]] = {
    21: ("FTP", "File Transfer Protocol server"),
    22: ("SSH", "Secure Shell remote access server"),
    23: ("Telnet", "Unencrypted legacy remote shell (high risk if exposed)"),
    25: ("SMTP", "Mail transfer server"),
    53: ("DNS", "Domain Name System resolver/server"),
    80: ("HTTP", "Web server (unencrypted HTTP)"),
    135: ("MS-RPC", "Windows RPC Endpoint Mapper"),
    139: ("NetBIOS", "Windows file/printer sharing"),
    443: ("HTTPS", "Web server (TLS encrypted)"),
    445: ("SMB", "File sharing (SMB/CIFS)"),
    1433: ("MSSQL", "Microsoft SQL Server"),
    2375: ("Docker (Unencrypted)", "Unencrypted Docker daemon API — dangerous if exposed!"),
    2376: ("Docker TLS", "Docker daemon API over TLS"),
    3000: ("Dev Web Server", "Node/React/Grafana development or dashboard server"),
    3306: ("MySQL / MariaDB", "Relational database server"),
    3389: ("RDP", "Remote Desktop Protocol"),
    4200: ("Angular Dev", "Angular development server"),
    5000: ("Flask / AirPlay / API", "HTTP API or local service"),
    5173: ("Vite Dev Server", "Vite frontend dev server"),
    5432: ("PostgreSQL", "PostgreSQL database server"),
    5900: ("VNC", "Remote screen sharing server"),
    6379: ("Redis / Valkey", "In-memory key-value store"),
    7860: ("Gradio / AI UI", "Local AI web interface"),
    8000: ("HTTP / FastAPI / Django", "Python web or API server"),
    8080: ("HTTP Alt / Proxy", "Alternate HTTP server or proxy"),
    8188: ("ComfyUI", "Local node-based AI image/video workflow server"),
    8443: ("HTTPS Alt", "Alternate TLS web server"),
    8765: ("Roshi Speech Daemon", "Roshi local TTS & notification HTTP server"),
    8780: ("Roshi Model Manager", "Roshi local AI model supervisor & dashboard"),
    8785: ("Roshi Agent Board", "Roshi cross-AI message board & orchestration bus"),
    8786: ("Roshi Recorder MCP", "Roshi Google Recorder vault & audio dashboard"),
    8787: ("Roshi Signal MCP", "Roshi Signal Desktop vault & messaging dashboard"),
    8788: ("Roshi Google Chat MCP", "Roshi Google Chat vault & messaging dashboard"),
    8789: ("Roshi Google Messages MCP", "Roshi Google Messages SMS/RCS vault & dashboard"),
    8790: ("Roshi Server Manager", "Roshi local server manager & security guardian"),
    8791: ("Roshi Transcription MCP", "Roshi local GPU diarization & transcription dashboard"),
    8794: ("Roshi One Legal MCP", "Roshi One Legal court filing dashboard & docket vault"),
    8795: ("Roshi Environment Manager", "Roshi unified MCP marketplace & host manager"),
    9000: ("Dev / Sonar / PHP-FPM", "Application or admin server"),
    9090: ("Prometheus", "Metrics & monitoring server"),
    9222: ("Chrome DevTools", "Remote browser debugging protocol"),
    11434: ("Ollama", "Local LLM inference server"),
    1234: ("LM Studio", "Local LLM desktop server"),
    27017: ("MongoDB", "NoSQL document database"),
}


_BROWSER_AND_UNRELATED_UDP_PROCS = {
    "chrome.exe",
    "chrome",
    "google chrome",
    "msedge.exe",
    "msedge",
    "firefox.exe",
    "firefox",
    "brave.exe",
    "brave",
    "opera.exe",
    "electron.exe",
    "antigravity.exe",
    "svchost.exe",
    "system",
}


def _server_allows_udp(srv: dict[str, Any]) -> bool:
    tags = {str(t).strip().lower() for t in (srv.get("tags") or []) if str(t).strip()}
    cat = str(srv.get("category") or "").strip().lower()
    return "udp" in tags or cat == "udp"


def _process_conflicts_with_server(
    srv: dict[str, Any],
    *,
    pid: int | None,
    port: int,
    process_name: str,
    exe_path: str,
    cmdline: str,
) -> bool:
    """Return True when a socket clearly belongs to another program reusing srv's port."""
    srv_pid = srv.get("pid")
    if srv_pid and pid and int(srv_pid) != int(pid):
        # A different live PID owns this socket; check whether it could be a child worker of srv.
        proc_low = (process_name or "").strip().lower()
        if proc_low in _BROWSER_AND_UNRELATED_UDP_PROCS:
            return True
    if port >= 49152 and str(srv.get("status") or "").lower() == "stopped":
        return True
    proc_low = (process_name or "").strip().lower()
    srv_cmd_low = f"{srv.get('command', '')} {' '.join(str(a) for a in (srv.get('args') or []))}".lower()
    if proc_low in _BROWSER_AND_UNRELATED_UDP_PROCS and proc_low.removesuffix(".exe") not in srv_cmd_low:
        return True
    return False


def match_registered_server(
    reg_by_pid: dict[int, dict[str, Any]],
    reg_by_port: dict[int, dict[str, Any]],
    *,
    pid: int | None,
    port: int,
    proto: str,
    process_name: str = "",
    exe_path: str = "",
    cmdline: str = "",
) -> dict[str, Any] | None:
    """Match an active socket to a registered server without confusing UDP/browser ephemeral ports."""
    if pid and int(pid) in reg_by_pid:
        return reg_by_pid[int(pid)]
    cand = reg_by_port.get(int(port)) if port else None
    if not cand:
        return None
    if proto.upper() == "UDP" and not _server_allows_udp(cand):
        return None
    if _process_conflicts_with_server(
        cand,
        pid=pid,
        port=int(port),
        process_name=process_name,
        exe_path=exe_path,
        cmdline=cmdline,
    ):
        return None
    return cand


def _safe_proc_info(pid: int | None) -> dict[str, Any]:
    if not pid or pid <= 0:
        return {"pid": pid, "process_name": "system", "exe_path": "", "cmdline": "", "username": ""}
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            name = proc.name() or ""
            try:
                exe = proc.exe() or ""
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                exe = ""
            try:
                cmd = " ".join(proc.cmdline() or [])
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                cmd = ""
            try:
                user = proc.username() or ""
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                user = ""
            return {
                "pid": pid,
                "process_name": name,
                "exe_path": exe,
                "cmdline": cmd[:400],
                "username": user,
            }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return {"pid": pid, "process_name": f"pid:{pid}", "exe_path": "", "cmdline": "", "username": ""}


def scan_listening_ports(
    db: ServerManagerDB,
    *,
    include_upnp: bool = True,
    include_firewall: bool = True,
    force_refresh_network: bool = False,
) -> dict[str, Any]:
    """Scan all active listening TCP/UDP ports and classify exposure: local_only / intranet / exposed_internet."""
    started = time.time()
    host_ifaces = get_local_interfaces()
    lan_ips = set(host_ifaces.get("lan_ips") or [])
    public_ips = set(host_ifaces.get("public_ips") or [])
    tunnels = detect_active_tunnels()
    upnp = discover_upnp_port_mappings(force_refresh=force_refresh_network) if include_upnp else {
        "discovered": False,
        "gateway_location": "",
        "external_ip": "",
        "mappings": [],
    }
    fw = get_firewall_posture(force_refresh=force_refresh_network) if include_firewall else {
        "backend": "skipped",
        "enabled": None,
        "allowed_inbound_ports": [],
        "public_inbound_ports": [],
    }

    # Index UPnP forwards by internal port
    upnp_by_port: dict[int, list[dict[str, Any]]] = {}
    for m in upnp.get("mappings") or []:
        ic = m.get("internal_client", "")
        if not lan_ips or ic in lan_ips:
            upnp_by_port.setdefault(int(m["internal_port"]), []).append(m)

    # Index tunnels by target local port
    tunnels_by_port: dict[int, list[dict[str, Any]]] = {}
    for t in tunnels:
        for tp in t.get("target_ports") or []:
            tunnels_by_port.setdefault(int(tp), []).append(t)

    # Index registered servers by port and by PID
    registered = db.list_servers()
    reg_by_port: dict[int, dict[str, Any]] = {}
    reg_by_pid: dict[int, dict[str, Any]] = {}
    for srv in registered:
        if srv.get("port"):
            reg_by_port[int(srv["port"])] = srv
        for ep in srv.get("extra_ports") or []:
            try:
                reg_by_port[int(ep)] = srv
            except (TypeError, ValueError):
                pass
        if srv.get("pid"):
            reg_by_pid[int(srv["pid"])] = srv

    try:
        raw_conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        raw_conns = []
        for p in psutil.process_iter(["pid"]):
            try:
                raw_conns.extend(p.net_connections(kind="inet"))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        # On macOS/Linux without sudo, enrich with lsof listening sockets if available
        if not raw_conns:
            raw_conns = _fallback_lsof_listeners()

    proc_cache: dict[int, dict[str, Any]] = {}
    seen_keys: set[tuple[str, str, int, int | None]] = set()
    listeners: list[dict[str, Any]] = []

    fw_enabled = fw.get("enabled")
    fw_public_ports = set(fw.get("public_inbound_ports") or [])
    fw_allowed_ports = set(fw.get("allowed_inbound_ports") or [])

    for c in raw_conns:
        is_tcp_listen = c.type == socket.SOCK_STREAM and c.status == psutil.CONN_LISTEN
        # Include bound UDP servers (exclude ephemeral client UDP ports 49152-65535 unless directly owned by a registered UDP server)
        c_port = int(c.laddr.port) if c.laddr else 0
        c_udp_reg = reg_by_pid.get(int(c.pid)) if c.pid else None
        if not c_udp_reg and c_port > 0:
            port_cand = reg_by_port.get(c_port)
            if port_cand and _server_allows_udp(port_cand):
                c_udp_reg = port_cand
        is_udp_listen = (
            c.type == socket.SOCK_DGRAM
            and not c.raddr
            and c.laddr
            and c_port > 0
            and (c_port < 49152 or bool(c_udp_reg))
        )
        if not (is_tcp_listen or is_udp_listen):
            continue
        if not c.laddr:
            continue

        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        bind_ip = c.laddr.ip
        port = int(c.laddr.port)
        pid = c.pid
        dedup_key = (proto, bind_ip, port, pid)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        if pid is not None:
            if pid not in proc_cache:
                proc_cache[pid] = _safe_proc_info(pid)
            pinfo = proc_cache[pid]
        else:
            pinfo = _safe_proc_info(None)

        bind_scope = classify_ip_scope(bind_ip)
        reasons: list[str] = []
        exposure = "local_only"

        if bind_scope == "local":
            exposure = "local_only"
            reasons.append(f"Bound to loopback ({bind_ip})")
        elif bind_scope == "internet":
            exposure = "exposed_internet"
            reasons.append(f"Bound directly to public IP ({bind_ip})")
        elif bind_scope == "intranet":
            exposure = "intranet"
            reasons.append(f"Bound to LAN/intranet interface ({bind_ip})")
        else:
            # Wildcard 0.0.0.0 or ::
            if public_ips:
                exposure = "exposed_internet"
                reasons.append(
                    f"Bound to wildcard ({bind_ip}) on host with public IP(s): {', '.join(sorted(public_ips))}"
                )
            else:
                exposure = "intranet"
                reasons.append(f"Bound to all interfaces ({bind_ip}); reachable on intranet/LAN")

        # Check UPnP port forwarding to the public internet
        if port in upnp_by_port:
            exposure = "exposed_internet"
            for m in upnp_by_port[port]:
                reasons.append(
                    f"UPnP router forwarding public port {m['external_port']}/{m['protocol']} -> {m['internal_client']}:{port}"
                )

        # Check active tunnel / reverse-proxy forwarding (even for localhost listeners!)
        if port in tunnels_by_port:
            exposure = "exposed_internet"
            for t in tunnels_by_port[port]:
                reasons.append(f"Tunneled to internet via {t['tool']} (PID {t['pid']})")

        # Annotate OS firewall posture
        fw_note = "unknown"
        if bind_scope in ("wildcard", "intranet", "internet"):
            if fw_enabled is False:
                fw_note = "firewall_off"
                reasons.append("OS firewall appears disabled (inbound open)")
            elif port in fw_public_ports:
                fw_note = "allowed_public"
                reasons.append(f"OS firewall explicitly allows inbound port {port} on Public/Any profile")
            elif port in fw_allowed_ports:
                fw_note = "allowed_lan"
                reasons.append(f"OS firewall allows inbound port {port}")
            elif fw_enabled is True:
                fw_note = "filtered_by_fw"
        else:
            fw_note = "loopback_only"

        matched_srv = match_registered_server(
            reg_by_pid,
            reg_by_port,
            pid=pid,
            port=port,
            proto=proto,
            process_name=pinfo["process_name"],
            exe_path=pinfo["exe_path"],
            cmdline=pinfo["cmdline"],
        )

        wk_name, wk_blurb = WELL_KNOWN_SERVICES.get(port, ("", ""))
        preset_id, guessed_cat = auto_match_avatar(
            name=matched_srv["name"] if matched_srv else (wk_name or pinfo["process_name"]),
            command=pinfo["cmdline"] or pinfo["process_name"],
            port=port,
        )

        listeners.append(
            {
                "protocol": proto,
                "bind_ip": bind_ip,
                "port": port,
                "pid": pid,
                "process_name": pinfo["process_name"],
                "exe_path": pinfo["exe_path"],
                "cmdline": pinfo["cmdline"],
                "username": pinfo["username"],
                "bind_scope": bind_scope,
                "exposure": exposure,
                "exposure_reasons": reasons,
                "firewall_status": fw_note,
                "service_hint": wk_name,
                "service_blurb": wk_blurb,
                "registered": bool(matched_srv),
                "server_id": matched_srv["server_id"] if matched_srv else None,
                "server_name": matched_srv["name"] if matched_srv else None,
                "server_blurb": matched_srv["blurb"] if matched_srv else wk_blurb,
                "avatar_url": (
                    resolve_avatar_url(matched_srv["avatar_kind"], matched_srv["avatar_value"])
                    if matched_srv
                    else resolve_avatar_url("preset", preset_id)
                ),
                "guessed_category": matched_srv["category"] if matched_srv else guessed_cat,
                "guessed_avatar_preset": preset_id,
                "exposure_mismatch": bool(
                    matched_srv
                    and _exposure_rank(exposure) > _exposure_rank(matched_srv.get("expected_exposure", "local_only"))
                ),
            }
        )

    listeners.sort(key=lambda x: (-_exposure_rank(x["exposure"]), x["port"], x["protocol"]))

    counts = {
        "total": len(listeners),
        "local_only": sum(1 for x in listeners if x["exposure"] == "local_only"),
        "intranet": sum(1 for x in listeners if x["exposure"] == "intranet"),
        "exposed_internet": sum(1 for x in listeners if x["exposure"] == "exposed_internet"),
        "registered": sum(1 for x in listeners if x["registered"]),
        "unregistered": sum(1 for x in listeners if not x["registered"]),
    }

    return {
        "scanned_at": started,
        "duration_ms": round((time.time() - started) * 1000.0, 1),
        "counts": counts,
        "host_interfaces": host_ifaces,
        "firewall": fw,
        "upnp": upnp,
        "tunnels": tunnels,
        "listeners": listeners,
    }


def _exposure_rank(exposure: str) -> int:
    return {"local_only": 0, "intranet": 1, "exposed_internet": 2}.get(exposure, 0)


def _fallback_lsof_listeners() -> list[Any]:
    """Cross-platform macOS/Linux fallback using `lsof -nP -iTCP -sTCP:LISTEN` when unprivileged psutil fails."""
    import re
    import shutil
    import subprocess
    from types import SimpleNamespace

    lsof = shutil.which("lsof")
    if not lsof:
        return []
    try:
        proc = subprocess.run(
            [lsof, "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pn"],
            capture_output=True,
            text=True,
            timeout=4.0,
        )
        if proc.returncode != 0:
            return []
    except Exception:
        return []

    out: list[Any] = []
    cur_pid: int | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("p"):
            try:
                cur_pid = int(line[1:])
            except ValueError:
                cur_pid = None
        elif line.startswith("n") and cur_pid is not None:
            m = re.match(r"^n(.+):(\d+)$", line)
            if m:
                ip = m.group(1).strip("[]")
                if ip == "*":
                    ip = "0.0.0.0"
                port = int(m.group(2))
                out.append(
                    SimpleNamespace(
                        type=socket.SOCK_STREAM,
                        status=psutil.CONN_LISTEN,
                        laddr=SimpleNamespace(ip=ip, port=port),
                        raddr=None,
                        pid=cur_pid,
                    )
                )
    return out
