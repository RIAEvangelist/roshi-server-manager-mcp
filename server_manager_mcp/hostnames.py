"""Cross-platform local hostname manager (roshi.<service>.local) & hosts-file sync helper."""

from __future__ import annotations

import platform
import re
import sys
from pathlib import Path
from typing import Any

from .db import ServerManagerDB
from .platform_net import is_admin_or_root

MANAGED_START = "# >>> ROSHI SERVER MANAGER HOSTNAMES >>>"
MANAGED_END = "# <<< ROSHI SERVER MANAGER HOSTNAMES <<<"

# Canonical local hostnames for the Roshi / TWiN MCP ecosystem
CANONICAL_ROSHI_HOSTNAMES: dict[str, str] = {
    "roshi-server-manager-mcp": "roshi.servers.local",
    "roshi-model-manager-mcp": "roshi.models.local",
    "roshi-speech-mcp": "roshi.speech.local",
    "roshi-recorder-mcp": "roshi.recorder.local",
    "roshi-signal-mcp": "roshi.signal.local",
    "roshi-google-chat-mcp": "roshi.chat.local",
    "roshi-google-messages-mcp": "roshi.messages.local",
    "roshi-transcription-mcp": "roshi.transcription.local",
    "roshi-diarization-mcp": "roshi.diarization.local",
    "roshi-agent-board-mcp": "roshi.board.local",
}


def get_hosts_file_path() -> Path:
    if sys.platform == "win32":
        return Path(r"C:\Windows\System32\drivers\etc\hosts")
    return Path("/etc/hosts")


def slugify_hostname(name: str) -> str:
    """Derive a clean `roshi.<slug>.local` hostname from a server name or ID."""
    raw = (name or "").strip().lower()
    if raw in CANONICAL_ROSHI_HOSTNAMES:
        return CANONICAL_ROSHI_HOSTNAMES[raw]
    # Strip common prefixes/suffixes like roshi-, -mcp, roshi's
    cleaned = re.sub(r"^roshi['’]?s?\s+", "", raw)
    cleaned = re.sub(r"^roshi[-_\s]+", "", cleaned)
    cleaned = re.sub(r"[-_\s]+mcp$", "", cleaned)
    slug = re.sub(r"[^a-z0-9]+", "-", cleaned).strip("-") or "service"
    return f"roshi.{slug}.local"


def normalize_local_hostname(hostname: str | None, fallback_name: str = "") -> str:
    raw = (hostname or "").strip().lower()
    if not raw:
        return slugify_hostname(fallback_name) if fallback_name else ""
    raw = re.sub(r"^https?://", "", raw).split("/", 1)[0].split(":", 1)[0]
    raw = re.sub(r"[^a-z0-9.-]+", "", raw).strip(".")
    if not raw:
        return slugify_hostname(fallback_name) if fallback_name else ""
    if "." not in raw:
        return f"roshi.{raw}.local"
    return raw


def localhost_alias_for(hostname: str) -> str:
    """Return an RFC 6761 zero-admin `.localhost` alias (works in every browser with zero hosts edit)."""
    h = normalize_local_hostname(hostname)
    if not h:
        return ""
    if h.endswith(".local"):
        return h[: -len(".local")] + ".localhost"
    if h.endswith(".localhost"):
        return h
    return f"{h}.localhost"


def collect_hostname_routes(db: ServerManagerDB, daemon_port: int = 8790) -> list[dict[str, Any]]:
    """Return all registered local hostname routes (including Server Manager itself)."""
    routes: list[dict[str, Any]] = [
        {
            "server_id": "roshi-server-manager",
            "name": "Roshi's Server Manager",
            "hostname": "roshi.servers.local",
            "localhost_alias": "roshi.servers.localhost",
            "target_host": "127.0.0.1",
            "port": int(daemon_port),
            "url": f"http://roshi.servers.local:{int(daemon_port)}/",
            "zero_config_url": f"http://roshi.servers.localhost:{int(daemon_port)}/",
            "builtin": True,
        }
    ]
    seen = {"roshi.servers.local"}
    for srv in db.list_servers():
        hn = normalize_local_hostname(srv.get("local_hostname"), srv.get("name", ""))
        if not hn or hn in seen:
            continue
        seen.add(hn)
        port = srv.get("port")
        routes.append(
            {
                "server_id": srv["server_id"],
                "name": srv["name"],
                "hostname": hn,
                "localhost_alias": localhost_alias_for(hn),
                "target_host": "127.0.0.1"
                if (srv.get("bind_host") in ("", "0.0.0.0", "::", "*", "localhost", "127.0.0.1"))
                else srv["bind_host"],
                "port": int(port) if port else None,
                "url": f"http://{hn}:{int(daemon_port)}/" if port else "",
                "direct_url": f"http://{hn}:{int(port)}/" if port else "",
                "zero_config_url": f"http://{localhost_alias_for(hn)}:{int(port)}/" if port else "",
                "builtin": False,
            }
        )
    return routes


def render_hosts_block(routes: list[dict[str, Any]]) -> str:
    lines = [MANAGED_START]
    for r in routes:
        hn = r.get("hostname")
        if hn:
            lines.append(f"127.0.0.1 {hn}")
    lines.append(MANAGED_END)
    return "\n".join(lines) + "\n"


def get_hosts_sync_status(db: ServerManagerDB, daemon_port: int = 8790) -> dict[str, Any]:
    routes = collect_hostname_routes(db, daemon_port=daemon_port)
    hosts_path = get_hosts_file_path()
    desired = {r["hostname"] for r in routes if r.get("hostname")}
    present: set[str] = set()
    try:
        content = hosts_path.read_text(encoding="utf-8", errors="ignore")
        for hn in desired:
            if re.search(rf"(?m)^\s*(?:127\.0\.0\.1|::1)\s+.*\b{re.escape(hn)}\b", content):
                present.add(hn)
    except Exception:
        content = ""

    missing = sorted(desired - present)
    return {
        "os": platform.system(),
        "hosts_path": str(hosts_path),
        "admin_or_root": is_admin_or_root(),
        "synced": len(missing) == 0,
        "synced_count": len(present),
        "missing_hostnames": missing,
        "routes": routes,
        "hosts_block": render_hosts_block(routes),
    }


def sync_hosts_file(db: ServerManagerDB, daemon_port: int = 8790, dry_run: bool = False) -> dict[str, Any]:
    """Write the managed `roshi.*.local` entries into the OS hosts file (cross-platform, elevation-aware)."""
    status = get_hosts_sync_status(db, daemon_port=daemon_port)
    block = status["hosts_block"]
    hosts_path = Path(status["hosts_path"])

    if dry_run:
        return {"status": "dry_run", **status}

    if not is_admin_or_root():
        if sys.platform == "win32":
            cmd_hint = (
                f"Run PowerShell as Administrator and append the managed block to {hosts_path}"
            )
        else:
            cmd_hint = f"sudo tee -a {hosts_path} <<'EOF'\n{block}EOF"
        return {
            "status": "elevation_required",
            "message": f"Updating {hosts_path} requires Administrator/sudo privileges. Zero-config *.localhost URLs already work without elevation!",
            "command_hint": cmd_hint,
            **status,
        }

    existing = hosts_path.read_text(encoding="utf-8", errors="ignore") if hosts_path.exists() else ""
    pattern = re.compile(rf"{re.escape(MANAGED_START)}.*?{re.escape(MANAGED_END)}\r?\n?", re.DOTALL)
    if pattern.search(existing):
        new_text = pattern.sub(block, existing)
    else:
        sep = "" if (not existing or existing.endswith("\n")) else "\n"
        new_text = existing + sep + "\n" + block

    hosts_path.write_text(new_text, encoding="utf-8")
    return {"status": "synced", **get_hosts_sync_status(db, daemon_port=daemon_port)}
