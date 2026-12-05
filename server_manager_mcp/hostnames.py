"""Cross-platform local hostname manager (roshi.<service>.local) & hosts-file sync helper."""

from __future__ import annotations

import platform
import re
import socket
import struct
import sys
import threading
from pathlib import Path
from typing import Any, Callable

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
    "roshi-environment-mcp": "roshi.env.local",
    "roshi-one-legal-mcp": "roshi.onelegal.local",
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


def collect_hostname_routes(db: ServerManagerDB, daemon_port: int = 8790, port_80_active: bool = False) -> list[dict[str, Any]]:
    """Return all registered local hostname routes (including Server Manager & canonical Roshi services)."""
    _ = port_80_active  # canonical route URLs always use https://<hostname>/
    routes: list[dict[str, Any]] = [
        {
            "server_id": "roshi-server-manager",
            "name": "Roshi's Server Manager",
            "hostname": "roshi.servers.local",
            "localhost_alias": "roshi.servers.localhost",
            "target_host": "127.0.0.1",
            "port": int(daemon_port),
            "url": "https://roshi.servers.local/",
            "zero_config_url": "https://roshi.servers.localhost/",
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
                "url": f"https://{hn}/" if port else "",
                "direct_url": f"https://{hn}/" if port else "",
                "zero_config_url": f"https://{localhost_alias_for(hn)}/" if port else "",
                "builtin": False,
            }
        )

    # Also provide built-in fallback routes for well-known sibling Roshi local daemons
    # so https://roshi.models.local/, https://roshi.board.local/, https://roshi.speech.local/,
    # https://roshi.env.local/, and https://roshi.onelegal.local/ work automatically!
    builtin_siblings = (
        ("roshi-model-manager-mcp", "Roshi's Model Manager", "roshi.models.local", 8780),
        ("roshi-agent-board-mcp", "Roshi's Agent Board", "roshi.board.local", 8785),
        ("roshi-speech-mcp", "Roshi's Speech MCP", "roshi.speech.local", 8765),
        ("roshi-environment-mcp", "Roshi's Environment Manager", "roshi.env.local", 8795),
        ("roshi-one-legal-mcp", "Roshi's One Legal MCP", "roshi.onelegal.local", 8794),
    )
    for sid, sname, shost, sport in builtin_siblings:
        if shost in seen:
            continue
        seen.add(shost)
        routes.append(
            {
                "server_id": sid,
                "name": sname,
                "hostname": shost,
                "localhost_alias": localhost_alias_for(shost),
                "target_host": "127.0.0.1",
                "port": sport,
                "url": f"https://{shost}/",
                "direct_url": f"https://{shost}/",
                "zero_config_url": f"https://{localhost_alias_for(shost)}/",
                "builtin": False,
                "fallback_route": True,
            }
        )
    return routes


# ── Zero-Admin Pure-Python mDNS Responder (RFC 6762, UDP 5353) ────────────────


def _encode_dns_name(name: str) -> bytes:
    parts = [p.encode("ascii") for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _parse_dns_questions(packet: bytes) -> list[tuple[str, int, int]]:
    """Parse DNS question section into [(qname_lower, qtype, qclass), ...]."""
    if len(packet) < 12:
        return []
    qdcount = struct.unpack("!H", packet[4:6])[0]
    offset = 12
    questions: list[tuple[str, int, int]] = []
    for _ in range(min(qdcount, 16)):
        labels: list[str] = []
        jumped = False
        orig_offset = offset
        hops = 0
        while offset < len(packet) and hops < 32:
            hops += 1
            length = packet[offset]
            if length == 0:
                offset += 1
                break
            if (length & 0xC0) == 0xC0:
                if offset + 1 >= len(packet):
                    return questions
                ptr = ((length & 0x3F) << 8) | packet[offset + 1]
                if not jumped:
                    orig_offset = offset + 2
                    jumped = True
                offset = ptr
            else:
                offset += 1
                if offset + length > len(packet):
                    return questions
                labels.append(packet[offset : offset + length].decode("ascii", errors="ignore"))
                offset += length
        if jumped:
            offset = orig_offset
        if offset + 4 > len(packet):
            break
        qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
        offset += 4
        qname = ".".join(labels).lower()
        if qname:
            questions.append((qname, qtype, qclass))
    return questions


def build_mdns_a_response(qname: str, ip_v4: str = "127.0.0.1", ttl: int = 120, tx_id: int = 0) -> bytes:
    """Build a minimal RFC 6762 mDNS A-record response packet mapping qname -> ip_v4."""
    # Header: ID, Flags (0x8400 = standard response, authoritative), QDCOUNT=0, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
    header = struct.pack("!HHHHHH", tx_id, 0x8400, 0, 1, 0, 0)
    # Answer: Name, Type=A (1), Class=IN|cache-flush (0x8001), TTL, RDLENGTH=4, IPv4 bytes
    rdata = socket.inet_aton(ip_v4)
    answer = _encode_dns_name(qname) + struct.pack("!HHIH", 1, 0x8001, ttl, len(rdata)) + rdata
    return header + answer


class MDNSResponder:
    """Zero-admin cross-platform mDNS responder answering `roshi.*.local` with 127.0.0.1 on UDP 5353."""

    MDNS_ADDR = "224.0.0.251"
    MDNS_PORT = 5353

    def __init__(self, get_hostnames_fn: Callable[[], set[str]]) -> None:
        self._get_hostnames = get_hostnames_fn
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self.active = False
        self.error = ""

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return self.active
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            sock.bind(("", self.MDNS_PORT))
            mreq = struct.pack("=4s4s", socket.inet_aton(self.MDNS_ADDR), socket.inet_aton("0.0.0.0"))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            except OSError:
                pass
            sock.settimeout(1.0)
        except OSError as exc:
            self.error = str(exc)
            self.active = False
            try:
                sock.close()
            except Exception:
                pass
            return False

        self._sock = sock
        self.active = True
        self._thread = threading.Thread(target=self._serve_loop, daemon=True, name="rsm-mdns")
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        self.active = False
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            flags = struct.unpack("!H", data[2:4])[0]
            # Ignore responses (QR bit set)
            if flags & 0x8000:
                continue
            tx_id = struct.unpack("!H", data[0:2])[0]
            questions = _parse_dns_questions(data)
            if not questions:
                continue
            known = self._get_hostnames()
            for qname, qtype, qclass in questions:
                # Match A (1) or ANY (255) queries for our registered .local hostnames
                if qtype in (1, 255) and qname in known:
                    resp = build_mdns_a_response(qname, "127.0.0.1", ttl=120, tx_id=0)
                    try:
                        # Unicast-response bit (0x8000 in qclass) or non-5353 source port -> reply unicast too
                        if (qclass & 0x8000) or addr[1] != self.MDNS_PORT:
                            resp_u = build_mdns_a_response(qname, "127.0.0.1", ttl=120, tx_id=tx_id)
                            self._sock.sendto(resp_u, addr)
                        self._sock.sendto(resp, (self.MDNS_ADDR, self.MDNS_PORT))
                    except OSError:
                        pass


def render_hosts_block(routes: list[dict[str, Any]]) -> str:
    lines = [MANAGED_START]
    ordered: list[str] = []
    seen: set[str] = set()
    for r in routes:
        hn = (r.get("hostname") or "").strip().lower()
        if hn and hn not in seen:
            seen.add(hn)
            ordered.append(hn)
    # Always include every canonical Roshi ecosystem `.local` hostname so one hosts sync covers the entire suite
    for hn in CANONICAL_ROSHI_HOSTNAMES.values():
        if hn not in seen:
            seen.add(hn)
            ordered.append(hn)
    for hn in ordered:
        lines.append(f"127.0.0.1 {hn}")
    lines.append(MANAGED_END)
    return "\n".join(lines) + "\n"


def get_hosts_sync_status(
    db: ServerManagerDB,
    daemon_port: int = 8790,
    *,
    mdns_active: bool = False,
    port_80_active: bool = False,
) -> dict[str, Any]:
    routes = collect_hostname_routes(db, daemon_port=daemon_port, port_80_active=port_80_active)
    hosts_path = get_hosts_file_path()
    desired = {r["hostname"] for r in routes if r.get("hostname")} | set(CANONICAL_ROSHI_HOSTNAMES.values())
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
        "mdns_active": mdns_active,
        "port_80_active": port_80_active,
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
