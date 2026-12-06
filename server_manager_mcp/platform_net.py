"""Cross-platform networking, firewall, UPnP IGD, tunnel detection, and OS autostart adapters.

Supports Windows, macOS, and Linux cleanly with graceful degradation when unprivileged.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import httpx
import psutil

from .config import ServerManagerConfig

_FW_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_UPNP_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}


def is_admin_or_root() -> bool:
    if sys.platform == "win32":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def classify_ip_scope(ip_str: str | None) -> str:
    """Classify an IP address into: 'wildcard', 'local', 'intranet', or 'internet'."""
    raw = (ip_str or "").strip()
    if not raw or raw in ("*", "0.0.0.0", "::", "[::]"):
        return "wildcard"
    if raw.lower() == "localhost":
        return "local"
    # Strip IPv6 zone index (%eth0 or %12) and brackets
    clean = raw.strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return "internet"

    # Unwrap IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped

    if addr.is_unspecified:
        return "wildcard"
    if addr.is_loopback:
        return "local"
    if isinstance(addr, ipaddress.IPv4Address):
        rfc1918_or_local = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("169.254.0.0/16"),
            ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / Tailscale
        )
        if any(addr in net for net in rfc1918_or_local) or addr.is_multicast:
            return "intranet"
        return "internet"
    # IPv6
    if addr.is_link_local or addr.is_multicast or addr in ipaddress.ip_network("fc00::/7"):
        return "intranet"
    return "internet"


def is_loopback_ip(ip_str: str | None) -> bool:
    """Return True if ip_str is a loopback address (127.0.0.0/8, ::1, ::ffff:127.x, localhost)."""
    raw = (ip_str or "").strip()
    if not raw:
        return False
    if raw.lower() == "localhost":
        return True
    clean = raw.strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return bool(addr.is_loopback)


def is_private_lan_ip(ip_str: str | None) -> bool:
    """Return True if ip_str is a private LAN / intranet address (RFC1918, CGNAT/Tailscale, link-local, IPv6 ULA/link-local)."""
    raw = (ip_str or "").strip()
    if not raw or raw in ("*", "0.0.0.0", "::", "[::]") or raw.lower() == "localhost":
        return False
    clean = raw.strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        lan_nets = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("169.254.0.0/16"),
            ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / Tailscale
        )
        return any(addr in net for net in lan_nets)
    return bool(addr.is_link_local or addr in ipaddress.ip_network("fc00::/7"))


def _detect_default_route_ipv4() -> str | None:
    """Best-effort detection of the primary outbound private LAN IPv4 without sending packets."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        ip = sock.getsockname()[0]
        if ip and is_private_lan_ip(ip):
            return ip
    except OSError:
        pass
    finally:
        sock.close()
    return None


def get_lan_ipv4_addresses() -> list[str]:
    """Return active private LAN IPv4 addresses on this host, ordered with the primary RFC1918 IP first."""
    ifaces = get_local_interfaces()
    ipv4_lan: list[str] = []
    for ip in ifaces.get("lan_ips") or []:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv4Address) and is_private_lan_ip(ip) and ip not in ipv4_lan:
            ipv4_lan.append(ip)

    primary = _detect_default_route_ipv4()
    if primary and primary in ipv4_lan:
        ipv4_lan.remove(primary)
        ipv4_lan.insert(0, primary)
    elif primary and primary not in ipv4_lan:
        ipv4_lan.insert(0, primary)

    # Prefer RFC1918 over link-local (169.254.x.x)
    def _rank(ip: str) -> tuple[int, str]:
        if primary and ip == primary:
            return (0, ip)
        if ip.startswith(("192.168.", "10.", "172.")):
            return (1, ip)
        if ip.startswith("100."):
            return (2, ip)
        return (3, ip)

    return sorted(ipv4_lan, key=_rank)


def get_primary_lan_ipv4() -> str | None:
    """Return this machine's primary private LAN IPv4 address, or None if unavailable."""
    ips = get_lan_ipv4_addresses()
    return ips[0] if ips else None


def get_local_interfaces() -> dict[str, Any]:
    """Return loopback, intranet/LAN, and any directly-assigned public IPs on this host."""
    loopback_ips: list[str] = []
    lan_ips: list[str] = []
    public_ips: list[str] = []
    interfaces: list[dict[str, Any]] = []

    try:
        addrs_map = psutil.net_if_addrs()
        stats_map = psutil.net_if_stats()
    except Exception:
        return {
            "loopback_ips": ["127.0.0.1", "::1"],
            "lan_ips": [],
            "public_ips": [],
            "interfaces": [],
        }

    for ifname, addr_list in addrs_map.items():
        st = stats_map.get(ifname)
        is_up = bool(st.isup) if st else True
        if_ips: list[dict[str, str]] = []
        for a in addr_list:
            if a.family not in (socket.AF_INET, socket.AF_INET6):
                continue
            ip = (a.address or "").split("%", 1)[0]
            if not ip:
                continue
            scope = classify_ip_scope(ip)
            if_ips.append({"ip": ip, "family": "ipv4" if a.family == socket.AF_INET else "ipv6", "scope": scope})
            if not is_up:
                continue
            if scope == "local" and ip not in loopback_ips:
                loopback_ips.append(ip)
            elif scope == "intranet" and ip not in lan_ips:
                lan_ips.append(ip)
            elif scope == "internet" and ip not in public_ips:
                public_ips.append(ip)
        if if_ips:
            interfaces.append({"name": ifname, "is_up": is_up, "addresses": if_ips})

    return {
        "loopback_ips": loopback_ips,
        "lan_ips": lan_ips,
        "public_ips": public_ips,
        "interfaces": interfaces,
    }


def _run_quiet(cmd: list[str], timeout: float = 4.0) -> tuple[int, str, str]:
    try:
        kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "timeout": timeout,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(cmd, **kwargs)
        return (proc.returncode, proc.stdout or "", proc.stderr or "")
    except Exception as exc:
        return (-1, "", str(exc))


# ── Cross-Platform Firewall Inspection & Blocking ─────────────────────────────


def detect_firewall_backend() -> str:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "windows_advfirewall"
    if sys_name == "darwin":
        return "macos_alf"
    if sys_name == "linux":
        if shutil.which("ufw"):
            return "linux_ufw"
        if shutil.which("firewall-cmd"):
            return "linux_firewalld"
        if shutil.which("nft"):
            return "linux_nft"
        if shutil.which("iptables"):
            return "linux_iptables"
    return "unknown"


def get_firewall_posture(force_refresh: bool = False, ttl_sec: float = 90.0) -> dict[str, Any]:
    """Inspect OS firewall status and inbound-allowed ports cross-platform (cached)."""
    now = time.time()
    if not force_refresh and _FW_CACHE["data"] is not None and (now - _FW_CACHE["ts"]) < ttl_sec:
        return _FW_CACHE["data"]

    backend = detect_firewall_backend()
    result: dict[str, Any] = {
        "os": platform.system(),
        "backend": backend,
        "enabled": None,
        "admin": is_admin_or_root(),
        "allowed_inbound_ports": [],
        "public_inbound_ports": [],
        "note": "",
    }

    if backend == "windows_advfirewall":
        rc, out, _ = _run_quiet(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=5.0)
        if rc == 0:
            states = re.findall(r"State\s+(ON|OFF)", out, re.IGNORECASE)
            result["enabled"] = any(s.upper() == "ON" for s in states) if states else None
        # Query enabled inbound allow rules with local ports via netsh (fast, works without admin)
        rc2, out2, _ = _run_quiet(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "dir=in"],
            timeout=6.0,
        )
        if rc2 == 0 and out2:
            allowed: set[int] = set()
            public_allowed: set[int] = set()
            for block in re.split(r"\r?\n\r?\n+", out2):
                if not re.search(r"Enabled:\s+Yes", block, re.IGNORECASE):
                    continue
                if not re.search(r"Action:\s+Allow", block, re.IGNORECASE):
                    continue
                is_public = bool(re.search(r"Profiles:.*(Public|Any)", block, re.IGNORECASE))
                m_port = re.search(r"LocalPort:\s+([^\r\n]+)", block, re.IGNORECASE)
                if not m_port:
                    continue
                raw_ports = m_port.group(1).strip()
                if raw_ports.lower() in ("any", "rpc", "rpc-epmap", "iphttps", "teredo", "ply2disc"):
                    continue
                for token in raw_ports.split(","):
                    token = token.strip()
                    if token.isdigit():
                        p = int(token)
                        allowed.add(p)
                        if is_public:
                            public_allowed.add(p)
            result["allowed_inbound_ports"] = sorted(allowed)
            result["public_inbound_ports"] = sorted(public_allowed)

    elif backend == "linux_ufw":
        rc, out, err = _run_quiet(["ufw", "status"], timeout=4.0)
        if rc == 0:
            result["enabled"] = "status: active" in out.lower()
            ports: set[int] = set()
            for line in out.splitlines():
                if "ALLOW" in line.upper():
                    m = re.match(r"^\s*(\d+)(?:/(?:tcp|udp))?\b", line)
                    if m:
                        ports.add(int(m.group(1)))
            result["allowed_inbound_ports"] = sorted(ports)
            result["public_inbound_ports"] = sorted(ports)
        else:
            result["note"] = err.strip() or "ufw status requires elevated privileges on this host."

    elif backend == "linux_firewalld":
        rc, out, _ = _run_quiet(["firewall-cmd", "--state"], timeout=4.0)
        result["enabled"] = rc == 0 and "running" in out.lower()
        if result["enabled"]:
            rc2, out2, _ = _run_quiet(["firewall-cmd", "--list-ports"], timeout=4.0)
            if rc2 == 0:
                ports = {int(m.group(1)) for m in re.finditer(r"(\d+)/(?:tcp|udp)", out2)}
                result["allowed_inbound_ports"] = sorted(ports)
                result["public_inbound_ports"] = sorted(ports)

    elif backend == "macos_alf":
        alf = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        if Path(alf).exists():
            rc, out, _ = _run_quiet([alf, "--getglobalstate"], timeout=4.0)
            if rc == 0:
                result["enabled"] = "enabled" in out.lower()
        rc_pf, out_pf, _ = _run_quiet(["pfctl", "-s", "info"], timeout=4.0)
        if rc_pf == 0 and "status: enabled" in out_pf.lower():
            result["enabled"] = True
            result["note"] = "macOS PF active"

    else:
        result["note"] = f"Firewall backend '{backend}' inspection unavailable."

    _FW_CACHE["ts"] = now
    _FW_CACHE["data"] = result
    return result


def build_firewall_block_commands(
    *,
    rule_name: str,
    exe_path: str = "",
    remote_ip: str = "",
    local_port: int | None = None,
) -> dict[str, Any]:
    """Generate cross-platform firewall block command(s) for Windows, macOS, or Linux."""
    backend = detect_firewall_backend()
    safe_rule = re.sub(r"[^A-Za-z0-9_.-]+", "_", rule_name)[:64] or "RoshiKeisakuBlock"
    cmds: list[list[str]] = []

    if backend == "windows_advfirewall":
        if exe_path and Path(exe_path).exists():
            cmds.append(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={safe_rule}_OUT",
                    "dir=out",
                    "action=block",
                    f"program={exe_path}",
                    "enable=yes",
                ]
            )
            cmds.append(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={safe_rule}_IN",
                    "dir=in",
                    "action=block",
                    f"program={exe_path}",
                    "enable=yes",
                ]
            )
        if remote_ip and classify_ip_scope(remote_ip) == "internet":
            cmds.append(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={safe_rule}_IP",
                    "dir=out",
                    "action=block",
                    f"remoteip={remote_ip}",
                    "enable=yes",
                ]
            )
        if local_port and not cmds:
            cmds.append(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={safe_rule}_PORT",
                    "dir=in",
                    "action=block",
                    "protocol=TCP",
                    f"localport={int(local_port)}",
                    "enable=yes",
                ]
            )

    elif backend == "macos_alf":
        alf = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        if exe_path and Path(exe_path).exists():
            cmds.append([alf, "--add", exe_path])
            cmds.append([alf, "--blockapp", exe_path])

    elif backend == "linux_ufw":
        if remote_ip and classify_ip_scope(remote_ip) == "internet":
            cmds.append(["ufw", "deny", "out", "to", remote_ip])
            cmds.append(["ufw", "deny", "from", remote_ip])
        if local_port:
            cmds.append(["ufw", "deny", str(int(local_port))])

    elif backend == "linux_firewalld":
        if remote_ip and classify_ip_scope(remote_ip) == "internet":
            cmds.append(
                ["firewall-cmd", f"--add-rich-rule=rule family='ipv4' source address='{remote_ip}' reject"]
            )
        if local_port:
            cmds.append(["firewall-cmd", f"--remove-port={int(local_port)}/tcp"])

    elif backend == "linux_iptables":
        if remote_ip and classify_ip_scope(remote_ip) == "internet":
            cmds.append(["iptables", "-I", "OUTPUT", "-d", remote_ip, "-j", "DROP"])
            cmds.append(["iptables", "-I", "INPUT", "-s", remote_ip, "-j", "DROP"])
        if local_port:
            cmds.append(["iptables", "-I", "INPUT", "-p", "tcp", "--dport", str(int(local_port)), "-j", "DROP"])

    elif backend == "linux_nft":
        if remote_ip and classify_ip_scope(remote_ip) == "internet":
            cmds.append(["nft", "add", "rule", "inet", "filter", "output", "ip", "daddr", remote_ip, "drop"])

    return {
        "backend": backend,
        "commands": cmds,
        "shell_preview": [" ".join(c) for c in cmds],
    }


def apply_firewall_block(
    *,
    rule_name: str,
    exe_path: str = "",
    remote_ip: str = "",
    local_port: int | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    plan = build_firewall_block_commands(
        rule_name=rule_name,
        exe_path=exe_path,
        remote_ip=remote_ip,
        local_port=local_port,
    )
    if not plan["commands"]:
        return {
            "status": "no_applicable_rule",
            "backend": plan["backend"],
            "commands": [],
            "message": "No executable path, public remote IP, or local port available to create a firewall rule.",
        }
    if dry_run:
        return {
            "status": "dry_run",
            "backend": plan["backend"],
            "admin": is_admin_or_root(),
            "commands": plan["shell_preview"],
        }
    if not is_admin_or_root():
        prefix = "" if sys.platform == "win32" else "sudo "
        return {
            "status": "elevation_required",
            "backend": plan["backend"],
            "admin": False,
            "commands": [f"{prefix}{cmd}" for cmd in plan["shell_preview"]],
            "message": "Firewall modification requires elevated privileges (Administrator / sudo). Run the returned command(s) elevated to enforce the block.",
        }

    results = []
    ok_all = True
    for cmd in plan["commands"]:
        rc, out, err = _run_quiet(cmd, timeout=6.0)
        results.append({"command": " ".join(cmd), "rc": rc, "stdout": out.strip(), "stderr": err.strip()})
        if rc != 0:
            ok_all = False
    return {
        "status": "blocked" if ok_all else "partial_error",
        "backend": plan["backend"],
        "admin": True,
        "results": results,
    }


# ── Pure-Python Cross-Platform UPnP IGD Port Forwarding Discovery ─────────────


def discover_upnp_port_mappings(force_refresh: bool = False, ttl_sec: float = 120.0) -> dict[str, Any]:
    """Query LAN router via UPnP SSDP + SOAP for active port-forwarding rules."""
    now = time.time()
    if not force_refresh and _UPNP_CACHE["data"] is not None and (now - _UPNP_CACHE["ts"]) < ttl_sec:
        return _UPNP_CACHE["data"]

    result: dict[str, Any] = {
        "discovered": False,
        "gateway_location": "",
        "external_ip": "",
        "mappings": [],
    }
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    ).encode("utf-8")

    locations: list[str] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(1.1)
        sock.sendto(msg, ("239.255.255.250", 1900))
        deadline = time.time() + 1.2
        while time.time() < deadline:
            try:
                data, _ = sock.recvfrom(4096)
            except socket.timeout:
                break
            text = data.decode("utf-8", errors="ignore")
            m = re.search(r"LOCATION:\s*(\S+)", text, re.IGNORECASE)
            if m and m.group(1) not in locations:
                locations.append(m.group(1))
    except Exception:
        pass
    finally:
        sock.close()

    if not locations:
        _UPNP_CACHE["ts"] = now
        _UPNP_CACHE["data"] = result
        return result

    loc = locations[0]
    result["discovered"] = True
    result["gateway_location"] = loc

    try:
        with httpx.Client(timeout=2.0, trust_env=False) as client:
            resp = client.get(loc)
            if resp.status_code != 200:
                _UPNP_CACHE["ts"] = now
                _UPNP_CACHE["data"] = result
                return result
            root = ET.fromstring(resp.text)
            control_url = ""
            service_type = ""
            for svc in root.iter():
                if svc.tag.endswith("service"):
                    st_el = next((c for c in svc if c.tag.endswith("serviceType")), None)
                    cu_el = next((c for c in svc if c.tag.endswith("controlURL")), None)
                    if st_el is not None and cu_el is not None and st_el.text and cu_el.text:
                        if "WANIPConnection" in st_el.text or "WANPPPConnection" in st_el.text:
                            service_type = st_el.text.strip()
                            control_url = urllib.parse.urljoin(loc, cu_el.text.strip())
                            break

            if control_url and service_type:
                # Query External IP
                soap_ext = (
                    '<?xml version="1.0"?>'
                    '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
                    f'<s:Body><u:GetExternalIPAddress xmlns:u="{service_type}"/></s:Body></s:Envelope>'
                )
                r_ext = client.post(
                    control_url,
                    content=soap_ext,
                    headers={
                        "Content-Type": 'text/xml; charset="utf-8"',
                        "SOAPAction": f'"{service_type}#GetExternalIPAddress"',
                    },
                )
                if r_ext.status_code == 200:
                    m_ip = re.search(r"<NewExternalIPAddress>([^<]+)</NewExternalIPAddress>", r_ext.text)
                    if m_ip:
                        result["external_ip"] = m_ip.group(1).strip()

                # Enumerate port mappings (capped at 32)
                for idx in range(32):
                    soap_map = (
                        '<?xml version="1.0"?>'
                        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
                        f'<s:Body><u:GetGenericPortMappingEntry xmlns:u="{service_type}">'
                        f"<NewPortMappingIndex>{idx}</NewPortMappingIndex>"
                        "</u:GetGenericPortMappingEntry></s:Body></s:Envelope>"
                    )
                    r_map = client.post(
                        control_url,
                        content=soap_map,
                        headers={
                            "Content-Type": 'text/xml; charset="utf-8"',
                            "SOAPAction": f'"{service_type}#GetGenericPortMappingEntry"',
                        },
                    )
                    if r_map.status_code != 200:
                        break
                    txt = r_map.text
                    ext_p = re.search(r"<NewExternalPort>(\d+)</NewExternalPort>", txt)
                    int_p = re.search(r"<NewInternalPort>(\d+)</NewInternalPort>", txt)
                    int_c = re.search(r"<NewInternalClient>([^<]+)</NewInternalClient>", txt)
                    proto = re.search(r"<NewProtocol>([^<]+)</NewProtocol>", txt)
                    desc = re.search(r"<NewPortMappingDescription>([^<]*)</NewPortMappingDescription>", txt)
                    enabled = re.search(r"<NewEnabled>([^<]+)</NewEnabled>", txt)
                    if int_p and int_c and (not enabled or enabled.group(1).strip() != "0"):
                        result["mappings"].append(
                            {
                                "external_port": int(ext_p.group(1)) if ext_p else int(int_p.group(1)),
                                "internal_port": int(int_p.group(1)),
                                "internal_client": int_c.group(1).strip(),
                                "protocol": (proto.group(1).strip().upper() if proto else "TCP"),
                                "description": desc.group(1).strip() if desc else "",
                            }
                        )
    except Exception:
        pass

    _UPNP_CACHE["ts"] = now
    _UPNP_CACHE["data"] = result
    return result


# ── Cross-Platform Tunnel & Reverse-Proxy Exposure Detector ───────────────────


def detect_active_tunnels() -> list[dict[str, Any]]:
    """Detect processes exposing local ports to the public internet (cloudflared, ngrok, tailscale funnel, ssh -R, etc.)."""
    tunnels: list[dict[str, Any]] = []
    tunnel_tools = {
        "cloudflared": "Cloudflare Tunnel",
        "ngrok": "ngrok Tunnel",
        "frpc": "FRP Reverse Proxy",
        "bore": "bore Tunnel",
        "playit": "playit.gg Tunnel",
        "chisel": "Chisel Tunnel",
        "rathole": "Rathole Tunnel",
        "localtunnel": "LocalTunnel",
    }

    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            name = (proc.info.get("name") or "").lower()
            stem = re.sub(r"\.exe$", "", name)
            cmdline = proc.info.get("cmdline") or []
            cmd_str = " ".join(cmdline)
            cmd_low = cmd_str.lower()

            if stem in tunnel_tools:
                ports = _extract_target_ports(cmd_str)
                tunnels.append(
                    {
                        "pid": proc.info["pid"],
                        "tool": tunnel_tools[stem],
                        "process_name": proc.info.get("name") or stem,
                        "target_ports": ports,
                        "cmdline": cmd_str[:240],
                    }
                )
            elif stem == "tailscale" and "funnel" in cmd_low:
                tunnels.append(
                    {
                        "pid": proc.info["pid"],
                        "tool": "Tailscale Funnel",
                        "process_name": proc.info.get("name") or stem,
                        "target_ports": _extract_target_ports(cmd_str),
                        "cmdline": cmd_str[:240],
                    }
                )
            elif stem == "ssh" and re.search(r"(?:^|\s)-R(?:\s+|$)", cmd_str):
                # Extract ssh -R [bind:]rport:host:lport
                ports = []
                for m in re.finditer(r"-R\s+(?:[^\s:]+:)?\d+:[^\s:]+:(\d+)", cmd_str):
                    ports.append(int(m.group(1)))
                tunnels.append(
                    {
                        "pid": proc.info["pid"],
                        "tool": "SSH Reverse Tunnel (-R)",
                        "process_name": proc.info.get("name") or stem,
                        "target_ports": sorted(set(ports)),
                        "cmdline": cmd_str[:240],
                    }
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return tunnels


def _extract_target_ports(cmd_str: str) -> list[int]:
    ports: set[int] = set()
    for m in re.finditer(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]):(\d{2,5})", cmd_str, re.IGNORECASE):
        p = int(m.group(1))
        if 1 <= p <= 65535:
            ports.add(p)
    # e.g. `ngrok http 3000` or `bore local 8080`
    for m in re.finditer(r"\b(?:http|tcp|tls|local|funnel)\s+(\d{2,5})\b", cmd_str, re.IGNORECASE):
        p = int(m.group(1))
        if 1 <= p <= 65535:
            ports.add(p)
    return sorted(ports)


# ── Cross-Platform OS Login Autostart ─────────────────────────────────────────


def _resolve_server_manager_branded_exe() -> tuple[str, str, str]:
    """Return (runner_exe, repo_root, python_home) for Roshi Server Manager OS autostart."""
    repo_root = str(Path(__file__).resolve().parent.parent)
    py_exe = sys.executable
    py_home = ""
    try:
        from .process_identity import _parse_pyvenv_home, ensure_branded_launcher

        venv_dir = Path(sys.executable).resolve().parent.parent
        if not (venv_dir / "pyvenv.cfg").exists():
            cand = Path.home() / ".cache" / "roshi-server-manager-mcp" / "venv"
            if (cand / "pyvenv.cfg").exists():
                venv_dir = cand
        logo_png = Path(repo_root) / "assets" / "logo.png"
        branded, _extra = ensure_branded_launcher(
            plugin_id="roshi-server-manager-mcp",
            display_name="Roshi's Server Manager MCP",
            venv_dir=venv_dir,
            logo_png_path=logo_png if logo_png.exists() else None,
        )
        if branded.exists():
            py_exe = str(branded)
        home_dir = _parse_pyvenv_home(venv_dir)
        if home_dir and home_dir.exists():
            py_home = str(home_dir)
    except Exception:
        pass
    return (py_exe, repo_root, py_home)


def install_os_autostart(cfg: ServerManagerConfig, dry_run: bool = False) -> dict[str, Any]:
    """Install OS login autostart for the always-on Server Manager daemon (Windows/macOS/Linux)."""
    sys_name = platform.system().lower()
    py_exe, repo_root, py_home = _resolve_server_manager_branded_exe()

    if sys_name == "windows":
        startup_dir = Path(os.environ.get("APPDATA", str(Path.home()))) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        vbs_path = startup_dir / "RoshiServerManagerDaemon.vbs"
        if Path(py_exe).name.lower() == "python.exe":
            pyw_cand = Path(py_exe).with_name("pythonw.exe")
            runner_py = str(pyw_cand if pyw_cand.exists() else py_exe)
        else:
            runner_py = py_exe
        env_lines = 'Set procEnv = WshShell.Environment("Process")\n'
        if py_home:
            env_lines += f'procEnv("PATH") = "{py_home};" & procEnv("PATH")\n'
        env_lines += f'procEnv("PYTHONPATH") = "{repo_root}"\n'
        vbs_content = (
            'Set WshShell = CreateObject("WScript.Shell")\n'
            f'{env_lines}'
            f'WshShell.CurrentDirectory = "{repo_root}"\n'
            f'WshShell.Run """{runner_py}"" -m server_manager_mcp.daemon serve", 0, False\n'
        )
        if dry_run:
            return {"status": "dry_run", "platform": "windows", "target": str(vbs_path), "content": vbs_content}
        startup_dir.mkdir(parents=True, exist_ok=True)
        vbs_path.write_text(vbs_content, encoding="utf-8")
        return {"status": "installed", "platform": "windows", "target": str(vbs_path), "launcher": runner_py}

    if sys_name == "darwin":
        plist_path = Path.home() / "Library" / "LaunchAgents" / "com.roshi.server-manager.plist"
        plist_content = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.roshi.server-manager</string>
  <key>ProgramArguments</key>
  <array>
    <string>{py_exe}</string>
    <string>-m</string>
    <string>server_manager_mcp.daemon</string>
    <string>serve</string>
  </array>
  <key>WorkingDirectory</key><string>{repo_root}</string>
  <key>EnvironmentVariables</key>
  <dict><key>PYTHONPATH</key><string>{repo_root}</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
"""
        if dry_run:
            return {"status": "dry_run", "platform": "macos", "target": str(plist_path), "content": plist_content}
        plist_path.parent.mkdir(parents=True, exist_ok=True)
        plist_path.write_text(plist_content, encoding="utf-8")
        _run_quiet(["launchctl", "load", "-w", str(plist_path)], timeout=5.0)
        return {"status": "installed", "platform": "macos", "target": str(plist_path)}

    # Linux systemd --user (with XDG autostart .desktop fallback when systemd user bus isn't active)
    if shutil.which("systemctl"):
        unit_dir = Path.home() / ".config" / "systemd" / "user"
        unit_path = unit_dir / "roshi-server-manager.service"
        unit_content = (
            "[Unit]\n"
            "Description=Roshi Server Manager Daemon\n"
            "After=network.target\n\n"
            "[Service]\n"
            f"WorkingDirectory={repo_root}\n"
            f"Environment=PYTHONPATH={repo_root}\n"
            f"ExecStart={py_exe} -m server_manager_mcp.daemon serve\n"
            "Restart=on-failure\n"
            "RestartSec=3\n\n"
            "[Install]\n"
            "WantedBy=default.target\n"
        )
        if dry_run:
            return {"status": "dry_run", "platform": "linux_systemd", "target": str(unit_path), "content": unit_content}
        unit_dir.mkdir(parents=True, exist_ok=True)
        unit_path.write_text(unit_content, encoding="utf-8")
        _run_quiet(["systemctl", "--user", "daemon-reload"], timeout=5.0)
        rc_en, _, _ = _run_quiet(["systemctl", "--user", "enable", "--now", "roshi-server-manager.service"], timeout=5.0)
        if rc_en == 0:
            return {"status": "installed", "platform": "linux_systemd", "target": str(unit_path)}

    # XDG desktop autostart fallback (works on all Linux desktop environments & non-systemd distros)
    xdg_dir = Path.home() / ".config" / "autostart"
    desktop_path = xdg_dir / "roshi-server-manager.desktop"
    desktop_content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Roshi Server Manager Daemon\n"
        f"Path={repo_root}\n"
        f"Exec=env PYTHONPATH={repo_root} {py_exe} -m server_manager_mcp.daemon serve\n"
        "X-GNOME-Autostart-enabled=true\n"
        "NoDisplay=true\n"
    )
    if dry_run:
        return {"status": "dry_run", "platform": "linux_xdg", "target": str(desktop_path), "content": desktop_content}
    xdg_dir.mkdir(parents=True, exist_ok=True)
    desktop_path.write_text(desktop_content, encoding="utf-8")
    return {"status": "installed", "platform": "linux_xdg", "target": str(desktop_path)}


def remove_os_autostart() -> dict[str, Any]:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        startup_dir = Path(os.environ.get("APPDATA", str(Path.home()))) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        vbs_path = startup_dir / "RoshiServerManagerDaemon.vbs"
        removed = False
        if vbs_path.exists():
            vbs_path.unlink()
            removed = True
        return {"status": "removed" if removed else "not_installed", "platform": "windows", "target": str(vbs_path)}

    if sys_name == "darwin":
        plist_path = Path.home() / "Library" / "LaunchAgents" / "com.roshi.server-manager.plist"
        removed = False
        if plist_path.exists():
            _run_quiet(["launchctl", "unload", "-w", str(plist_path)], timeout=5.0)
            plist_path.unlink()
            removed = True
        return {"status": "removed" if removed else "not_installed", "platform": "macos", "target": str(plist_path)}

    unit_path = Path.home() / ".config" / "systemd" / "user" / "roshi-server-manager.service"
    desktop_path = Path.home() / ".config" / "autostart" / "roshi-server-manager.desktop"
    removed = False
    if unit_path.exists():
        _run_quiet(["systemctl", "--user", "disable", "--now", "roshi-server-manager.service"], timeout=5.0)
        unit_path.unlink()
        _run_quiet(["systemctl", "--user", "daemon-reload"], timeout=5.0)
        removed = True
    if desktop_path.exists():
        desktop_path.unlink()
        removed = True
    return {"status": "removed" if removed else "not_installed", "platform": "linux", "target": str(unit_path)}


def get_desktop_session_info() -> dict[str, Any]:
    """Inspect the active GUI desktop session (detects Windows isolated/sandbox desktops vs Default)."""
    info: dict[str, Any] = {
        "os": platform.system(),
        "desktop_name": "default",
        "is_interactive_default": True,
        "warning": "",
    }
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            u = ctypes.windll.user32
            k = ctypes.windll.kernel32
            hdesk = u.GetThreadDesktop(k.GetCurrentThreadId())
            buf = ctypes.create_unicode_buffer(256)
            needed = wintypes.DWORD()
            if u.GetUserObjectInformationW(hdesk, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed)):
                dname = buf.value or "Default"
                info["desktop_name"] = dname
                if dname.lower() != "default":
                    info["is_interactive_default"] = False
                    info["warning"] = (
                        f"Daemon is running inside an isolated desktop ('{dname}'), so standalone desktop popups "
                        "cannot appear on your main Windows desktop. Stop this instance and run the daemon from your "
                        "own terminal (or enable OS Login Autostart) so Keisaku popups appear on top of your screen."
                    )
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            info["desktop_name"] = "headless"
            info["is_interactive_default"] = False
            info["warning"] = "No DISPLAY/WAYLAND_DISPLAY detected — desktop popup windows are disabled in headless mode."
    return info


# ── Cross-Platform OS Notification / Do-Not-Disturb Status Detection ──────────


def get_os_notification_status() -> dict[str, Any]:
    """Detect whether OS system toast notifications are enabled or suppressed by Do Not Disturb / Focus Assist."""
    sys_name = platform.system().lower()
    res: dict[str, Any] = {
        "os": platform.system(),
        "toasts_enabled": True,
        "dnd_active": False,
        "state_label": "enabled",
        "detail": "OS notifications appear enabled.",
        "standalone_popup_unaffected": True,
    }

    if sys_name == "windows":
        try:
            import winreg

            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\PushNotifications",
                ) as key:
                    val, _ = winreg.QueryValueEx(key, "ToastEnabled")
                    if int(val) == 0:
                        res["toasts_enabled"] = False
                        res["dnd_active"] = True
                        res["state_label"] = "disabled"
                        res["detail"] = "Windows Toast notifications are turned OFF in System Settings (ToastEnabled=0)."
            except OSError:
                pass

            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings",
                ) as key:
                    val, _ = winreg.QueryValueEx(key, "NOC_GLOBAL_SETTING_TOASTS_ENABLED")
                    if int(val) == 0:
                        res["toasts_enabled"] = False
                        res["dnd_active"] = True
                        res["state_label"] = "disabled"
                        res["detail"] = "Windows global toast notifications are disabled in System Settings."
            except OSError:
                pass
        except Exception:
            pass

        # Also query Win32 SHQueryUserNotificationState (detects Focus Assist / Do Not Disturb / Fullscreen)
        if res["toasts_enabled"]:
            try:
                import ctypes

                quns = ctypes.c_int(0)
                hr = ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(quns))
                if hr == 0:
                    code = int(quns.value)
                    quns_map = {
                        1: ("away", True, "User session locked/away (QUNS_NOT_PRESENT)."),
                        2: ("dnd_or_busy", True, "Windows Do Not Disturb / Focus Assist or busy mode active (QUNS_BUSY) — OS toasts are suppressed."),
                        3: ("fullscreen", True, "Full-screen app/game active (QUNS_RUNNING_D3D_FULL_SCREEN) — OS toasts are suppressed."),
                        4: ("presentation", True, "Presentation mode active (QUNS_PRESENTATION_MODE) — OS toasts are suppressed."),
                        5: ("enabled", False, "Windows accepts Toast notifications normally (QUNS_ACCEPTS_NOTIFICATIONS)."),
                        6: ("quiet_hours", True, "Windows Quiet Hours active (QUNS_QUIET_TIME) — OS toasts are suppressed."),
                    }
                    if code in quns_map:
                        lbl, suppressed, detail = quns_map[code]
                        res["state_label"] = lbl
                        res["dnd_active"] = suppressed
                        res["toasts_enabled"] = not suppressed
                        res["detail"] = detail
                        res["quns_code"] = code
            except Exception:
                pass
        return res

    if sys_name == "darwin":
        rc, out, _ = _run_quiet(["defaults", "read", "com.apple.notificationcenterui", "doNotDisturb"], timeout=2.5)
        if rc == 0 and out.strip() == "1":
            res["toasts_enabled"] = False
            res["dnd_active"] = True
            res["state_label"] = "dnd"
            res["detail"] = "macOS Do Not Disturb / Focus mode is active — OS banner notifications are suppressed."
            return res
        # macOS Ventura/Sonoma Focus assertions file
        assertions = Path.home() / "Library" / "DoNotDisturb" / "DB" / "Assertions.json"
        if assertions.exists():
            try:
                txt = assertions.read_text(encoding="utf-8", errors="ignore")
                if "storeAssertionRecords" in txt and len(txt) > 120 and '"assertionDetails"' in txt:
                    res["toasts_enabled"] = False
                    res["dnd_active"] = True
                    res["state_label"] = "focus_active"
                    res["detail"] = "macOS Focus / Do Not Disturb assertion is active — OS banners may be suppressed."
            except Exception:
                pass
        return res

    if sys_name == "linux":
        if shutil.which("gsettings"):
            rc, out, _ = _run_quiet(["gsettings", "get", "org.gnome.desktop.notifications", "show-banners"], timeout=2.5)
            if rc == 0 and "false" in out.lower():
                res["toasts_enabled"] = False
                res["dnd_active"] = True
                res["state_label"] = "dnd"
                res["detail"] = "GNOME Do Not Disturb is active (show-banners=false) — OS notification banners are suppressed."
                return res
        if shutil.which("dunstctl"):
            rc, out, _ = _run_quiet(["dunstctl", "is-paused"], timeout=2.5)
            if rc == 0 and "true" in out.lower():
                res["toasts_enabled"] = False
                res["dnd_active"] = True
                res["state_label"] = "dnd"
                res["detail"] = "Dunst notification daemon is paused — OS notifications are suppressed."
                return res
        if shutil.which("makoctl"):
            rc, out, _ = _run_quiet(["makoctl", "mode"], timeout=2.5)
            if rc == 0 and ("do-not-disturb" in out.lower() or "dnd" in out.lower()):
                res["toasts_enabled"] = False
                res["dnd_active"] = True
                res["state_label"] = "dnd"
                res["detail"] = "Mako (Wayland) Do Not Disturb mode is active — OS notifications are suppressed."
                return res
        for kread in ("kreadconfig6", "kreadconfig5"):
            if shutil.which(kread):
                rc, out, _ = _run_quiet([kread, "--file", "plasmanotifyrc", "--group", "DoNotDisturb", "--key", "Until"], timeout=2.5)
                if rc == 0 and out.strip():
                    res["toasts_enabled"] = False
                    res["dnd_active"] = True
                    res["state_label"] = "dnd"
                    res["detail"] = "KDE Plasma Do Not Disturb is active — OS notifications are suppressed."
                    return res
    return res

