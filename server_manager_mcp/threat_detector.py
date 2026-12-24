"""Behavioral & heuristic server/network threat detector for Roshi's Server Manager.

Detects:
  1. C2 Beaconing (periodic low-jitter outbound internet callbacks)
  2. Reverse Shells & LOLBin external sockets (powershell/cmd/bash/nc/mshta/rundll32/etc.)
  3. Known C2 / Malware / RAT / Tor / Stratum Crypto-Miner ports & optional Threat-Intel IP IOCs
  4. Suspicious Temp/Staging-directory executables opening ports or contacting the internet
  5. Surprise / Unauthorized exposed listeners (new unregistered intranet/internet listeners or exposure mismatch)
  6. Exfiltration / Scan bursts (sudden fan-out to many external IPs/ports from non-browser processes)
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import statistics
import time
from collections import deque
from pathlib import Path
from typing import Any

import httpx
import psutil

from .config import ServerManagerConfig
from .db import ServerManagerDB

# Living-off-the-land & shell binaries that should rarely hold raw external sockets on their own
LOLBIN_SHELLS: set[str] = {
    "cmd",
    "powershell",
    "pwsh",
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "mshta",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "installutil",
    "msbuild",
    "osascript",
}

# Classic C2, exploit handler, RAT, Tor proxy, and crypto-miner ports
SUSPICIOUS_REMOTE_PORTS: dict[int, tuple[str, str]] = {
    23: ("Telnet (cleartext remote shell)", "high"),
    1337: ("Classic backdoor/C2 port 1337", "high"),
    3333: ("Stratum crypto-mining pool port", "high"),
    4444: ("Metasploit / reverse-shell default port 4444", "critical"),
    4445: ("Reverse-shell / RAT alternate port 4445", "high"),
    5555: ("Android ADB / common backdoor port 5555", "medium"),
    6667: ("IRC botnet / C2 classic port 6667", "high"),
    6697: ("IRC TLS botnet / C2 port 6697", "medium"),
    9050: ("Tor SOCKS proxy port 9050", "medium"),
    9051: ("Tor control port 9051", "high"),
    14444: ("Monero / Stratum crypto-mining port", "high"),
    31337: ("Classic Back Orifice / backdoor port 31337", "critical"),
    45700: ("Crypto-mining pool port 45700", "high"),
    50050: ("Cobalt Strike Team Server default port", "critical"),
}

SUSPICIOUS_PATH_FRAGMENTS: tuple[str, ...] = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\programdata\\temp\\",
)

# Common browsers, OS security/AV services, VPNs, dev runtimes, and high-fanout desktop apps
# excluded from generic periodic-heartbeat (c2_beacon) and fan-out noise.
# NOTE: Hard IOCs (Feodo C2 IPs, C2/miner ports, temp-dir paths, LOLBins) are NEVER bypassed by this list!
HIGH_FANOUT_ALLOW_STEMS: set[str] = {
    # Browsers & WebViews
    "chrome",
    "msedge",
    "msedgewebview2",
    "firefox",
    "brave",
    "opera",
    "safari",
    "arc",
    "vivaldi",
    # Editors, AI hosts & Collaboration
    "code",
    "cursor",
    "electron",
    "antigravity",
    "discord",
    "slack",
    "teams",
    "signal",
    "whatsapp",
    "telegram",
    "spotify",
    "steam",
    "onedrive",
    "dropbox",
    "syncthing",
    "copilot",
    "copilotapp",
    "m365copilot",
    "github-copilot",
    "copilot-language-server",
    "language_server_windows_x64",
    "language_server_macos_arm",
    "language_server_linux_x64",
    # OS core services & updaters
    "system",
    "svchost",
    "searchhost",
    "runtimebroker",
    "backgroundtaskhost",
    "trustedinstaller",
    "tiworker",
    "usocoreworker",
    "mousocoreworker",
    "waasmedicagent",
    "wuauclt",
    "googleupdate",
    "microsoftedgeupdate",
    "nvcontainer",
    "nvtelemetrycontainer",
    # OS security & known Antivirus / EDR
    "mpdefendercoreservice",
    "msmpeng",
    "nissrv",
    "securityhealthservice",
    "smartscreen",
    "mbamservice",
    "bdagent",
    "csfalconservice",
    "sentinelagent",
    "ekrn",
    "clamd",
    "freshclam",
    # Known VPNs & Mesh Tunnels
    "cloudflared",
    "warp-svc",
    "cloudflare-warp",
    "tailscaled",
    "tailscale-ipn",
    "nordvpn",
    "nordvpn-service",
    "nordlynx",
    "nordsec-threatprotection-service",
    "wireguard",
    "openvpn",
    "openvpnserv",
    "mullvad-daemon",
    "mullvad-vpn",
    "protonvpn",
    "protonvpn-service",
    "expressvpnd",
    "surfshark",
    "pia-daemon",
    "zerotier-one",
    "vpnagent",
    "pangps",
    # Common developer & local AI runtimes (still subject to temp-path & C2 IOC checks)
    "node",
    "deno",
    "bun",
    "docker",
    "dockerd",
    "com.docker.backend",
    "ollama",
    "llama-server",
    "codex",
    "claude",
    "hermes",
}

# Cross-platform protected OS, antivirus, VPN, and major vendor installation path prefixes
# (normalized lowercase with forward slashes). Suppresses generic beacon/fan-out false positives
# while keeping hard C2 IOCs, temp-path checks, and LOLBin checks fully active.
TRUSTED_OS_AND_VENDOR_PATH_PREFIXES: tuple[str, ...] = (
    # Windows OS & Defender / Microsoft Security
    "c:/programdata/microsoft/windows defender/",
    "c:/program files/windows defender/",
    "c:/program files/windows defender advanced threat protection/",
    "c:/windows/system32/",
    "c:/windows/syswow64/",
    "c:/windows/systemapps/",
    "c:/windows/immersivecontrolpanel/",
    "c:/program files/windowsapps/",
    "c:/program files/microsoft/edge",
    "c:/program files (x86)/microsoft/edge",
    # Windows known Antivirus / EDR
    "c:/program files/malwarebytes/",
    "c:/program files/bitdefender/",
    "c:/program files/crowdstrike/",
    "c:/program files/sentinelone/",
    "c:/program files/eset/",
    "c:/program files/kaspersky",
    "c:/program files/avast software/",
    "c:/program files/avg/",
    "c:/program files/norton",
    "c:/program files/mcafee/",
    "c:/program files/sophos/",
    "c:/program files/trend micro/",
    "c:/program files/webroot/",
    # Windows known VPNs & Mesh Tunnels
    "c:/program files/nordvpn/",
    "c:/program files (x86)/nordvpn/",
    "c:/program files/nordsecurity/",
    "c:/program files/tailscale/",
    "c:/program files/wireguard/",
    "c:/program files/openvpn/",
    "c:/program files/mullvad vpn/",
    "c:/program files/proton/vpn/",
    "c:/program files/expressvpn/",
    "c:/program files/surfshark/",
    "c:/program files/private internet access/",
    "c:/program files/cloudflare/cloudflare warp/",
    "c:/program files/zerotier/",
    "c:/program files/cisco/cisco anyconnect",
    "c:/program files/palo alto networks/globalprotect/",
    # Windows common browsers, GPU/vendor updaters & dev runtimes
    "c:/program files/nodejs/",
    "c:/program files/docker/",
    "c:/program files/nvidia corporation/",
    "c:/program files/google/chrome/",
    "c:/program files/google/update/",
    "c:/program files (x86)/google/update/",
    "c:/program files/mozilla firefox/",
    "c:/program files/bravesoftware/",
    "c:/program files/microsoft vs code/",
    # macOS OS, XProtect, Security & VPN apps
    "/system/library/",
    "/library/apple/",
    "/usr/libexec/",
    "/applications/nordvpn.app/",
    "/applications/tailscale.app/",
    "/applications/mullvad vpn.app/",
    "/applications/protonvpn.app/",
    "/applications/wireguard.app/",
    "/applications/cloudflare warp.app/",
    "/applications/malwarebytes.app/",
    "/applications/little snitch.app/",
    "/applications/lulu.app/",
    "/applications/docker.app/",
    "/applications/google chrome.app/",
    "/applications/firefox.app/",
    "/applications/safari.app/",
    "/applications/visual studio code.app/",
    # Linux OS daemons, AV & VPNs
    "/usr/lib/systemd/",
    "/lib/systemd/",
    "/opt/crowdstrike/",
    "/opt/sentinelone/",
    "/opt/sophos",
    "/opt/nordvpn/",
    "/opt/mullvad",
)


def _proc_stem(name: str) -> str:
    return re.sub(r"\.exe$", "", (name or "").strip().lower())


_SECRET_ARG_RE = re.compile(
    r"((?:--?(?:token|password|passwd|secret|api[-_]?key|auth)|(?:token|password|api_key|secret)=)\s*=?)\s*([^\s\"']+)",
    re.IGNORECASE,
)

_NOISY_OPEN_FILE_EXTS: set[str] = {
    ".dll",
    ".so",
    ".dylib",
    ".mui",
    ".nls",
    ".ttf",
    ".otf",
    ".ttc",
    ".cat",
    ".fon",
    ".pak",
    ".dat",
    ".bin",
}


def _redact_cmdline(text: str) -> str:
    return _SECRET_ARG_RE.sub(r"\1[REDACTED]", text)


def _format_age(create_time: float | None) -> str:
    if not create_time:
        return ""
    delta = max(0, int(time.time() - float(create_time)))
    if delta < 60:
        return f"{delta}s ago"
    if delta < 3600:
        return f"{delta // 60}m {delta % 60}s ago"
    hrs, rem = divmod(delta, 3600)
    if hrs < 24:
        return f"{hrs}h {rem // 60}m ago"
    days, rem_h = divmod(hrs, 24)
    return f"{days}d {rem_h}h ago"


def _extract_cmdline_paths(argv: list[str], exe_path: str = "") -> list[str]:
    """Extract likely script/directory/config file paths referenced in process command-line args."""
    found: list[str] = []
    seen: set[str] = set()
    exe_low = (exe_path or "").strip().lower()
    for arg in argv[1:] if len(argv) > 1 else argv:
        tok = (arg or "").strip().strip('"').strip("'")
        if not tok or len(tok) < 3 or tok.startswith(("http://", "https://")):
            continue
        # Handle --flag=C:\path or --directory=/path
        if tok.startswith("-") and "=" in tok:
            tok = tok.split("=", 1)[1].strip('"').strip("'")
        elif tok.startswith("-"):
            continue
        looks_like_path = (
            ("\\" in tok)
            or ("/" in tok)
            or bool(re.search(r"\.(py|pyw|js|mjs|cjs|ts|tsx|ps1|bat|cmd|sh|rb|php|jar|exe|dll|db|sqlite|json|ya?ml|toml|conf|cfg|env|html|log)$", tok, re.I))
        )
        if not looks_like_path:
            continue
        low = tok.lower()
        if low == exe_low or low in seen:
            continue
        seen.add(low)
        found.append(tok)
        if len(found) >= 6:
            break
    return found


def collect_process_context(pid: int | None, *, fallback_cmdline: str = "") -> dict[str, Any]:
    """Capture rich, decision-ready process provenance: parent chain, cmdline, cwd, user, age, and related files."""
    ctx: dict[str, Any] = {
        "cmdline": "",
        "cwd": "",
        "username": "",
        "started_age": "",
        "parent_chain": [],
        "children": [],
        "related_paths": [],
        "open_files": [],
    }
    if fallback_cmdline:
        ctx["cmdline"] = _redact_cmdline(fallback_cmdline)[:500]
        ctx["related_paths"] = _extract_cmdline_paths(fallback_cmdline.split())

    if not pid or int(pid) <= 0:
        return ctx

    try:
        proc = psutil.Process(int(pid))
        with proc.oneshot():
            try:
                exe_path = proc.exe()
            except Exception:
                exe_path = ""
            try:
                argv = proc.cmdline()
                if argv:
                    raw_cmd = " ".join(argv)
                    ctx["cmdline"] = _redact_cmdline(raw_cmd)[:500]
                    ctx["related_paths"] = _extract_cmdline_paths(argv, exe_path=exe_path)
            except Exception:
                pass
            try:
                ctx["cwd"] = proc.cwd() or ""
            except Exception:
                pass
            try:
                ctx["username"] = proc.username() or ""
            except Exception:
                pass
            try:
                ct = proc.create_time()
                ctx["create_time"] = ct
                ctx["started_age"] = _format_age(ct)
            except Exception:
                pass
            try:
                kids = proc.children(recursive=False)
                ctx["children"] = [f"{k.name()} (PID {k.pid})" for k in kids[:6]]
            except Exception:
                pass
            try:
                notable: list[str] = []
                seen_f: set[str] = set()
                for f in proc.open_files()[:60]:
                    fp = getattr(f, "path", "") or ""
                    if not fp:
                        continue
                    norm = fp.replace("\\", "/").lower()
                    if any(
                        norm.startswith(p)
                        for p in ("c:/windows/system32/", "c:/windows/syswow64/", "c:/windows/fonts/", "/usr/lib/", "/lib/", "/system/library/")
                    ):
                        continue
                    ext = Path(fp).suffix.lower()
                    if ext in _NOISY_OPEN_FILE_EXTS:
                        continue
                    if norm not in seen_f:
                        seen_f.add(norm)
                        notable.append(fp)
                        if len(notable) >= 8:
                            break
                ctx["open_files"] = notable
            except Exception:
                pass

        # Walk parent ancestry chain up to 4 levels so the user sees exactly who launched it
        chain: list[dict[str, Any]] = []
        cur = proc
        visited: set[int] = {proc.pid}
        for _ in range(4):
            try:
                par = cur.parent()
                if not par or par.pid in visited or par.pid <= 0:
                    break
                visited.add(par.pid)
                try:
                    p_exe = par.exe()
                except Exception:
                    p_exe = ""
                try:
                    p_cmd = _redact_cmdline(" ".join(par.cmdline()))[:180]
                except Exception:
                    p_cmd = ""
                chain.append(
                    {
                        "pid": par.pid,
                        "name": par.name(),
                        "exe": p_exe,
                        "cmdline": p_cmd,
                    }
                )
                cur = par
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                break
        # Order root-most ancestor -> immediate parent
        ctx["parent_chain"] = list(reversed(chain))
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        pass

    return ctx


def is_trusted_os_or_vendor_binary(exe_path: str, process_name: str = "") -> bool:
    """Return True if the binary lives under a protected OS, antivirus, VPN, or major vendor path
    (excluding temp/staging paths and LOLBin shells) OR matches a known trusted service stem."""
    norm = (exe_path or "").strip().replace("\\", "/").lower()
    stem = _proc_stem(process_name or (Path(exe_path).name if exe_path else ""))

    # Never auto-trust temp/staging executables or raw LOLBin shells
    if norm and any(frag.replace("\\", "/") in norm for frag in SUSPICIOUS_PATH_FRAGMENTS):
        return False
    if stem in LOLBIN_SHELLS:
        return False

    if norm and any(norm.startswith(prefix) for prefix in TRUSTED_OS_AND_VENDOR_PATH_PREFIXES):
        return True
    if stem in HIGH_FANOUT_ALLOW_STEMS:
        return True
    return False


def compute_file_sha256(path_str: str, cache: dict[tuple[str, float, int], str]) -> str:
    if not path_str:
        return ""
    try:
        p = Path(path_str)
        st = p.stat()
        if st.st_size > 128 * 1024 * 1024:
            return ""
        key = (str(p), st.st_mtime, st.st_size)
        if key in cache:
            return cache[key]
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        digest = h.hexdigest()
        if len(cache) > 512:
            cache.clear()
        cache[key] = digest
        return digest
    except Exception:
        return ""


class ThreatDetector:
    """Continuous behavioral and heuristic threat evaluator."""

    def __init__(self, cfg: ServerManagerConfig, db: ServerManagerDB) -> None:
        self.cfg = cfg
        self.db = db
        self._hash_cache: dict[tuple[str, float, int], str] = {}
        self._baseline_listeners: set[tuple[str, int, str]] | None = None
        # Track active outbound internet keys to detect new connection arrivals (for beaconing)
        self._prev_outbound_keys: set[tuple[int, str, int]] = set()
        self._beacon_hits: dict[tuple[int, str, int], deque[float]] = {}
        # Track fan-out per PID in a rolling 60s window
        self._fanout_window: dict[int, deque[tuple[float, str, int]]] = {}
        self._ioc_ips: set[str] = set()
        self._ioc_updated_at: float | None = None
        self._load_cached_threat_intel()

    def _load_cached_threat_intel(self) -> None:
        if not self.cfg.threat_intel_path.exists():
            return
        try:
            data = json.loads(self.cfg.threat_intel_path.read_text(encoding="utf-8"))
            self._ioc_ips = set(data.get("malicious_ips") or [])
            self._ioc_updated_at = data.get("updated_at")
        except Exception:
            pass

    def refresh_threat_intel(self) -> dict[str, Any]:
        """Download public Abuse.ch Feodo Tracker C2 botnet IP blocklist into local state cache."""
        url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
        ips: set[str] = set()
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(url)
            resp.raise_for_status()
            for line in resp.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", line):
                    ips.add(line)

        now = time.time()
        self._ioc_ips = ips
        self._ioc_updated_at = now
        self.cfg.ensure_dirs()
        self.cfg.threat_intel_path.write_text(
            json.dumps({"source": url, "updated_at": now, "malicious_ips": sorted(ips)}, indent=2),
            encoding="utf-8",
        )
        self.db.add_event(
            "threat_intel_refreshed",
            f"Loaded {len(ips)} known C2 IP indicators from Abuse.ch Feodo Tracker.",
            severity="info",
        )
        return {"status": "ok", "source": url, "ip_count": len(ips), "updated_at": now}

    def get_intel_status(self) -> dict[str, Any]:
        return {
            "enabled": self.cfg.threat_intel_enabled,
            "cached_c2_ips": len(self._ioc_ips),
            "updated_at": self._ioc_updated_at,
            "detectors": [
                "c2_beacon",
                "reverse_shell_lolbin",
                "known_c2_ioc",
                "suspicious_binary_path",
                "unauthorized_listener",
                "exfil_or_scan_burst",
            ],
        }

    def evaluate(
        self,
        scan_result: dict[str, Any],
        traffic_result: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Evaluate live scan & traffic snapshots and return newly created or reopened threat alerts."""
        now = time.time()
        listeners = scan_result.get("listeners") or []
        connections = traffic_result.get("connections") or []
        candidates: list[dict[str, Any]] = []

        # ── 1. Baseline & Unauthorized / Exposure-Mismatch Listeners ──────────
        current_listener_sigs: set[tuple[str, int, str]] = set()
        for l in listeners:
            sig = (l.get("protocol", "TCP"), int(l.get("port", 0)), (l.get("exe_path") or l.get("process_name") or "").lower())
            current_listener_sigs.add(sig)

            # Flag registered servers that exceed their expected exposure (skip unrelated/ephemeral UDP sockets)
            is_ephemeral_udp = l.get("protocol") == "UDP" and int(l.get("port") or 0) >= 49152
            if l.get("exposure_mismatch") and not is_ephemeral_udp:
                candidates.append(
                    self._make_candidate(
                        category="exposure_mismatch",
                        severity="high" if l["exposure"] == "exposed_internet" else "medium",
                        title=f"Server '{l.get('server_name')}' exposed beyond policy ({l['exposure']})",
                        summary=(
                            f"Port {l['port']}/{l['protocol']} ({l.get('process_name')}) is reachable as "
                            f"'{l['exposure']}' — wider than its registered policy. Reasons: {'; '.join(l.get('exposure_reasons') or [])}"
                        ),
                        pid=l.get("pid"),
                        process_name=l.get("process_name", ""),
                        exe_path=l.get("exe_path", ""),
                        local_addr=l.get("bind_ip", ""),
                        local_port=l.get("port"),
                        exposure=l.get("exposure", ""),
                        evidence={"exposure_reasons": l.get("exposure_reasons", []), "cmdline": l.get("cmdline", "")},
                    )
                )

            # Flag suspicious temp-dir listeners immediately
            exe_low = (l.get("exe_path") or "").lower()
            if exe_low and any(frag in exe_low for frag in SUSPICIOUS_PATH_FRAGMENTS):
                candidates.append(
                    self._make_candidate(
                        category="suspicious_binary_path",
                        severity="critical" if l["exposure"] == "exposed_internet" else "high",
                        title=f"Temp-directory binary listening on port {l['port']} ({l.get('process_name')})",
                        summary=(
                            f"Process '{l.get('process_name')}' (PID {l.get('pid')}) running from a temporary/staging path "
                            f"({l.get('exe_path')}) opened listening port {l['port']}/{l['protocol']} ({l['exposure']})."
                        ),
                        pid=l.get("pid"),
                        process_name=l.get("process_name", ""),
                        exe_path=l.get("exe_path", ""),
                        local_addr=l.get("bind_ip", ""),
                        local_port=l.get("port"),
                        exposure=l.get("exposure", ""),
                        evidence={"cmdline": l.get("cmdline", ""), "exposure_reasons": l.get("exposure_reasons", [])},
                    )
                )

            # Flag classic malware / backdoor / unencrypted Docker listening ports
            lport = int(l.get("port", 0))
            if lport == 2375 and l["exposure"] != "local_only":
                candidates.append(
                    self._make_candidate(
                        category="known_c2_ioc",
                        severity="critical",
                        title=f"Unencrypted Docker daemon exposed on port 2375 ({l['exposure']})",
                        summary="Port 2375 exposes full root-equivalent Docker control without TLS.",
                        pid=l.get("pid"),
                        process_name=l.get("process_name", ""),
                        exe_path=l.get("exe_path", ""),
                        local_addr=l.get("bind_ip", ""),
                        local_port=lport,
                        exposure=l.get("exposure", ""),
                        evidence={"port_reason": "Unencrypted Docker API"},
                    )
                )
            elif lport in SUSPICIOUS_REMOTE_PORTS and not l.get("registered"):
                desc, sev = SUSPICIOUS_REMOTE_PORTS[lport]
                candidates.append(
                    self._make_candidate(
                        category="known_c2_ioc",
                        severity=sev,
                        title=f"Suspicious listening port {lport} ({desc})",
                        summary=f"Unregistered process '{l.get('process_name')}' (PID {l.get('pid')}) is listening on port {lport} ({desc}).",
                        pid=l.get("pid"),
                        process_name=l.get("process_name", ""),
                        exe_path=l.get("exe_path", ""),
                        local_addr=l.get("bind_ip", ""),
                        local_port=lport,
                        exposure=l.get("exposure", ""),
                        evidence={"port_note": desc, "cmdline": l.get("cmdline", "")},
                    )
                )

            # Surprise newly opened listener after baseline (ignore ephemeral UDP client ports, standard mDNS/SSDP discovery, and trusted OS/AV/VPN services)
            is_noisy_udp = l.get("protocol") == "UDP" and (lport >= 49152 or lport in (137, 138, 1900, 5353, 5355))
            is_trusted_listener = is_trusted_os_or_vendor_binary(l.get("exe_path", ""), l.get("process_name", ""))
            if (
                self._baseline_listeners is not None
                and sig not in self._baseline_listeners
                and not l.get("registered")
                and not is_noisy_udp
                and not is_trusted_listener
            ):
                if l["exposure"] == "exposed_internet" and self.cfg.alert_on_new_internet_listener:
                    candidates.append(
                        self._make_candidate(
                            category="unauthorized_listener",
                            severity="high",
                            title=f"New internet-exposed listener on port {lport} ({l.get('process_name')})",
                            summary=(
                                f"Unregistered process '{l.get('process_name')}' (PID {l.get('pid')}) just opened "
                                f"port {lport}/{l['protocol']} exposed to the internet."
                            ),
                            pid=l.get("pid"),
                            process_name=l.get("process_name", ""),
                            exe_path=l.get("exe_path", ""),
                            local_addr=l.get("bind_ip", ""),
                            local_port=lport,
                            exposure=l.get("exposure", ""),
                            evidence={"exposure_reasons": l.get("exposure_reasons", []), "cmdline": l.get("cmdline", "")},
                        )
                    )
                elif l["exposure"] == "intranet" and self.cfg.alert_on_new_intranet_listener:
                    candidates.append(
                        self._make_candidate(
                            category="unauthorized_listener",
                            severity="medium",
                            title=f"New intranet listener on port {lport} ({l.get('process_name')})",
                            summary=(
                                f"Unregistered process '{l.get('process_name')}' (PID {l.get('pid')}) opened "
                                f"port {lport}/{l['protocol']} accessible on the local network."
                            ),
                            pid=l.get("pid"),
                            process_name=l.get("process_name", ""),
                            exe_path=l.get("exe_path", ""),
                            local_addr=l.get("bind_ip", ""),
                            local_port=lport,
                            exposure=l.get("exposure", ""),
                            evidence={"exposure_reasons": l.get("exposure_reasons", []), "cmdline": l.get("cmdline", "")},
                        )
                    )

        if self._baseline_listeners is None:
            self._baseline_listeners = current_listener_sigs
        else:
            self._baseline_listeners.update(current_listener_sigs)

        # ── 2. Outbound Internet Connection Analysis ──────────────────────────
        current_outbound_keys: set[tuple[int, str, int]] = set()
        for c in connections:
            if c.get("scope") != "internet":
                continue
            pid = int(c.get("pid") or 0)
            pname = c.get("process_name", "")
            stem = _proc_stem(pname)
            exe = c.get("exe_path", "")
            rip = c.get("remote_ip", "")
            rport = int(c.get("remote_port") or 0)
            rhost = c.get("remote_hostname", "")

            out_key = (pid, rip, rport)
            current_outbound_keys.add(out_key)

            # 2a. Known Threat-Intel C2 IP hit
            if self.cfg.threat_intel_enabled and rip in self._ioc_ips:
                candidates.append(
                    self._make_candidate(
                        category="known_c2_ioc",
                        severity="critical",
                        title=f"Connection to known C2 IP {rip}:{rport} ({pname})",
                        summary=(
                            f"Process '{pname}' (PID {pid}) connected to {rip}:{rport}, which matches the cached "
                            "Abuse.ch Feodo Tracker botnet/C2 indicator list!"
                        ),
                        pid=pid,
                        process_name=pname,
                        exe_path=exe,
                        local_addr=c.get("local_ip", ""),
                        local_port=c.get("local_port"),
                        remote_addr=rip,
                        remote_port=rport,
                        exposure="internet_outbound",
                        evidence={"ioc_source": "Abuse.ch Feodo Tracker", "remote_hostname": rhost},
                    )
                )

            # 2b. Suspicious C2 / backdoor / crypto-miner remote port
            if rport in SUSPICIOUS_REMOTE_PORTS:
                desc, sev = SUSPICIOUS_REMOTE_PORTS[rport]
                candidates.append(
                    self._make_candidate(
                        category="known_c2_ioc",
                        severity=sev,
                        title=f"Suspicious outbound connection to {rip}:{rport} ({desc})",
                        summary=f"Process '{pname}' (PID {pid}) is communicating with external host {rhost or rip}:{rport} ({desc}).",
                        pid=pid,
                        process_name=pname,
                        exe_path=exe,
                        local_addr=c.get("local_ip", ""),
                        local_port=c.get("local_port"),
                        remote_addr=rip,
                        remote_port=rport,
                        exposure="internet_outbound",
                        evidence={"port_note": desc, "remote_hostname": rhost},
                    )
                )

            # 2c. Reverse shell / LOLBin holding external internet socket
            if stem in LOLBIN_SHELLS:
                parent_name = self._parent_name(pid)
                candidates.append(
                    self._make_candidate(
                        category="reverse_shell_lolbin",
                        severity="critical" if stem in ("nc", "ncat", "netcat", "socat", "mshta", "rundll32") else "high",
                        title=f"Shell / LOLBin '{pname}' talking to internet ({rip}:{rport})",
                        summary=(
                            f"Shell or living-off-the-land binary '{pname}' (PID {pid}, parent='{parent_name}') "
                            f"has an active internet socket to {rhost or rip}:{rport}. Possible reverse shell, C2, or unauthorized script."
                        ),
                        pid=pid,
                        process_name=pname,
                        exe_path=exe,
                        local_addr=c.get("local_ip", ""),
                        local_port=c.get("local_port"),
                        remote_addr=rip,
                        remote_port=rport,
                        exposure="internet_outbound",
                        evidence={"parent_process": parent_name, "remote_hostname": rhost, "socket_status": c.get("status")},
                    )
                )

            # 2d. Temp/staging binary talking to internet
            exe_low = exe.lower()
            if exe_low and any(frag in exe_low for frag in SUSPICIOUS_PATH_FRAGMENTS):
                candidates.append(
                    self._make_candidate(
                        category="suspicious_binary_path",
                        severity="high",
                        title=f"Temp-directory executable '{pname}' contacting {rip}:{rport}",
                        summary=(
                            f"Executable running from a temp/staging path ({exe}) established an external connection to {rhost or rip}:{rport}."
                        ),
                        pid=pid,
                        process_name=pname,
                        exe_path=exe,
                        local_addr=c.get("local_ip", ""),
                        local_port=c.get("local_port"),
                        remote_addr=rip,
                        remote_port=rport,
                        exposure="internet_outbound",
                        evidence={"remote_hostname": rhost},
                    )
                )

            # 2e. Record new outbound connection arrivals for C2 Beaconing cadence analysis
            # Skip pid <= 0 ("system"/unprivileged) and trusted OS/AV/VPN/runtime binaries (normal heartbeats)
            is_trusted_bin = is_trusted_os_or_vendor_binary(exe, pname)
            if pid > 0 and not is_trusted_bin and out_key not in self._prev_outbound_keys:
                hits = self._beacon_hits.setdefault(out_key, deque(maxlen=32))
                hits.append(now)
                # Keep hits within 30 minutes
                while hits and (now - hits[0]) > 1800:
                    hits.popleft()
                beacon_info = self._analyze_beaconing(hits)
                if beacon_info:
                    candidates.append(
                        self._make_candidate(
                            category="c2_beacon",
                            severity="high",
                            title=f"Periodic C2-like beacon detected: '{pname}' -> {rip}:{rport}",
                            summary=(
                                f"Process '{pname}' (PID {pid}) is reconnecting to {rhost or rip}:{rport} on a regular "
                                f"~{beacon_info['mean_interval_sec']}s cadence (jitter CV={beacon_info['cv']}, "
                                f"{beacon_info['samples']} callbacks). Regular low-jitter callbacks can indicate C2 beaconing or spyware."
                            ),
                            pid=pid,
                            process_name=pname,
                            exe_path=exe,
                            local_addr=c.get("local_ip", ""),
                            local_port=c.get("local_port"),
                            remote_addr=rip,
                            remote_port=rport,
                            exposure="internet_outbound",
                            evidence={**beacon_info, "remote_hostname": rhost},
                        )
                    )

            # 2f. Exfiltration / Scan fan-out burst tracking
            if pid > 0 and not is_trusted_bin:
                fw_q = self._fanout_window.setdefault(pid, deque(maxlen=150))
                fw_q.append((now, rip, rport))
                while fw_q and (now - fw_q[0][0]) > 60.0:
                    fw_q.popleft()
                distinct_ips = {x[1] for x in fw_q}
                distinct_ports = {x[2] for x in fw_q}
                if len(distinct_ips) >= 15 or len(distinct_ports) >= 25:
                    candidates.append(
                        self._make_candidate(
                            category="exfil_or_scan_burst",
                            severity="high",
                            title=f"High external fan-out burst from '{pname}' ({len(distinct_ips)} IPs / {len(distinct_ports)} ports)",
                            summary=(
                                f"Non-browser process '{pname}' (PID {pid}) contacted {len(distinct_ips)} distinct external IPs "
                                f"across {len(distinct_ports)} ports within 60 seconds — possible scanning, C2 spraying, or exfiltration."
                            ),
                            pid=pid,
                            process_name=pname,
                            exe_path=exe,
                            remote_addr=rip,
                            remote_port=rport,
                            exposure="internet_outbound",
                            evidence={
                                "distinct_external_ips_60s": len(distinct_ips),
                                "distinct_external_ports_60s": len(distinct_ports),
                                "sample_ips": sorted(distinct_ips)[:10],
                            },
                        )
                    )

        self._prev_outbound_keys = current_outbound_keys
        # Prune stale beacon/fanout keys occasionally
        if len(self._beacon_hits) > 512:
            self._beacon_hits = {k: v for k, v in self._beacon_hits.items() if v and (now - v[-1]) < 1800}

        # ── 3. Filter through Allowlist & Persist New Alerts ──────────────────
        newly_triggered: list[dict[str, Any]] = []
        for cand in candidates:
            if self.db.is_allowlisted(
                category=cand["category"],
                exe_path=cand["exe_path"],
                exe_sha256=cand["exe_sha256"],
                process_name=cand["process_name"],
                remote_addr=cand["remote_addr"],
                local_port=cand["local_port"],
            ):
                continue
            alert, is_new = self.db.create_or_bump_alert(cand)
            if is_new:
                newly_triggered.append(alert)
                self.db.add_event(
                    "threat_detected",
                    f"[{alert['severity'].upper()}] {alert['title']}",
                    severity="error" if alert["severity"] in ("high", "critical") else "warn",
                    payload={"alert_id": alert["alert_id"], "category": alert["category"], "pid": alert.get("pid")},
                )

        return newly_triggered

    def _make_candidate(
        self,
        *,
        category: str,
        severity: str,
        title: str,
        summary: str,
        pid: int | None = None,
        process_name: str = "",
        exe_path: str = "",
        local_addr: str = "",
        local_port: int | None = None,
        remote_addr: str = "",
        remote_port: int | None = None,
        exposure: str = "",
        evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        sha = compute_file_sha256(exe_path, self._hash_cache) if exe_path else ""
        ev = dict(evidence or {})
        if "process_context" not in ev and (pid or ev.get("cmdline")):
            ev["process_context"] = collect_process_context(pid, fallback_cmdline=str(ev.get("cmdline") or ""))
        # Coalesce per (category, executable/process) so a noisy process raises severity on ONE alert
        # instead of spawning hundreds of duplicate alerts across different CDN IPs or ephemeral ports.
        proc_key = (exe_path.lower() or process_name.lower() or str(pid or "")).strip()
        if category in ("unauthorized_listener", "exposure_mismatch"):
            fp_src = f"{category}|{proc_key}|{local_port or ''}"
        else:
            fp_src = f"{category}|{proc_key}"
        fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:20]
        return {
            "fingerprint": fp,
            "category": category,
            "severity": severity,
            "title": title,
            "summary": summary,
            "pid": pid,
            "process_name": process_name,
            "exe_path": exe_path,
            "exe_sha256": sha,
            "local_addr": local_addr,
            "local_port": local_port,
            "remote_addr": remote_addr,
            "remote_port": remote_port,
            "exposure": exposure,
            "evidence": ev,
        }

    def _analyze_beaconing(self, timestamps: deque[float]) -> dict[str, Any] | None:
        min_samples = max(4, int(self.cfg.beacon_min_samples))
        if len(timestamps) < min_samples:
            return None
        intervals = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
        # Filter out bursts faster than 2 seconds (normal page asset loads)
        intervals = [dt for dt in intervals if dt >= 2.0]
        if len(intervals) < (min_samples - 1):
            return None
        mean_dt = statistics.mean(intervals)
        if mean_dt < 4.0:
            return None
        stdev_dt = statistics.pstdev(intervals)
        cv = stdev_dt / mean_dt if mean_dt > 0 else 1.0
        if math.isfinite(cv) and cv <= float(self.cfg.beacon_max_cv):
            return {
                "samples": len(timestamps),
                "mean_interval_sec": round(mean_dt, 2),
                "stdev_sec": round(stdev_dt, 2),
                "cv": round(cv, 4),
            }
        return None

    @staticmethod
    def _parent_name(pid: int) -> str:
        try:
            parent = psutil.Process(pid).parent()
            return parent.name() if parent else ""
        except Exception:
            return ""
