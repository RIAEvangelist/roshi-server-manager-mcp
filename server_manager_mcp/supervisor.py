"""Registered server lifecycle supervisor: registration, port allocation, start, stop, restart, logs & health."""

from __future__ import annotations

import os
import shlex
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import psutil

from .avatars import auto_match_avatar, resolve_avatar_url
from .config import ServerManagerConfig
from .db import ServerManagerDB
from .hostnames import CANONICAL_ROSHI_SIBLINGS, localhost_alias_for, normalize_local_hostname
from .platform_net import get_lan_ipv4_addresses
from .tls import build_client_ssl_context

_SENSITIVE_KEYS = frozenset(
    {
        "token",
        "daemon_token",
        "raw_token",
        "bearer_token",
        "access_token",
        "refresh_token",
        "secret",
        "api_key",
        "password",
        "authorization",
    }
)


def _sanitize_remote_payload(obj: Any) -> Any:
    """Recursively strip any secret/token fields from a sibling MCP response before returning it."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _SENSITIVE_KEYS or (kl.endswith("_token") and kl != "rotate_token"):
                continue
            cleaned[k] = _sanitize_remote_payload(v)
        return cleaned
    if isinstance(obj, list):
        return [_sanitize_remote_payload(x) for x in obj]
    return obj


def _build_intranet_urls(hostname: str, port: int | None, lan_ips: list[str]) -> list[str]:
    urls: list[str] = []
    if hostname:
        urls.append(f"https://{hostname}/")
    for ip in lan_ips:
        if port:
            urls.append(f"http://{ip}:{int(port)}/")
        else:
            urls.append(f"https://{ip}/")
    return urls


class ServerSupervisor:
    """Manages registered local servers, port reservations, child processes, logs, and health probes."""

    def __init__(self, cfg: ServerManagerConfig, db: ServerManagerDB) -> None:
        self.cfg = cfg
        self.db = db
        self._lock = threading.RLock()
        self._procs: dict[str, subprocess.Popen[Any]] = {}
        self._log_handles: dict[str, Any] = {}

    def _enrich_server(
        self,
        srv: dict[str, Any],
        live_listeners: list[dict[str, Any]] | None = None,
        lan_ips: list[str] | None = None,
    ) -> dict[str, Any]:
        item = dict(srv)
        item["avatar_url"] = resolve_avatar_url(item.get("avatar_kind", "preset"), item.get("avatar_value", "zen-lantern"))
        hn = normalize_local_hostname(item.get("local_hostname"), item.get("name", ""))
        item["local_hostname"] = hn
        item["localhost_alias"] = localhost_alias_for(hn) if hn else ""
        if item.get("port") and hn:
            item["hostname_url"] = f"https://{hn}/"
            item["proxy_url"] = f"https://{hn}/"
            item["zero_config_url"] = f"https://{item['localhost_alias']}/"
        else:
            item["hostname_url"] = ""
            item["proxy_url"] = ""
            item["zero_config_url"] = ""
        resolved_lan_ips = lan_ips if lan_ips is not None else get_lan_ipv4_addresses()
        item["primary_lan_ip"] = resolved_lan_ips[0] if resolved_lan_ips else None
        if item.get("expected_exposure") in ("intranet", "exposed_internet"):
            item["intranet_urls"] = _build_intranet_urls(hn, item.get("port"), resolved_lan_ips)
            item["auth_required"] = True
        else:
            item["intranet_urls"] = []
            item["auth_required"] = False

        # Determine live running state
        pid = item.get("pid")
        is_alive = False
        if pid and psutil.pid_exists(int(pid)):
            try:
                p = psutil.Process(int(pid))
                is_alive = p.is_running() and p.status() != psutil.STATUS_ZOMBIE
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                is_alive = False

        matched_listeners: list[dict[str, Any]] = []
        if live_listeners is not None:
            ports = set()
            if item.get("port"):
                ports.add(int(item["port"]))
            for ep in item.get("extra_ports") or []:
                try:
                    ports.add(int(ep))
                except (TypeError, ValueError):
                    pass
            for l in live_listeners:
                if (pid and l.get("pid") == pid) or (l.get("port") in ports):
                    matched_listeners.append(l)

        if is_alive:
            item["status"] = "running"
        elif matched_listeners:
            item["status"] = "running_external"
            item["live_pid"] = matched_listeners[0].get("pid")
        else:
            if item.get("status") == "running":
                item["status"] = "stopped"

        exposures = [l.get("exposure", "local_only") for l in matched_listeners]
        if "exposed_internet" in exposures:
            item["live_exposure"] = "exposed_internet"
        elif "intranet" in exposures:
            item["live_exposure"] = "intranet"
        elif "local_only" in exposures:
            item["live_exposure"] = "local_only"
        else:
            item["live_exposure"] = "offline"

        item["live_listeners"] = matched_listeners
        return item

    def list_servers(self, live_listeners: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        lan_ips = get_lan_ipv4_addresses()
        return [self._enrich_server(s, live_listeners, lan_ips=lan_ips) for s in self.db.list_servers()]

    def get_server(self, server_id: str, live_listeners: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
        srv = self.db.get_server(server_id)
        return self._enrich_server(srv, live_listeners) if srv else None

    def set_server_exposure(
        self,
        server_id: str,
        exposure: str = "local_only",
        *,
        require_auth: bool = True,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Toggle a server between 'local_only' and 'intranet', persisting to DB and syncing sibling /api/v1/hosting."""
        raw_exp = (exposure or "").strip().lower()
        if raw_exp in ("local", "local_only", "loopback"):
            target_exposure = "local_only"
        elif raw_exp in ("intranet", "lan"):
            target_exposure = "intranet"
        else:
            raise ValueError("Invalid exposure mode. Expected 'local_only' or 'intranet'.")

        with self._lock:
            srv = self.db.get_server(server_id, include_env_values=True)
            auto_created = False
            if not srv:
                # Allow controlling any of the canonical sibling Roshi MCPs even before manual registration
                sibling = next(
                    (
                        s
                        for s in CANONICAL_ROSHI_SIBLINGS
                        if s[0] == server_id or s[2].lower() == server_id.strip().lower()
                    ),
                    None,
                )
                if not sibling:
                    raise KeyError(f"Server '{server_id}' not found.")
                sid, sname, shost, sport = sibling
                preview_srv: dict[str, Any] = {
                    "server_id": sid,
                    "name": sname,
                    "blurb": f"Canonical Roshi ecosystem service ({shost})",
                    "category": "mcp",
                    "port": sport,
                    "local_hostname": shost,
                    "bind_host": "127.0.0.1",
                    "expected_exposure": "local_only",
                    "managed": False,
                    "status": "stopped",
                }
                if dry_run:
                    srv = preview_srv
                else:
                    srv = self.register_server({**preview_srv, "allow_port_conflict": True})
                    auto_created = True

            actual_id = srv["server_id"]
            previous_exposure = srv.get("expected_exposure") or "local_only"
            new_bind_host = "0.0.0.0" if target_exposure == "intranet" else "127.0.0.1"
            hostname = normalize_local_hostname(srv.get("local_hostname"), srv.get("name", ""))
            port = srv.get("port")
            canonical_url = f"https://{hostname}/" if hostname else ""
            lan_ips = get_lan_ipv4_addresses()
            primary_lan_ip = lan_ips[0] if lan_ips else None
            intranet_urls = _build_intranet_urls(hostname, port, lan_ips) if target_exposure == "intranet" else []
            auth_required = bool(require_auth) if target_exposure == "intranet" else False

            if target_exposure == "intranet":
                lan_hint = intranet_urls[0] if intranet_urls else (canonical_url or f"http://{primary_lan_ip or '<lan-ip>'}:{port or 80}/")
                ip_hint = f"http://{primary_lan_ip}:{int(port)}/" if (primary_lan_ip and port) else (f"https://{primary_lan_ip}/" if primary_lan_ip else "")
                connect_instructions = (
                    f"Intranet (LAN) access enabled for '{srv['name']}'. "
                    f"From another device on the same private LAN, connect via {lan_hint}"
                    + (f" (or {ip_hint})" if ip_hint and ip_hint != lan_hint else "")
                    + ". "
                    + (
                        "Send 'Authorization: Bearer <token>' (stored in the service's local config with 0600 permissions). "
                        if auth_required
                        else ""
                    )
                    + "For trusted HTTPS on LAN devices, install the Roshi Local Root CA from https://roshi.servers.local/api/v1/tls/ca.crt."
                )
            else:
                connect_instructions = (
                    f"Local Only mode active for '{srv['name']}'. "
                    f"Accessible only from this computer at {canonical_url or 'loopback'}. "
                    "Requests from other LAN devices are blocked with HTTP 403."
                )

            if dry_run:
                return {
                    "status": "dry_run",
                    "server_id": actual_id,
                    "name": srv["name"],
                    "exposure": target_exposure,
                    "previous_exposure": previous_exposure,
                    "bind_host": new_bind_host,
                    "local_hostname": hostname,
                    "port": port,
                    "canonical_url": canonical_url,
                    "lan_ips": lan_ips,
                    "primary_lan_ip": primary_lan_ip,
                    "intranet_urls": intranet_urls,
                    "auth_required": auth_required,
                    "restart_required": False,
                    "remote_sync_result": {
                        "synced": False,
                        "status": "dry_run",
                        "would_post": f"https://{hostname}/api/v1/hosting" if hostname else "",
                        "payload": {"mode": target_exposure, "require_auth": bool(require_auth)},
                    },
                    "connect_instructions": connect_instructions,
                }

            updated = self.db.upsert_server(
                {
                    "server_id": actual_id,
                    "expected_exposure": target_exposure,
                    "bind_host": new_bind_host,
                }
            )
            self.db.add_event(
                "server_exposure_changed",
                f"Changed exposure for '{srv['name']}' from {previous_exposure} to {target_exposure} (bind_host={new_bind_host})",
                severity="warn" if target_exposure == "intranet" else "info",
                payload={
                    "server_id": actual_id,
                    "previous_exposure": previous_exposure,
                    "exposure": target_exposure,
                    "bind_host": new_bind_host,
                    "require_auth": auth_required,
                },
            )

        # Attempt to push POST /api/v1/hosting to the sibling service (outside DB lock)
        remote_sync_result = self._push_remote_hosting_mode(
            hostname=hostname,
            port=port,
            mode=target_exposure,
            require_auth=bool(require_auth),
            managed=bool(srv.get("managed")),
            is_running=bool(srv.get("status") == "running" or (srv.get("pid") and psutil.pid_exists(int(srv["pid"])))),
        )
        restart_required = bool(remote_sync_result.get("restart_required", False))
        enriched = self._enrich_server(updated, lan_ips=lan_ips)
        return {
            "status": "ok",
            "server_id": actual_id,
            "name": enriched["name"],
            "auto_registered": auto_created,
            "exposure": target_exposure,
            "previous_exposure": previous_exposure,
            "bind_host": new_bind_host,
            "local_hostname": hostname,
            "port": port,
            "canonical_url": canonical_url,
            "lan_ips": lan_ips,
            "primary_lan_ip": primary_lan_ip,
            "intranet_urls": intranet_urls,
            "auth_required": auth_required,
            "restart_required": restart_required,
            "remote_sync_result": remote_sync_result,
            "connect_instructions": connect_instructions,
            "server": enriched,
        }

    def _push_remote_hosting_mode(
        self,
        *,
        hostname: str,
        port: int | None,
        mode: str,
        require_auth: bool,
        managed: bool,
        is_running: bool,
    ) -> dict[str, Any]:
        """Push POST /api/v1/hosting via canonical HTTPS hostname with silent loopback fallback."""
        candidates: list[tuple[str, str]] = []
        if hostname:
            candidates.append(("https_hostname", f"https://{hostname}/api/v1/hosting"))
        if port:
            candidates.append(("loopback_fallback", f"http://127.0.0.1:{int(port)}/api/v1/hosting"))

        if not candidates:
            return {
                "synced": False,
                "status": "no_endpoint",
                "restart_required": bool(managed and is_running),
                "detail": "Server has no hostname or port configured for /api/v1/hosting sync.",
            }

        payload = {"mode": mode, "require_auth": bool(require_auth)}
        verify = build_client_ssl_context(self.cfg)
        last_error = ""
        for via, url in candidates:
            try:
                with httpx.Client(timeout=3.5, trust_env=False, verify=verify) as client:
                    resp = client.post(url, json=payload)
                if 200 <= resp.status_code < 300:
                    try:
                        parsed = _sanitize_remote_payload(resp.json())
                    except Exception:
                        parsed = {}
                    return {
                        "synced": True,
                        "status": "synced",
                        "via": via,
                        "status_code": resp.status_code,
                        "restart_required": False,
                        "response": parsed,
                    }
                if resp.status_code in (404, 405, 501):
                    return {
                        "synced": False,
                        "status": "endpoint_not_supported",
                        "via": via,
                        "status_code": resp.status_code,
                        "restart_required": bool(managed and is_running),
                        "detail": (
                            "Target server does not expose /api/v1/hosting; DB exposure policy updated."
                            + (" Restart managed server to apply new bind_host." if (managed and is_running) else "")
                        ),
                    }
                last_error = f"HTTP {resp.status_code}"
            except Exception as exc:
                last_error = str(exc)
                continue

        return {
            "synced": False,
            "status": "unreachable",
            "restart_required": bool(managed and is_running),
            "detail": (
                f"Could not reach /api/v1/hosting ({last_error or 'offline'}); DB exposure policy updated."
                + (" Restart managed server to apply new bind_host." if (managed and is_running) else "")
            ),
        }

    def is_port_free(self, port: int, host: str = "127.0.0.1") -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host if host not in ("*", "::") else "0.0.0.0", int(port)))
            return True
        except OSError:
            return False
        finally:
            s.close()

    def allocate_free_port(self, start_port: int = 8100, end_port: int = 8999, host: str = "127.0.0.1") -> int:
        reserved: set[int] = {self.cfg.daemon_port}
        for s in self.db.list_servers():
            if s.get("port"):
                reserved.add(int(s["port"]))
            for ep in s.get("extra_ports") or []:
                try:
                    reserved.add(int(ep))
                except (TypeError, ValueError):
                    pass
        for port in range(int(start_port), int(end_port) + 1):
            if port in reserved:
                continue
            if self.is_port_free(port, host=host):
                return port
        raise RuntimeError(f"No free port available in range {start_port}-{end_port}.")

    def register_server(self, payload: dict[str, Any]) -> dict[str, Any]:
        data = dict(payload)
        name = (data.get("name") or "").strip()
        if not name:
            raise ValueError("Server 'name' is required.")

        port = data.get("port")
        if port is not None and str(port).strip() != "":
            port = int(port)
            if not (1 <= port <= 65535):
                raise ValueError("Port must be between 1 and 65535.")
            data["port"] = port
            conflicts = self.db.find_port_conflicts(port, exclude_server_id=data.get("server_id"))
            if conflicts and not data.get("allow_port_conflict"):
                names = ", ".join(c["name"] for c in conflicts)
                raise ValueError(f"Port {port} is already registered to: {names}. Choose another port or pass allow_port_conflict=True.")
        else:
            data["port"] = None

        # Auto-match avatar & category if not explicitly provided
        preset_id, guessed_cat = auto_match_avatar(
            name=name,
            command=str(data.get("command") or ""),
            port=data["port"],
        )
        if not data.get("avatar_value"):
            data["avatar_kind"] = data.get("avatar_kind") or "preset"
            data["avatar_value"] = preset_id
        if not data.get("category"):
            data["category"] = guessed_cat

        # Normalize args if passed as string
        if isinstance(data.get("args"), str):
            raw_args = data["args"].strip()
            data["args"] = shlex.split(raw_args, posix=(sys.platform != "win32")) if raw_args else []

        # Normalize tags
        if isinstance(data.get("tags"), str):
            data["tags"] = [t.strip() for t in data["tags"].split(",") if t.strip()]

        # Normalize extra_ports
        if isinstance(data.get("extra_ports"), str):
            data["extra_ports"] = [int(p.strip()) for p in data["extra_ports"].split(",") if p.strip().isdigit()]

        # Normalize canonical local hostname (e.g. roshi.speech.local)
        data["local_hostname"] = normalize_local_hostname(
            data.get("local_hostname"),
            fallback_name=data.get("server_id") or name,
        )

        # Derive expected exposure from bind_host if omitted
        if not data.get("expected_exposure"):
            bh = (data.get("bind_host") or "127.0.0.1").strip()
            data["expected_exposure"] = "local_only" if bh in ("127.0.0.1", "localhost", "::1") else "intranet"

        saved = self.db.upsert_server(data)
        self.db.add_event(
            "server_registered",
            f"Registered server '{saved['name']}'" + (f" on port {saved['port']}" if saved.get("port") else ""),
            severity="info",
            payload={"server_id": saved["server_id"], "port": saved.get("port")},
        )
        return self._enrich_server(saved)

    def unregister_server(self, server_id: str, stop_if_running: bool = True) -> dict[str, Any]:
        srv = self.db.get_server(server_id)
        if not srv:
            raise KeyError(f"Server '{server_id}' not found.")
        if stop_if_running and srv.get("pid"):
            try:
                self.stop_server(server_id)
            except Exception:
                pass
        deleted = self.db.delete_server(server_id)
        if deleted:
            self.db.add_event("server_unregistered", f"Unregistered server '{srv['name']}'", payload={"server_id": server_id})
        return {"status": "deleted" if deleted else "not_found", "server_id": server_id, "name": srv["name"]}

    def start_server(self, server_id: str) -> dict[str, Any]:
        with self._lock:
            srv = self.db.get_server(server_id, include_env_values=True)
            if not srv:
                raise KeyError(f"Server '{server_id}' not found.")
            if not srv.get("command"):
                raise ValueError(
                    f"Server '{srv['name']}' has no launch command configured (it is registered as an observed/external service)."
                )

            existing_pid = srv.get("pid")
            if existing_pid and psutil.pid_exists(int(existing_pid)):
                try:
                    p = psutil.Process(int(existing_pid))
                    if p.is_running() and p.status() != psutil.STATUS_ZOMBIE:
                        return {
                            "status": "already_running",
                            "server": self._enrich_server(srv),
                            "pid": int(existing_pid),
                        }
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

            if srv.get("port") and not self.is_port_free(int(srv["port"]), host=srv.get("bind_host") or "127.0.0.1"):
                raise RuntimeError(
                    f"Port {srv['port']} is already in use on {srv.get('bind_host') or '127.0.0.1'}. Stop the occupying process or change the port."
                )

            cmd_parts = [srv["command"], *(srv.get("args") or [])]
            # If user put a full command string with spaces in command and empty args, split cleanly
            if not srv.get("args") and " " in srv["command"] and not Path(srv["command"]).exists():
                cmd_parts = shlex.split(srv["command"], posix=(sys.platform != "win32"))

            cwd = srv.get("cwd") or None
            if cwd and not Path(cwd).exists():
                raise ValueError(f"Working directory does not exist: {cwd}")

            env = dict(os.environ)
            if isinstance(srv.get("env"), dict):
                for k, v in srv["env"].items():
                    ks = str(k)
                    vs = str(v)
                    if ks.upper() == "PYTHONPATH" and env.get("PYTHONPATH"):
                        if vs not in env["PYTHONPATH"]:
                            env["PYTHONPATH"] = vs + os.pathsep + env["PYTHONPATH"]
                    elif ks.upper() == "PATH":
                        if vs and vs.lower() not in env.get("PATH", "").lower():
                            env["PATH"] = vs + os.pathsep + env.get("PATH", "")
                    else:
                        env[ks] = vs

            # Automatically upgrade any Roshi MCP venv python command to its branded launcher
            # (eliminating duplicate 0.6 MB venvlauncher.exe shims and giving every daemon its own name & icon!)
            if cmd_parts and (server_id.startswith("roshi-") or "roshi" in (srv.get("name") or "").lower()):
                try:
                    cmd0 = Path(cmd_parts[0])
                    if cmd0.name.lower() in ("python.exe", "pythonw.exe", "python", "python3"):
                        venv_cand = cmd0.resolve().parent.parent
                        if (venv_cand / "pyvenv.cfg").exists():
                            from .process_identity import ensure_branded_launcher

                            logo_cand = None
                            for base_cand in (
                                Path(cwd) if cwd else None,
                                Path.home() / ".gemini" / "config" / "plugins" / server_id,
                            ):
                                if base_cand and (base_cand / "assets" / "logo.png").exists():
                                    logo_cand = base_cand / "assets" / "logo.png"
                                    break
                            branded_exe, extra_env = ensure_branded_launcher(
                                plugin_id=server_id,
                                display_name=srv.get("name") or server_id,
                                venv_dir=venv_cand,
                                logo_png_path=logo_cand,
                            )
                            if branded_exe.exists():
                                cmd_parts[0] = str(branded_exe)
                                for ek, ev in extra_env.items():
                                    if ek.upper() == "PATH":
                                        if ev and ev.lower() not in env.get("PATH", "").lower():
                                            env["PATH"] = ev
                                    else:
                                        env[ek] = ev
                except Exception:
                    pass

            # Ensure branded Windows venv EXEs can always locate python3XX.dll via ROSHI_PYTHON_HOME or pyvenv.cfg
            if sys.platform == "win32":
                py_home = env.get("ROSHI_PYTHON_HOME", "").strip()
                if not py_home and cmd_parts:
                    try:
                        from .process_identity import _parse_pyvenv_home

                        cand_home = _parse_pyvenv_home(Path(cmd_parts[0]).resolve().parent.parent)
                        if cand_home:
                            py_home = str(cand_home)
                    except Exception:
                        pass
                if py_home and py_home.lower() not in env.get("PATH", "").lower():
                    env["PATH"] = py_home + os.pathsep + env.get("PATH", "")
            if srv.get("port"):
                env.setdefault("PORT", str(srv["port"]))

            self.cfg.logs_dir.mkdir(parents=True, exist_ok=True)
            log_path = self.cfg.logs_dir / f"server-{server_id}.log"
            log_fh = open(log_path, "ab")
            log_fh.write(f"\n--- [Roshi Server Manager] Starting {srv['name']} at {time.strftime('%Y-%m-%d %H:%M:%S')} ---\n".encode("utf-8"))
            log_fh.flush()

            popen_kwargs: dict[str, Any] = {
                "cwd": cwd,
                "env": env,
                "stdout": log_fh,
                "stderr": subprocess.STDOUT,
            }
            if sys.platform == "win32":
                popen_kwargs["creationflags"] = (
                    getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                    | getattr(subprocess, "CREATE_NO_WINDOW", 0)
                )
            else:
                popen_kwargs["start_new_session"] = True

            try:
                proc = subprocess.Popen(cmd_parts, **popen_kwargs)
            except Exception:
                log_fh.close()
                raise

            self._procs[server_id] = proc
            self._log_handles[server_id] = log_fh
            updated = self.db.update_server_runtime(
                server_id,
                status="running",
                pid=proc.pid,
                last_started_at=time.time(),
                log_path=str(log_path),
            )
            self.db.add_event(
                "server_started",
                f"Started server '{srv['name']}' (PID {proc.pid})",
                severity="info",
                payload={"server_id": server_id, "pid": proc.pid, "port": srv.get("port")},
            )
            return {
                "status": "started",
                "pid": proc.pid,
                "log_path": str(log_path),
                "server": self._enrich_server(updated or srv),
            }

    def stop_server(self, server_id: str, force: bool = False) -> dict[str, Any]:
        with self._lock:
            srv = self.db.get_server(server_id)
            if not srv:
                raise KeyError(f"Server '{server_id}' not found.")

            pid = srv.get("pid")
            stopped_pid = None
            if pid and psutil.pid_exists(int(pid)):
                stopped_pid = int(pid)
                self._terminate_tree(stopped_pid, force=force)

            self._procs.pop(server_id, None)
            fh = self._log_handles.pop(server_id, None)
            if fh:
                try:
                    fh.close()
                except Exception:
                    pass

            updated = self.db.update_server_runtime(
                server_id,
                status="stopped",
                clear_pid=True,
                last_stopped_at=time.time(),
            )
            self.db.add_event(
                "server_stopped",
                f"Stopped server '{srv['name']}'" + (f" (PID {stopped_pid})" if stopped_pid else ""),
                severity="info",
                payload={"server_id": server_id, "pid": stopped_pid},
            )
            return {
                "status": "stopped",
                "stopped_pid": stopped_pid,
                "server": self._enrich_server(updated or srv),
            }

    def restart_server(self, server_id: str) -> dict[str, Any]:
        self.stop_server(server_id)
        time.sleep(0.3)
        return self.start_server(server_id)

    def read_server_logs(self, server_id: str, tail_lines: int = 120) -> dict[str, Any]:
        srv = self.db.get_server(server_id)
        if not srv:
            raise KeyError(f"Server '{server_id}' not found.")
        lp = Path(srv.get("log_path") or (self.cfg.logs_dir / f"server-{server_id}.log"))
        if not lp.exists():
            return {"server_id": server_id, "log_path": str(lp), "lines": []}
        text = lp.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()[-max(1, int(tail_lines)) :]
        return {"server_id": server_id, "log_path": str(lp), "lines": lines}

    def check_health(self, server_id: str) -> dict[str, Any]:
        srv = self.db.get_server(server_id)
        if not srv:
            raise KeyError(f"Server '{server_id}' not found.")
        health_url = (srv.get("health_url") or "").strip()
        if health_url:
            try:
                t0 = time.time()
                is_local = any(h in health_url for h in ("127.0.0.1", "localhost", "[::1]", ".local"))
                verify = build_client_ssl_context(self.cfg) if is_local else True
                with httpx.Client(timeout=3.0, trust_env=not is_local, verify=verify) as client:
                    r = client.get(health_url)
                return {
                    "server_id": server_id,
                    "healthy": 200 <= r.status_code < 400,
                    "mode": "http",
                    "url": health_url,
                    "status_code": r.status_code,
                    "latency_ms": round((time.time() - t0) * 1000.0, 1),
                }
            except Exception as exc:
                return {"server_id": server_id, "healthy": False, "mode": "http", "url": health_url, "error": str(exc)}

        if srv.get("port"):
            host = srv.get("bind_host") or "127.0.0.1"
            probe_host = "127.0.0.1" if host in ("0.0.0.0", "::", "*") else host
            t0 = time.time()
            try:
                with socket.create_connection((probe_host, int(srv["port"])), timeout=1.5):
                    return {
                        "server_id": server_id,
                        "healthy": True,
                        "mode": "tcp",
                        "target": f"{probe_host}:{srv['port']}",
                        "latency_ms": round((time.time() - t0) * 1000.0, 1),
                    }
            except OSError as exc:
                return {"server_id": server_id, "healthy": False, "mode": "tcp", "target": f"{probe_host}:{srv['port']}", "error": str(exc)}

        pid = srv.get("pid")
        alive = bool(pid and psutil.pid_exists(int(pid)))
        return {"server_id": server_id, "healthy": alive, "mode": "pid", "pid": pid}

    def tick_managed_servers(self) -> None:
        """Check managed server health & auto-restart crashed servers if enabled."""
        with self._lock:
            for srv in self.db.list_servers():
                if not srv.get("managed"):
                    continue
                if srv.get("status") != "running":
                    continue
                pid = srv.get("pid")
                alive = False
                if pid and psutil.pid_exists(int(pid)):
                    try:
                        p = psutil.Process(int(pid))
                        alive = p.is_running() and p.status() != psutil.STATUS_ZOMBIE
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        alive = False
                if not alive:
                    proc = self._procs.pop(srv["server_id"], None)
                    exit_code = proc.poll() if proc else None
                    fh = self._log_handles.pop(srv["server_id"], None)
                    if fh:
                        try:
                            fh.close()
                        except Exception:
                            pass
                    self.db.update_server_runtime(
                        srv["server_id"],
                        status="crashed" if srv.get("auto_restart") else "stopped",
                        clear_pid=True,
                        last_stopped_at=time.time(),
                        last_exit_code=exit_code,
                    )
                    self.db.add_event(
                        "server_exited",
                        f"Managed server '{srv['name']}' exited (code={exit_code})",
                        severity="warn",
                        payload={"server_id": srv["server_id"], "exit_code": exit_code},
                    )
                    if srv.get("auto_restart"):
                        try:
                            self.start_server(srv["server_id"])
                        except Exception as exc:
                            self.db.add_event(
                                "server_restart_failed",
                                f"Auto-restart failed for '{srv['name']}': {exc}",
                                severity="error",
                            )

    def auto_start_configured_servers(self) -> None:
        for srv in self.db.list_servers():
            if not (srv.get("auto_start") and srv.get("command")):
                continue
            pid = srv.get("pid")
            alive = False
            if pid:
                try:
                    p = psutil.Process(int(pid))
                    alive = p.is_running() and p.status() != psutil.STATUS_ZOMBIE
                except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
                    alive = False
            if alive and srv.get("status") == "running":
                continue
            # Also check if another instance is already listening on its port (e.g. running_external)
            if srv.get("port"):
                import socket
                try:
                    with socket.create_connection(("127.0.0.1", int(srv["port"])), timeout=0.15):
                        continue
                except OSError:
                    pass
            try:
                if srv.get("status") == "running" and not alive:
                    self.db.update_server_runtime(srv["server_id"], status="stopped", pid=None)
                self.start_server(srv["server_id"])
            except Exception as exc:
                self.db.add_event(
                    "server_autostart_failed",
                    f"Auto-start failed for '{srv['name']}': {exc}",
                    severity="warn",
                )

    @staticmethod
    def _terminate_tree(pid: int, force: bool = False) -> None:
        try:
            parent = psutil.Process(pid)
            children = parent.children(recursive=True)
            targets = [*children, parent]
            for p in targets:
                try:
                    if force:
                        p.kill()
                    else:
                        p.terminate()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            _, alive = psutil.wait_procs(targets, timeout=3.0)
            for p in alive:
                try:
                    p.kill()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
