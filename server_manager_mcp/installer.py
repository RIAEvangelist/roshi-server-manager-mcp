"""Unified cross-platform install setup for Roshi's Server Manager MCP.

Runs automatically as part of MCP installation (`bootstrap_mcp.py`, `setup.ps1`, `setup.sh`,
or `roshi-servers setup`) to:
  1. Generate the Shared Roshi Local Root CA & multi-SAN leaf cert covering all `roshi.<service>.local`
     and `roshi.<service>.localhost` domains.
  2. Trust the Shared Roshi Local Root CA in the OS trust store (Windows / macOS / Linux).
  3. Sync canonical `roshi.<service>.local` hostnames into the OS hosts file (using a single OS
     elevation prompt when needed on an interactive desktop, with graceful zero-admin fallback).
"""

from __future__ import annotations

import datetime
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from .config import ServerManagerConfig, load_config
from .db import ServerManagerDB
from .hostnames import collect_hostname_routes, get_hosts_sync_status, sync_hosts_file
from .platform_net import get_desktop_session_info, install_os_autostart, is_admin_or_root
from .tls import ensure_roshi_tls_certs, get_ca_trust_status, install_ca_trust
from .twin_bridge import ensure_native_messaging_registered

INSTALL_MARKER_NAME = ".install_setup_v1.json"


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def get_install_marker_path(cfg: ServerManagerConfig) -> Path:
    return cfg.state_dir / INSTALL_MARKER_NAME


def _is_pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            import ctypes

            SYNCHRONIZE = 0x00100000
            handle = ctypes.windll.kernel32.OpenProcess(SYNCHRONIZE, False, int(pid))
            if not handle:
                return False
            try:
                WAIT_TIMEOUT = 0x00000102
                res = ctypes.windll.kernel32.WaitForSingleObject(handle, 0)
                return int(res) == WAIT_TIMEOUT
            finally:
                ctypes.windll.kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _read_lock_pid(lock_path: Path) -> int | None:
    try:
        raw = lock_path.read_text(encoding="utf-8", errors="ignore").strip()
        return int(raw) if raw else None
    except Exception:
        return None


def _windows_session_id() -> int:
    if sys.platform != "win32":
        return 0
    try:
        import ctypes
        from ctypes import wintypes

        sid = wintypes.DWORD(0)
        pid = ctypes.windll.kernel32.GetCurrentProcessId()
        if ctypes.windll.kernel32.ProcessIdToSessionId(pid, ctypes.byref(sid)):
            return int(sid.value)
    except Exception:
        pass
    return 0


def _is_interactive_environment() -> tuple[bool, bool, str]:
    """Return (can_show_desktop_dialogs, can_trigger_uac_elevation, reason).

    - Avoids hanging in CI, pytest, or when ROSHI_SKIP_INTERACTIVE_INSTALL=1.
    - On Windows Session >= 1, UAC (`Start-Process -Verb RunAs`) ALWAYS renders on the
      user's visible Secure Desktop (`WinSta0\\Winlogon`) even when an agent or installer
      subprocess runs on an isolated desktop — whereas non-elevated GUI dialogs (like
      `certutil -user`) only appear on the default interactive desktop.
    """
    if os.environ.get("ROSHI_SKIP_INTERACTIVE_INSTALL", "").strip().lower() in ("1", "true", "yes"):
        return (False, False, "ROSHI_SKIP_INTERACTIVE_INSTALL is set")
    if os.environ.get("CI", "").strip().lower() in ("1", "true", "yes"):
        return (False, False, "CI environment detected")
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return (False, False, "pytest environment detected")
    desk = get_desktop_session_info()
    if desk.get("is_interactive_default", True):
        return (True, True, "interactive desktop")
    if sys.platform == "win32" and _windows_session_id() >= 1:
        return (
            False,
            True,
            f"Windows user session {_windows_session_id()} (UAC Secure Desktop available; non-elevated dialogs deferred)",
        )
    return (False, False, desk.get("warning") or f"Non-interactive desktop ({desk.get('desktop_name')})")


def _all_tls_hostnames(db: ServerManagerDB, daemon_port: int) -> list[str]:
    routes = collect_hostname_routes(db, daemon_port=daemon_port, port_80_active=True)
    names: list[str] = []
    for r in routes:
        if r.get("hostname"):
            names.append(r["hostname"])
        if r.get("localhost_alias"):
            names.append(r["localhost_alias"])
    return names


def _run_elevated_worker_subprocess(
    cfg: ServerManagerConfig,
    *,
    trust_ca: bool = True,
    sync_hosts: bool = True,
) -> dict[str, Any]:
    """Invoke ONE elevated OS prompt to both trust the shared Roshi Local Root CA and sync hosts."""
    sys_name = platform.system().lower()
    repo_root = str(Path(__file__).resolve().parent.parent)
    py_exe = sys.executable

    worker_args = [
        "-m",
        "server_manager_mcp.installer",
        "--elevated-worker",
        "--state-dir",
        str(cfg.state_dir),
        "--data-dir",
        str(cfg.data_dir),
        "--daemon-port",
        str(cfg.daemon_port),
    ]
    if not trust_ca:
        worker_args.append("--no-trust")
    if not sync_hosts:
        worker_args.append("--no-hosts")

    if sys_name == "windows":
        # Set PYTHONPATH inside the elevated PowerShell wrapper so both installed-wheel and repo layouts work
        def _ps_quote(s: str) -> str:
            return "'" + s.replace("'", "''") + "'"

        py_args_joined = ", ".join(_ps_quote(a) for a in worker_args)
        # Write a clearly named script under state_dir so UAC "Show more details" identifies Roshi Server Manager
        helper_ps1 = cfg.state_dir / "Roshi-Server-Manager-HTTPS-Setup.ps1"
        helper_ps1.write_text(
            "\n".join(
                [
                    "$ErrorActionPreference = 'Stop'",
                    f"$env:PYTHONPATH = {_ps_quote(repo_root)} + $(if ($env:PYTHONPATH) {{ ';' + $env:PYTHONPATH }} else {{ '' }})",
                    f"& {_ps_quote(py_exe)} @({py_args_joined})",
                    "exit $LASTEXITCODE",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ps_cmd = [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            (
                "$ErrorActionPreference = 'Stop'; "
                f"$p = Start-Process -FilePath 'powershell.exe' "
                f"-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',{_ps_quote(str(helper_ps1))}) "
                f"-Verb RunAs -Wait -PassThru -WindowStyle Hidden; "
                f"if (-not $p) {{ exit 1 }}; exit $p.ExitCode"
            ),
        ]
        try:
            proc = subprocess.run(
                ps_cmd,
                capture_output=True,
                text=True,
                timeout=120.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return {
                "attempted": True,
                "succeeded": proc.returncode == 0,
                "returncode": proc.returncode,
                "stderr": (proc.stderr or "").strip(),
            }
        except Exception as exc:
            return {"attempted": True, "succeeded": False, "error": str(exc)}
        finally:
            try:
                helper_ps1.unlink(missing_ok=True)
            except OSError:
                pass

    if sys_name == "darwin":
        shell_cmd = (
            f"PYTHONPATH={shlex.quote(repo_root)} "
            + shlex.quote(py_exe)
            + " "
            + " ".join(shlex.quote(a) for a in worker_args)
        )
        # Prefer interactive sudo when attached to a TTY, else native macOS administrator dialog
        if sys.stdin and sys.stdin.isatty() and shutil.which("sudo"):
            cmd = ["sudo", "env", f"PYTHONPATH={repo_root}", py_exe, *worker_args]
        else:
            escaped = shell_cmd.replace("\\", "\\\\").replace('"', '\\"')
            mac_prompt = (
                "Roshi's Server Manager MCP needs permission to trust the Shared Roshi Local Root CA "
                "and enable roshi.*.local addresses."
            )
            cmd = [
                "osascript",
                "-e",
                f'do shell script "{escaped}" with prompt "{mac_prompt}" with administrator privileges',
            ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120.0)
            return {"attempted": True, "succeeded": proc.returncode == 0, "returncode": proc.returncode, "stderr": (proc.stderr or "").strip()}
        except Exception as exc:
            return {"attempted": True, "succeeded": False, "error": str(exc)}

    # Linux: pkexec for GUI desktop, sudo when running in an interactive terminal
    env_cmd = ["env", f"PYTHONPATH={repo_root}", py_exe, *worker_args]
    if sys.stdin and sys.stdin.isatty() and shutil.which("sudo"):
        cmd = ["sudo", *env_cmd]
    elif shutil.which("pkexec"):
        cmd = ["pkexec", *env_cmd]
    else:
        return {"attempted": False, "succeeded": False, "reason": "No sudo TTY or pkexec available for elevation."}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120.0)
        return {"attempted": True, "succeeded": proc.returncode == 0, "returncode": proc.returncode, "stderr": (proc.stderr or "").strip()}
    except Exception as exc:
        return {"attempted": True, "succeeded": False, "error": str(exc)}


def run_elevated_worker(
    cfg: ServerManagerConfig,
    *,
    trust_ca: bool = True,
    sync_hosts: bool = True,
) -> dict[str, Any]:
    """Execute the privileged CA trust + OS hosts-file sync directly (runs inside elevated context)."""
    cfg.ensure_dirs()
    db = ServerManagerDB(cfg.db_path)
    hostnames = _all_tls_hostnames(db, cfg.daemon_port)
    cert_info = ensure_roshi_tls_certs(cfg, hostnames)

    trust_res: dict[str, Any] | None = None
    hosts_res: dict[str, Any] | None = None

    if trust_ca:
        trust_res = install_ca_trust(cfg, hostnames, dry_run=False)
    if sync_hosts:
        hosts_res = sync_hosts_file(db, daemon_port=cfg.daemon_port, dry_run=False)

    return {
        "status": "ok",
        "elevated": is_admin_or_root(),
        "certs": cert_info,
        "ca_trust": trust_res,
        "hosts_sync": hosts_res,
    }


def run_ecosystem_install(
    cfg: ServerManagerConfig | None = None,
    *,
    trust_ca: bool = True,
    sync_hosts: bool = True,
    allow_elevation: bool = True,
    install_autostart: bool = False,
    first_run_only: bool = False,
    force_prompt: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Full cross-platform install setup for Roshi's Server Manager MCP (Shared HTTPS CA + `.local` hosts)."""
    cfg = cfg or load_config()
    cfg.ensure_dirs()
    marker = get_install_marker_path(cfg)

    db = ServerManagerDB(cfg.db_path)
    hostnames = _all_tls_hostnames(db, cfg.daemon_port)

    if first_run_only and marker.exists():
        # Still make sure certs exist even if marker is present
        cert_info = ensure_roshi_tls_certs(cfg, hostnames)
        return {
            "status": "already_initialized",
            "marker_path": str(marker),
            "certs": cert_info,
            "trust": get_ca_trust_status(cfg),
            "hostnames": get_hosts_sync_status(db, daemon_port=cfg.daemon_port),
        }

    # Single-instance lock so parallel MCP launches never pop duplicate UAC/admin prompts
    run_lock = cfg.state_dir / ".install_run.lock"
    lock_acquired = False
    if not dry_run:
        import time

        try:
            if run_lock.exists():
                lock_pid = _read_lock_pid(run_lock)
                age = time.time() - run_lock.stat().st_mtime
                if age > 180.0 and not _is_pid_alive(lock_pid):
                    run_lock.unlink(missing_ok=True)
            fd = os.open(str(run_lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, str(os.getpid()).encode("ascii"))
            os.close(fd)
            lock_acquired = True
        except FileExistsError:
            return {
                "status": "already_in_progress",
                "certs": ensure_roshi_tls_certs(cfg, hostnames),
            }
        except OSError:
            pass

    try:
        return _run_ecosystem_install_inner(
            cfg,
            db,
            hostnames,
            marker,
            trust_ca=trust_ca,
            sync_hosts=sync_hosts,
            allow_elevation=allow_elevation,
            install_autostart=install_autostart,
            force_prompt=force_prompt,
            dry_run=dry_run,
        )
    finally:
        if lock_acquired:
            try:
                run_lock.unlink(missing_ok=True)
                (cfg.state_dir / ".install_spawn.lock").unlink(missing_ok=True)
            except OSError:
                pass


def _confirm_roshi_uac_prompt_windows() -> bool:
    """Show a clear, branded Roshi Server Manager dialog before Windows UAC so users know the PowerShell prompt is ours."""
    if sys.platform != "win32":
        return True
    mutex_handle = None
    try:
        import ctypes

        title = "Roshi's Server Manager MCP — First-Time HTTPS Setup"
        # Never stack multiple modal setup prompts if one is already open on desktop or held by another process
        existing_hwnd = ctypes.windll.user32.FindWindowW(None, title)
        if existing_hwnd:
            return False
        kernel32 = ctypes.windll.kernel32
        mutex_handle = kernel32.CreateMutexW(None, True, "Local\\RoshiServerManagerHttpsSetupPrompt")
        if mutex_handle and int(kernel32.GetLastError()) == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(mutex_handle)
            mutex_handle = None
            return False

        body = (
            "Roshi's Server Manager MCP is finishing one-time setup so your local Roshi apps "
            "(https://roshi.servers.local/, roshi.models.local, roshi.board.local) work securely over HTTPS.\n\n"
            "Next, Windows will show ONE Administrator permission prompt from 'Windows PowerShell' "
            "(running Roshi-Server-Manager-HTTPS-Setup.ps1) to:\n"
            "  • Trust the local Roshi Root Certificate\n"
            "  • Enable roshi.*.local local addresses\n\n"
            "Click OK to continue, or Cancel to skip for now."
        )
        # MB_OKCANCEL (0x1) | MB_ICONINFORMATION (0x40) | MB_SETFOREGROUND (0x10000) | MB_TOPMOST (0x40000)
        res = ctypes.windll.user32.MessageBoxW(0, body, title, 0x00050041)
        return int(res) == 1  # IDOK
    except Exception:
        return True
    finally:
        if mutex_handle:
            try:
                import ctypes

                ctypes.windll.kernel32.ReleaseMutex(mutex_handle)
                ctypes.windll.kernel32.CloseHandle(mutex_handle)
            except Exception:
                pass


def _run_ecosystem_install_inner(
    cfg: ServerManagerConfig,
    db: ServerManagerDB,
    hostnames: list[str],
    marker: Path,
    *,
    trust_ca: bool,
    sync_hosts: bool,
    allow_elevation: bool,
    install_autostart: bool,
    force_prompt: bool = False,
    dry_run: bool,
) -> dict[str, Any]:

    # Step 1: Always generate the Shared Roshi Local Root CA + multi-SAN leaf cert (0 prompts, offline)
    cert_info = ensure_roshi_tls_certs(cfg, hostnames)
    trust_before = get_ca_trust_status(cfg)
    hosts_before = get_hosts_sync_status(db, daemon_port=cfg.daemon_port)

    need_trust = trust_ca and not bool(trust_before.get("trusted"))
    need_hosts = sync_hosts and not bool(hosts_before.get("synced"))

    if dry_run:
        return {
            "status": "dry_run",
            "need_trust": need_trust,
            "need_hosts": need_hosts,
            "admin_or_root": is_admin_or_root(),
            "certs": cert_info,
            "trust": trust_before,
            "hostnames": hosts_before,
            "trust_preview": install_ca_trust(cfg, hostnames, dry_run=True) if need_trust else {"status": "already_trusted"},
            "hosts_preview": sync_hosts_file(db, daemon_port=cfg.daemon_port, dry_run=True) if need_hosts else {"status": "already_synced"},
        }

    interactive, can_uac, env_reason = _is_interactive_environment()
    prior_marker_exists = marker.exists()
    prompt_allowed = force_prompt or not prior_marker_exists
    elevation_res: dict[str, Any] | None = None
    trust_res: dict[str, Any] | None = None
    hosts_res: dict[str, Any] | None = None
    autostart_res: dict[str, Any] | None = None

    if not need_trust and not need_hosts:
        status = "already_configured"
    elif is_admin_or_root():
        # Already elevated -> do both silently with zero prompts
        if need_trust:
            trust_res = install_ca_trust(cfg, hostnames, dry_run=False)
        if need_hosts:
            hosts_res = sync_hosts_file(db, daemon_port=cfg.daemon_port, dry_run=False)
        status = "configured"
    elif not prompt_allowed:
        # Initial setup prompt has already run once; never re-bomb the user with local HTTPS/UAC popups
        # on sibling MCP startups, hostname additions, or daemon/API self-heal calls unless forced.
        status = "prompt_already_ran_deferred_to_mdns"
    elif can_uac or interactive:
        # Prefer ONE single elevation prompt when hosts sync (or silent Machine CA trust) is requested:
        # on Windows, first show a clear Roshi-branded dialog explaining that the upcoming PowerShell UAC
        # prompt belongs to Roshi's Server Manager MCP, then elevate once to trust CA + sync hosts!
        declined_by_user = False
        if allow_elevation and can_uac and (need_hosts or need_trust):
            proceed = True
            if sys.platform == "win32" and interactive:
                proceed = _confirm_roshi_uac_prompt_windows()
            if proceed:
                elevation_res = _run_elevated_worker_subprocess(cfg, trust_ca=need_trust, sync_hosts=need_hosts)
            else:
                declined_by_user = True
                elevation_res = {"attempted": False, "succeeded": False, "declined_by_user": True}

        # Re-check trust after elevation (covers user cancelling UAC or non-elevated Linux/macOS);
        # only invoke non-elevated GUI dialog fallback when the user did NOT click Cancel.
        trust_mid = get_ca_trust_status(cfg)
        if need_trust and not trust_mid.get("trusted") and interactive and not declined_by_user:
            trust_res = install_ca_trust(cfg, hostnames, dry_run=False)
        status = "declined_by_user" if declined_by_user else "elevation_declined_or_unavailable"
    else:
        # Non-interactive / CI / headless: certs are ready, skip GUI prompts so nothing hangs
        if need_trust and platform.system().lower() == "linux":
            trust_res = install_ca_trust(cfg, hostnames, dry_run=False)
        status = "certs_ready_interactive_step_deferred"

    if install_autostart:
        autostart_res = install_os_autostart(cfg, dry_run=False)

    try:
        native_bridge_res = ensure_native_messaging_registered(daemon_port=cfg.daemon_port, dry_run=dry_run)
    except Exception as exc:
        native_bridge_res = {"installed": False, "error": str(exc)}

    trust_after = get_ca_trust_status(cfg)
    hosts_after = get_hosts_sync_status(db, daemon_port=cfg.daemon_port)

    if trust_after.get("trusted") and (not sync_hosts or hosts_after.get("synced")):
        final_status = "configured"
    elif trust_after.get("trusted"):
        final_status = "ca_trusted_hosts_pending"
    elif hosts_after.get("synced"):
        final_status = "hosts_synced_ca_pending"
    else:
        final_status = status

    result = {
        "status": final_status,
        "timestamp": _utc_now(),
        "interactive_desktop": interactive,
        "environment_note": env_reason,
        "certs": cert_info,
        "trust": trust_after,
        "hostnames": hosts_after,
        "elevation": elevation_res,
        "ca_trust_action": trust_res,
        "hosts_sync_action": hosts_res,
        "autostart": autostart_res,
        "twin_bridge_native_host": native_bridge_res,
        "recommended_urls": {
            "canonical_https": "https://roshi.servers.local/",
            "zero_admin_https": "https://roshi.servers.localhost/",
            "direct_http": cfg.daemon_base_url,
        },
    }

    # Record completion marker ONLY when fully configured or when the user actually had a real
    # interactive desktop prompt (so sandbox/CI runs never suppress the user's real first-run prompt!).
    if final_status == "configured" or interactive:
        try:
            marker.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "status": final_status,
                        "timestamp": result["timestamp"],
                        "ca_trusted": bool(trust_after.get("trusted")),
                        "hosts_synced": bool(hosts_after.get("synced")),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        except OSError:
            pass

    return result


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Roshi Server Manager unified local HTTPS + hostname installer")
    parser.add_argument("--elevated-worker", action="store_true", help="Internal elevated worker entrypoint")
    parser.add_argument("--first-run", action="store_true", help="Run only if not previously initialized")
    parser.add_argument("--no-trust", action="store_true", help="Skip OS Root CA trust step")
    parser.add_argument("--no-hosts", action="store_true", help="Skip OS hosts file sync step")
    parser.add_argument("--no-elevate", action="store_true", help="Do not request OS elevation (UAC/sudo)")
    parser.add_argument("--autostart", action="store_true", help="Also install OS login autostart")
    parser.add_argument("--dry-run", action="store_true", help="Preview actions without modifying OS state")
    parser.add_argument("--state-dir", default=None)
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--daemon-port", type=int, default=None)
    args = parser.parse_args()

    cfg = load_config()
    if args.state_dir:
        cfg.state_dir = Path(args.state_dir)
    if args.data_dir:
        cfg.data_dir = Path(args.data_dir)
    if args.daemon_port:
        cfg.daemon_port = int(args.daemon_port)

    if args.elevated_worker:
        res = run_elevated_worker(cfg, trust_ca=not args.no_trust, sync_hosts=not args.no_hosts)
        print(json.dumps(res, indent=2, default=str))
        return 0

    res = run_ecosystem_install(
        cfg,
        trust_ca=not args.no_trust,
        sync_hosts=not args.no_hosts,
        allow_elevation=not args.no_elevate,
        install_autostart=args.autostart,
        first_run_only=args.first_run,
        dry_run=args.dry_run,
    )
    print(json.dumps(res, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
