"""Roshi's Keisaku ("beat with a stick") remediation engine, forensic snapshots, and cross-platform always-on-top alert popup."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

import httpx
import psutil

from .config import ServerManagerConfig
from .db import ServerManagerDB
from .platform_net import apply_firewall_block, build_firewall_block_commands
from .threat_detector import collect_process_context
from .tls import build_client_ssl_context


def capture_forensic_snapshot(
    cfg: ServerManagerConfig,
    db: ServerManagerDB,
    alert: dict[str, Any],
    *,
    action_taken: str = "strike",
) -> dict[str, Any]:
    """Capture a full non-destructive forensic snapshot of the flagged process before termination."""
    cfg.ensure_dirs()
    pid = alert.get("pid")
    proc_dump: dict[str, Any] = {"pid": pid, "alive_at_capture": False}

    if pid and int(pid) > 0 and psutil.pid_exists(int(pid)):
        try:
            p = psutil.Process(int(pid))
            with p.oneshot():
                proc_dump["alive_at_capture"] = True
                proc_dump["name"] = p.name()
                proc_dump["status"] = p.status()
                proc_dump["create_time"] = p.create_time()
                try:
                    proc_dump["exe"] = p.exe()
                except Exception:
                    proc_dump["exe"] = alert.get("exe_path", "")
                try:
                    proc_dump["cmdline"] = p.cmdline()
                except Exception:
                    proc_dump["cmdline"] = []
                try:
                    proc_dump["cwd"] = p.cwd()
                except Exception:
                    proc_dump["cwd"] = ""
                try:
                    proc_dump["username"] = p.username()
                except Exception:
                    proc_dump["username"] = ""
                try:
                    par = p.parent()
                    proc_dump["parent"] = {"pid": par.pid, "name": par.name()} if par else None
                except Exception:
                    proc_dump["parent"] = None
                try:
                    proc_dump["children"] = [{"pid": c.pid, "name": c.name()} for c in p.children(recursive=True)]
                except Exception:
                    proc_dump["children"] = []
                try:
                    proc_dump["connections"] = [
                        {
                            "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                            "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                            "status": c.status,
                        }
                        for c in p.net_connections(kind="inet")
                    ]
                except Exception:
                    proc_dump["connections"] = []
                try:
                    proc_dump["open_files"] = [f.path for f in p.open_files()[:40]]
                except Exception:
                    proc_dump["open_files"] = []
                try:
                    # Only record environment variable KEYS — never leak secret values!
                    proc_dump["env_keys"] = sorted(p.environ().keys())
                except Exception:
                    proc_dump["env_keys"] = []
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

    ts_tag = time.strftime("%Y%m%d-%H%M%S")
    fname = f"forensic-{alert['alert_id']}-{ts_tag}.json"
    fpath = cfg.forensics_dir / fname
    payload = {
        "captured_at": time.time(),
        "captured_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "host": platform.node(),
        "os": f"{platform.system()} {platform.release()}",
        "action_taken": action_taken,
        "alert": alert,
        "process_snapshot": proc_dump,
    }
    fpath.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")

    record = db.add_forensic_record(
        alert_id=alert["alert_id"],
        pid=pid,
        process_name=alert.get("process_name", ""),
        exe_path=alert.get("exe_path", ""),
        action_taken=action_taken,
        file_path=str(fpath),
        summary={
            "severity": alert.get("severity"),
            "category": alert.get("category"),
            "title": alert.get("title"),
            "alive_at_capture": proc_dump.get("alive_at_capture", False),
            "connections_count": len(proc_dump.get("connections") or []),
        },
    )
    return {"file_path": str(fpath), "record": record, "snapshot": payload}


def resolve_threat_alert(
    cfg: ServerManagerConfig,
    db: ServerManagerDB,
    alert_id: str,
    *,
    decision: str,
    block_firewall: bool = False,
    snooze_minutes: int | None = None,
    note: str = "",
    dry_run: bool = False,
) -> dict[str, Any]:
    """Execute user's Keisaku decision: 'strike', 'pass', or 'not_a_threat'."""
    alert = db.get_alert(alert_id)
    if not alert:
        raise KeyError(f"Alert '{alert_id}' not found.")

    act = (decision or "").strip().lower()
    if act in ("beat", "stick", "kill", "keisaku"):
        act = "strike"
    elif act in ("snooze", "dismiss", "ignore_once"):
        act = "pass"
    elif act in ("trust", "allow", "allowlist", "benign", "safe"):
        act = "not_a_threat"

    if act not in ("strike", "pass", "not_a_threat"):
        raise ValueError(f"Invalid decision '{decision}'. Choose: 'strike', 'pass', or 'not_a_threat'.")

    is_test = bool((alert.get("evidence") or {}).get("is_test"))

    if act == "strike":
        pid = alert.get("pid")
        fw_plan = build_firewall_block_commands(
            rule_name=f"RoshiKeisaku_{alert['alert_id']}",
            exe_path=alert.get("exe_path", ""),
            remote_ip=alert.get("remote_addr", ""),
            local_port=alert.get("local_port"),
        )
        if dry_run:
            return {
                "status": "dry_run",
                "decision": "strike",
                "alert_id": alert_id,
                "would_capture_forensics_in": str(cfg.forensics_dir),
                "would_kill_pid": None if is_test else pid,
                "is_test_alert": is_test,
                "firewall_block_requested": block_firewall,
                "firewall_plan": fw_plan if block_firewall else None,
            }

        forensic = capture_forensic_snapshot(cfg, db, alert, action_taken="keisaku_strike")
        kill_result: dict[str, Any] = {"killed": False, "reason": "no_pid"}

        if is_test:
            kill_result = {"killed": False, "simulated": True, "reason": "Test alert — no real process terminated."}
        elif pid and int(pid) > 0:
            # Never let Keisaku kill our own daemon process!
            if int(pid) == os.getpid():
                kill_result = {"killed": False, "reason": "Refused to terminate Roshi Server Manager itself."}
            else:
                kill_result = _kill_offender_process(int(pid))

        fw_result = None
        if block_firewall:
            if is_test:
                fw_result = {
                    "status": "simulated",
                    "backend": fw_plan["backend"],
                    "commands": fw_plan["shell_preview"],
                    "message": "Test alert — firewall rule previewed only.",
                }
            else:
                fw_result = apply_firewall_block(
                    rule_name=f"RoshiKeisaku_{alert['alert_id']}",
                    exe_path=alert.get("exe_path", ""),
                    remote_ip=alert.get("remote_addr", ""),
                    local_port=alert.get("local_port"),
                    dry_run=False,
                )

        updated = db.resolve_alert(
            alert_id,
            status="resolved",
            decision="strike",
            decision_note=note or "Struck with Roshi's Keisaku",
            forensic_path=forensic["file_path"],
        )
        db.add_event(
            "keisaku_strike",
            f"Roshi struck '{alert.get('process_name') or alert['title']}' with the Keisaku (PID {pid})",
            severity="warn",
            payload={"alert_id": alert_id, "kill_result": kill_result, "forensic_path": forensic["file_path"]},
        )
        return {
            "status": "struck",
            "decision": "strike",
            "alert": updated,
            "forensic_path": forensic["file_path"],
            "kill_result": kill_result,
            "firewall_result": fw_result,
        }

    if act == "pass":
        mins = int(snooze_minutes or cfg.alert_snooze_minutes or 30)
        if dry_run:
            return {"status": "dry_run", "decision": "pass", "alert_id": alert_id, "snooze_minutes": mins}
        until = time.time() + max(1, mins) * 60.0
        updated = db.resolve_alert(
            alert_id,
            status="snoozed",
            decision="pass",
            decision_note=note or f"Allowed to pass (snoozed {mins}m)",
            snoozed_until=until,
        )
        db.add_event(
            "keisaku_pass",
            f"Allowed '{alert['title']}' to pass (snoozed {mins}m)",
            severity="info",
            payload={"alert_id": alert_id, "snoozed_until": until},
        )
        return {"status": "snoozed", "decision": "pass", "snooze_minutes": mins, "alert": updated}

    # act == "not_a_threat"
    if alert.get("exe_sha256"):
        mtype, mval = "exe_sha256", alert["exe_sha256"]
    elif alert.get("exe_path"):
        mtype, mval = "exe_path", alert["exe_path"]
    elif alert.get("process_name"):
        mtype, mval = "process_name", alert["process_name"]
    elif alert.get("remote_addr"):
        mtype, mval = "remote_addr", alert["remote_addr"]
    else:
        mtype, mval = "local_port", str(alert.get("local_port") or "")

    if dry_run:
        return {
            "status": "dry_run",
            "decision": "not_a_threat",
            "alert_id": alert_id,
            "would_allowlist": {"match_type": mtype, "match_value": mval, "category": alert.get("category", "*")},
        }

    rule = None
    if mval and not is_test:
        rule = db.add_allowlist_rule(
            match_type=mtype,
            match_value=mval,
            category=alert.get("category", "*"),
            label=alert.get("process_name") or alert.get("title", ""),
            note=note or "Marked not a threat via Roshi's Keisaku",
        )
    updated = db.resolve_alert(
        alert_id,
        status="resolved",
        decision="not_a_threat",
        decision_note=note or "Marked not a threat & allowlisted",
    )
    db.add_event(
        "keisaku_trusted",
        f"Marked '{alert['title']}' as not a threat" + (f" (allowlisted {mtype})" if rule else ""),
        severity="info",
        payload={"alert_id": alert_id, "rule": rule},
    )
    return {"status": "trusted", "decision": "not_a_threat", "allowlist_rule": rule, "alert": updated}


def _kill_offender_process(pid: int) -> dict[str, Any]:
    if not psutil.pid_exists(pid):
        return {"killed": False, "pid": pid, "reason": "already_exited"}
    try:
        proc = psutil.Process(pid)
        children = proc.children(recursive=True)
        targets = [*children, proc]
        for p in targets:
            try:
                p.terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        gone, alive = psutil.wait_procs(targets, timeout=2.0)
        for p in alive:
            try:
                p.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        gone2, still_alive = psutil.wait_procs(alive, timeout=1.5)
        return {
            "killed": len(still_alive) == 0,
            "pid": pid,
            "terminated_pids": [p.pid for p in [*gone, *gone2]],
            "remaining_pids": [p.pid for p in still_alive],
        }
    except psutil.AccessDenied:
        return {
            "killed": False,
            "pid": pid,
            "reason": "access_denied",
            "message": "Terminating this process requires elevated privileges (Administrator / sudo).",
        }
    except psutil.NoSuchProcess:
        return {"killed": False, "pid": pid, "reason": "already_exited"}


# ── Roshi Speech MCP Discovery & Audio Alerts ─────────────────────────────────


def _read_speech_daemon_info(cfg: ServerManagerConfig) -> dict[str, Any]:
    """Auto-discover Roshi's Speech MCP daemon URL, token, and inbox drop-folder."""
    info_path = Path.home() / ".roshi-speech-mcp" / "daemon.json"
    info: dict[str, Any] = {}
    if info_path.exists():
        try:
            raw = json.loads(info_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                info = raw
        except Exception:
            info = {}
    host = info.get("host") or "127.0.0.1"
    port = info.get("port") or 8765
    canonical_url = (cfg.speech_daemon_url or "https://roshi.speech.local").rstrip("/")
    if canonical_url in ("http://127.0.0.1:8765", "http://localhost:8765"):
        canonical_url = "https://roshi.speech.local"
    fallback_url = f"http://{host}:{port}"
    watch_dir = Path(info.get("watch_dir") or (Path.home() / "RoshiSpeech" / "inbox"))
    return {
        "url": canonical_url,
        "fallback_url": fallback_url,
        "token": info.get("token") or "",
        "require_auth": bool(info.get("require_auth")),
        "watch_dir": watch_dir,
        "daemon_json_exists": info_path.exists(),
    }


def get_roshi_speech_status(cfg: ServerManagerConfig) -> dict[str, Any]:
    """Inspect whether Roshi's Speech MCP trigger daemon or inbox is reachable."""
    disc = _read_speech_daemon_info(cfg)
    status: dict[str, Any] = {
        "enabled": cfg.speech_alerts_enabled,
        "daemon_url": disc["url"],
        "daemon_online": False,
        "inbox_dir": str(disc["watch_dir"]),
        "inbox_available": disc["watch_dir"].exists(),
        "profile": cfg.speech_profile,
        "voice_profile": cfg.speech_voice_profile,
        "chime": cfg.speech_chime,
        "chime_only": cfg.speech_chime_only,
        "detail": "",
    }
    verify = build_client_ssl_context(cfg)
    candidates = [disc["url"]]
    if disc["fallback_url"] not in candidates:
        candidates.append(disc["fallback_url"])
    for base in candidates:
        try:
            with httpx.Client(timeout=1.2, trust_env=False, verify=verify) as client:
                r = client.get(f"{base}/health")
                if r.status_code == 200:
                    data = r.json()
                    if isinstance(data, dict) and data.get("status") == "ok" and "playback" in data:
                        status["daemon_online"] = True
                        status["kokoro_warm"] = bool(data.get("kokoro_warm"))
                        status["qwen_warm"] = bool(data.get("qwen_warm"))
                        status["detail"] = f"Connected to Roshi Speech MCP daemon at {disc['url']}"
                        return status
        except Exception:
            continue

    if status["inbox_available"]:
        status["detail"] = f"Speech HTTP daemon offline; inbox drop-folder available at {disc['watch_dir']} (start Roshi Speech daemon via manage_trigger_daemon(action='start'))."
    else:
        status["detail"] = "Roshi Speech MCP daemon not running. Start it with manage_trigger_daemon(action='start') in Roshi Speech MCP."
    return status


def notify_roshi_speech(
    cfg: ServerManagerConfig,
    alert: dict[str, Any],
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Speak a concise warning + chime through Roshi's Speech MCP daemon (or drop-folder inbox fallback)."""
    if not force and not cfg.speech_alerts_enabled:
        return {"sent": False, "reason": "disabled"}

    disc = _read_speech_daemon_info(cfg)
    sev = (alert.get("severity") or "high").upper()
    title = alert.get("title") or "Suspicious network activity"
    msg = f"Roshi Keisaku {sev} alert: {title}. Choose to strike with the stick, let it pass, or trust it."
    payload: dict[str, Any] = {
        "event_type": "alert",
        "title": f"Roshi Keisaku [{sev}]",
        "message": msg,
        "profile": cfg.speech_profile or "fast",
        "chime": cfg.speech_chime or "alert",
        "priority": "high",
        "chime_only": bool(cfg.speech_chime_only),
    }
    if cfg.speech_voice_profile:
        payload["voice_profile"] = cfg.speech_voice_profile

    headers = {"Authorization": f"Bearer {disc['token']}"} if (disc["require_auth"] and disc["token"]) else {}
    verify = build_client_ssl_context(cfg)
    err_msg = "unreachable"
    candidates = [disc["url"]]
    if disc["fallback_url"] not in candidates:
        candidates.append(disc["fallback_url"])
    for base in candidates:
        try:
            with httpx.Client(timeout=4.0, trust_env=False, verify=verify) as client:
                r = client.post(f"{base}/notify", json=payload, headers=headers)
                if r.status_code == 200:
                    return {"sent": True, "method": "roshi_speech_http", "url": disc["url"], "response": r.json()}
                err_msg = f"HTTP {r.status_code}"
        except Exception as exc:
            err_msg = str(exc)

    # Fallback: write JSON trigger into Roshi Speech inbox drop-folder if present
    inbox = disc["watch_dir"]
    if inbox.exists():
        try:
            trig = inbox / f"keisaku-{alert.get('alert_id', 'test')}-{int(time.time())}.json"
            trig.write_text(json.dumps({"action": "notify", **payload}, indent=2), encoding="utf-8")
            return {"sent": True, "method": "roshi_speech_inbox", "file": str(trig)}
        except Exception:
            pass

    return {
        "sent": False,
        "method": "none",
        "error": f"Roshi Speech daemon unreachable at {disc['url']} ({err_msg}). Start it via manage_trigger_daemon(action='start').",
    }


# ── Arcane-OS-Style Standalone Native Browser App Window ──────────────────────


def find_app_mode_browser() -> tuple[str | None, str]:
    """Locate a native Chromium-based browser that supports frameless --app= standalone desktop windows (Windows/macOS/Linux)."""
    sys_name = platform.system().lower()
    if sys_name == "windows":
        candidates = [
            ("Microsoft Edge", Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")),
            ("Microsoft Edge", Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe")),
            ("Google Chrome", Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")),
            ("Google Chrome", Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe")),
            ("Brave", Path(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe")),
            ("Vivaldi", Path(os.environ.get("LOCALAPPDATA", "")) / "Vivaldi" / "Application" / "vivaldi.exe"),
        ]
        for label, p in candidates:
            if p.exists():
                return (str(p), label)
        for bin_name, label in (("msedge", "Microsoft Edge"), ("chrome", "Google Chrome"), ("brave", "Brave")):
            found = shutil.which(bin_name)
            if found:
                return (found, label)
        return (None, "")

    if sys_name == "darwin":
        mac_cands = [
            ("Google Chrome", Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")),
            ("Microsoft Edge", Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")),
            ("Brave", Path("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser")),
            ("Arc", Path("/Applications/Arc.app/Contents/MacOS/Arc")),
            ("Vivaldi", Path("/Applications/Vivaldi.app/Contents/MacOS/Vivaldi")),
            ("Chromium", Path("/Applications/Chromium.app/Contents/MacOS/Chromium")),
            # Also check ~/Applications for non-admin macOS installs
            ("Google Chrome", Path.home() / "Applications" / "Google Chrome.app/Contents/MacOS/Google Chrome"),
            ("Brave", Path.home() / "Applications" / "Brave Browser.app/Contents/MacOS/Brave Browser"),
            ("Microsoft Edge", Path.home() / "Applications" / "Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
        ]
        for label, p in mac_cands:
            if p.exists():
                return (str(p), label)
        return (None, "")

    # Linux (native packages, Snap, and Flatpak exports)
    linux_bins = (
        ("google-chrome", "Google Chrome"),
        ("google-chrome-stable", "Google Chrome"),
        ("chromium", "Chromium"),
        ("chromium-browser", "Chromium"),
        ("microsoft-edge", "Microsoft Edge"),
        ("microsoft-edge-stable", "Microsoft Edge"),
        ("brave-browser", "Brave"),
        ("brave", "Brave"),
        ("vivaldi", "Vivaldi"),
        ("vivaldi-stable", "Vivaldi"),
    )
    for bin_name, label in linux_bins:
        found = shutil.which(bin_name)
        if found:
            return (found, label)
    # Check Flatpak exported wrappers
    flatpak_dirs = (
        Path("/var/lib/flatpak/exports/bin"),
        Path.home() / ".local/share/flatpak/exports/bin",
    )
    flatpak_apps = (
        ("com.google.Chrome", "Google Chrome (Flatpak)"),
        ("org.chromium.Chromium", "Chromium (Flatpak)"),
        ("com.microsoft.Edge", "Microsoft Edge (Flatpak)"),
        ("com.brave.Browser", "Brave (Flatpak)"),
    )
    for fdir in flatpak_dirs:
        for app_id, label in flatpak_apps:
            cand = fdir / app_id
            if cand.exists():
                return (str(cand), label)
    return (None, "")


def spawn_standalone_browser_keisaku(cfg: ServerManagerConfig, alert: dict[str, Any]) -> tuple[bool, str]:
    """Open Roshi's Keisaku warning as an Arcane-OS-style standalone native browser app window (no tabs/URL bar)."""
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return (False, "headless_no_display")

    exe, browser_name = find_app_mode_browser()
    if not exe:
        return (False, "no_app_browser_found")

    url = f"{cfg.daemon_base_url}/keisaku/{alert['alert_id']}"
    profile_dir = cfg.state_dir / "keisaku_app_profile"
    profile_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        exe,
        f"--app={url}",
        f"--user-data-dir={profile_dir}",
        "--window-size=720,760",
        "--new-window",
        "--no-first-run",
        "--no-default-browser-check",
        "--no-proxy-server",
        "--disable-extensions",
    ]
    env = {
        k: v
        for k, v in os.environ.items()
        if k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
    }
    kwargs: dict[str, Any] = {
        "env": env,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 1  # SW_SHOWNORMAL
        kwargs["startupinfo"] = si
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd, **kwargs)
        threading.Thread(
            target=_promote_keisaku_browser_window,
            args=(alert["alert_id"], proc.pid),
            daemon=True,
            name="rsm-promote-window",
        ).start()
        return (True, f"standalone_browser:{browser_name}")
    except Exception:
        return (False, "browser_launch_failed")


def _promote_keisaku_browser_window(alert_id: str, proc_pid: int) -> None:
    """Promote the standalone Keisaku browser window to the front/always-on-top across Windows, macOS, and Linux."""
    if sys.platform == "win32":
        _win32_promote_keisaku_browser_window(alert_id)
        return
    if sys.platform == "darwin" and shutil.which("osascript"):
        for _ in range(12):
            time.sleep(0.3)
            try:
                res = subprocess.run(
                    [
                        "osascript",
                        "-e",
                        f'tell application "System Events" to set frontmost of first process whose unix id is {int(proc_pid)} to true',
                    ],
                    capture_output=True,
                    timeout=2.0,
                )
                if res.returncode == 0:
                    return
            except Exception:
                return
        return
    if sys.platform.startswith("linux"):
        wmctrl = shutil.which("wmctrl")
        xdotool = shutil.which("xdotool")
        if not (wmctrl or xdotool):
            return
        for _ in range(15):
            time.sleep(0.3)
            try:
                if wmctrl:
                    r = subprocess.run(
                        [wmctrl, "-r", "ROSHI'S KEISAKU WARNING", "-b", "add,above"],
                        capture_output=True,
                        timeout=2.0,
                    )
                    if r.returncode == 0:
                        subprocess.run([wmctrl, "-a", "ROSHI'S KEISAKU WARNING"], capture_output=True, timeout=2.0)
                        return
                elif xdotool:
                    r = subprocess.run(
                        [xdotool, "search", "--name", "ROSHI'S KEISAKU WARNING", "windowactivate"],
                        capture_output=True,
                        timeout=2.0,
                    )
                    if r.returncode == 0:
                        return
            except Exception:
                return


def _win32_promote_keisaku_browser_window(alert_id: str) -> None:
    """Once Edge/Chrome opens the standalone Keisaku app window, center it and set HWND_TOPMOST."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        for _ in range(30):
            time.sleep(0.25)
            found: list[int] = []

            def _cb(hwnd: int, _lparam: int) -> bool:
                if not user32.IsWindowVisible(hwnd):
                    return True
                n = user32.GetWindowTextLengthW(hwnd)
                if n <= 0:
                    return True
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                if "ROSHI'S KEISAKU WARNING" in buf.value.upper():
                    found.append(hwnd)
                return True

            user32.EnumWindows(EnumWindowsProc(_cb), 0)
            if found:
                hwnd = found[0]
                sw = user32.GetSystemMetrics(0)
                sh = user32.GetSystemMetrics(1)
                w, h = 720, 760
                x = max(20, (sw - w) // 2)
                y = max(20, (sh - h) // 4)
                # SW_RESTORE=9, HWND_TOPMOST=-1, SWP_SHOWWINDOW=0x0040
                user32.ShowWindow(hwnd, 9)
                user32.SetWindowPos(hwnd, -1, x, y, w, h, 0x0040)
                user32.BringWindowToTop(hwnd)
                user32.SetForegroundWindow(hwnd)
                return
    except Exception:
        pass


def render_keisaku_standalone_html(alert: dict[str, Any], daemon_url: str) -> str:
    """Render the standalone Arcane-OS-style Zen-Cyber Keisaku warning app page with rich process provenance."""
    import html as _html

    sev = (alert.get("severity") or "high").upper()
    sev_color = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#f59e0b", "LOW": "#38bdf8"}.get(sev, "#ef4444")
    esc = lambda s: _html.escape(str(s if s is not None else ""), quote=True)
    aid = esc(alert.get("alert_id", ""))

    ev = alert.get("evidence") or {}
    pctx = dict(ev.get("process_context") or {})
    # Live-enrich older alerts if PID is still alive and provenance wasn't captured yet
    if not pctx.get("cmdline") and not pctx.get("parent_chain") and alert.get("pid"):
        try:
            live_ctx = collect_process_context(alert.get("pid"), fallback_cmdline=str(ev.get("cmdline") or ""))
            for k, v in live_ctx.items():
                if v and not pctx.get(k):
                    pctx[k] = v
        except Exception:
            pass

    parent_chain = pctx.get("parent_chain") or []
    if parent_chain:
        launched_by_html = " → ".join(
            f"<span class='anc'>{esc(node.get('name') or '?')} <span class='muted'>(PID {esc(node.get('pid') or '?')})</span></span>"
            for node in parent_chain
        )
    elif ev.get("parent_process"):
        launched_by_html = f"<span class='anc'>{esc(ev.get('parent_process'))}</span>"
    else:
        launched_by_html = "<span class='muted'>(parent exited or system-owned)</span>"

    cmdline_txt = str(pctx.get("cmdline") or ev.get("cmdline") or "").strip()
    cwd_txt = str(pctx.get("cwd") or "").strip()
    user_txt = str(pctx.get("username") or "").strip()
    age_txt = str(pctx.get("started_age") or "").strip()
    children_list = pctx.get("children") or []

    # Merge related paths from cmdline args + notable open files (deduped)
    related_items: list[str] = []
    seen_rel: set[str] = set()
    for path_item in list(pctx.get("related_paths") or []) + list(pctx.get("open_files") or []):
        clean = str(path_item or "").strip()
        if clean and clean.lower() not in seen_rel:
            seen_rel.add(clean.lower())
            related_items.append(clean)

    meta_bits = []
    if user_txt:
        meta_bits.append(f"<strong>User:</strong> {esc(user_txt)}")
    if age_txt:
        meta_bits.append(f"<strong>Started:</strong> {esc(age_txt)}")
    meta_suffix = (" &nbsp;·&nbsp; " + " &nbsp;·&nbsp; ".join(meta_bits)) if meta_bits else ""

    rhost = str(ev.get("remote_hostname") or "").strip()
    remote_disp = f"{rhost} ({alert.get('remote_addr')})" if (rhost and alert.get("remote_addr")) else (alert.get("remote_addr") or "-")

    extra_rows: list[str] = [
        f"<div><strong>Launched By:</strong> {launched_by_html}</div>",
    ]
    if cmdline_txt:
        extra_rows.append(f"<div><strong>Command Line:</strong> <div class='cmd-block'>{esc(cmdline_txt)}</div></div>")
    if cwd_txt:
        extra_rows.append(f"<div><strong>Working Dir:</strong> {esc(cwd_txt)}</div>")
    if children_list:
        extra_rows.append(f"<div><strong>Child Procs:</strong> {esc(', '.join(str(x) for x in children_list))}</div>")
    if related_items:
        rel_lis = "".join(f"<li>{esc(p)}</li>" for p in related_items[:8])
        extra_rows.append(
            f"<details class='rel-files' open><summary><strong>Related Files &amp; Targets ({len(related_items)}):</strong></summary>"
            f"<ul>{rel_lis}</ul></details>"
        )
    extra_rows_html = "\n      ".join(extra_rows)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>警策 ROSHI'S KEISAKU WARNING — [{esc(sev)}]</title>
  <link rel="icon" type="image/png" href="/assets/logo.png" />
  <style>
    :root {{
      --bg: #08101c; --card: #0e192b; --border: #263854; --gold: #d4a853;
      --text: #eef4fc; --muted: #93a4bc; --sev: {sev_color};
      --ok: #10b981; --danger: #dc2626; --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; min-height: 100vh; font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
      background: var(--bg); color: var(--text);
      border: 4px solid var(--sev);
      animation: pulseBorder 1.5s infinite alternate;
      display: flex; flex-direction: column;
    }}
    @keyframes pulseBorder {{ from {{ border-color: var(--sev); }} to {{ border-color: var(--gold); }} }}
    .head {{
      display: flex; align-items: center; gap: 14px; padding: 14px 20px;
      background: linear-gradient(90deg, rgba(185,28,28,0.34), rgba(14,25,43,0.96));
      border-bottom: 1px solid var(--border);
    }}
    .head img {{ width: 54px; height: 54px; border-radius: 13px; border: 2px solid var(--gold); flex: none; }}
    .badges {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 5px; }}
    .pill {{
      font-size: 11px; font-weight: 700; padding: 2px 9px; border-radius: 999px;
      font-family: ui-monospace, Consolas, monospace;
    }}
    .pill.gold {{ background: rgba(212,168,83,0.2); color: #f6d992; border: 1px solid var(--gold); }}
    .pill.sev {{ background: var(--sev); color: #fff; }}
    h1 {{ margin: 0; font-size: 16px; line-height: 1.3; }}
    main {{ padding: 14px 20px; display: grid; gap: 10px; flex: 1; overflow-y: auto; }}
    .box {{
      background: var(--card); border: 1px solid var(--border); border-radius: 10px;
      padding: 11px 14px; font-size: 13px; line-height: 1.45;
    }}
    .facts {{
      background: #0a1322; border: 1px solid var(--border); border-radius: 10px;
      padding: 11px 14px; font-family: ui-monospace, Consolas, monospace; font-size: 11.8px;
      display: grid; gap: 6px; word-break: break-word;
    }}
    .facts strong {{ color: var(--muted); }}
    .facts .muted {{ color: var(--muted); }}
    .facts .anc {{ color: var(--accent); font-weight: 600; }}
    .cmd-block {{
      margin-top: 3px; padding: 6px 9px; border-radius: 7px;
      background: rgba(15, 29, 51, 0.9); border: 1px solid rgba(56,189,248,0.28);
      color: #f6d992; font-size: 11.5px; line-height: 1.4; white-space: pre-wrap; word-break: break-all;
    }}
    .rel-files summary {{ cursor: pointer; color: var(--muted); }}
    .rel-files ul {{ margin: 4px 0 0 18px; padding: 0; display: grid; gap: 2px; color: #cbd5e1; }}
    .quote {{ color: var(--gold); font-style: italic; font-size: 12.5px; }}
    .fw-opt {{ font-size: 12.5px; color: #cbd5e1; display: flex; align-items: center; gap: 8px; }}
    .actions {{ display: grid; grid-template-columns: 1.3fr 1fr 1fr; gap: 10px; margin-top: 2px; }}
    button {{
      border: 1px solid var(--border); border-radius: 10px; padding: 11px 10px;
      font-size: 13px; font-weight: 700; cursor: pointer; color: #fff; font-family: inherit;
      transition: filter 0.15s ease, transform 0.1s ease;
    }}
    button:hover {{ filter: brightness(1.12); transform: translateY(-1px); }}
    button:disabled {{ opacity: 0.5; cursor: wait; }}
    .strike {{ background: linear-gradient(135deg, #dc2626, #991b1b); border-color: #f87171; }}
    .pass {{ background: #334155; border-color: #64748b; }}
    .trust {{ background: linear-gradient(135deg, #059669, #047857); border-color: #34d399; }}
    #status {{ font-size: 13px; font-weight: 600; min-height: 18px; color: var(--accent); }}
    footer {{
      padding: 10px 20px; border-top: 1px solid var(--border);
      display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
      font-size: 12px; color: var(--muted);
    }}
    footer a {{ color: var(--accent); text-decoration: none; }}
    footer a:hover {{ text-decoration: underline; }}
    .footer-links {{ display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }}
    .turn-off-btn {{
      background: transparent; color: #cbd5e1; border: 1px solid rgba(148,163,184,0.35);
      border-radius: 7px; padding: 4px 10px; font-size: 11.5px; font-weight: 600;
    }}
    .turn-off-btn:hover {{ background: rgba(148,163,184,0.14); color: #fff; border-color: rgba(212,168,83,0.65); }}
    .skip-link {{ position: fixed; inset-block-start: -120px; inset-inline-start: 14px; z-index: 200; padding: 8px 14px; border-radius: 8px; background: var(--accent); color: #06101c; font-weight: 700; font-size: 13px; text-decoration: none; }}
    .skip-link:focus, .skip-link:focus-visible {{ inset-block-start: 14px; }}
    a:focus-visible, button:focus-visible, input:focus-visible, summary:focus-visible, [tabindex]:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; }}
  </style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <div class="head">
    <img src="/assets/logo.png" alt="Roshi's Keisaku" />
    <div>
      <div class="badges">
        <span class="pill gold">警策 ROSHI'S WATCH</span>
        <span class="pill sev">{esc(sev)} · {esc((alert.get("category") or "threat").upper())}</span>
      </div>
      <h1>{esc(alert.get("title") or "Suspicious Activity Detected")}</h1>
    </div>
  </div>
  <main id="main-content" tabindex="-1">
    <div class="box">{esc(alert.get("summary") or "")}</div>
    <div class="facts">
      <div><strong>Offender:</strong> {esc(alert.get("process_name") or "unknown")} (PID {esc(alert.get("pid") or "n/a")}){meta_suffix}</div>
      {extra_rows_html}
      <div><strong>Executable:</strong> {esc(alert.get("exe_path") or "(not accessible / simulated)")}</div>
      <div><strong>Endpoint:</strong> {esc(alert.get("local_addr") or "-")}:{esc(alert.get("local_port") or "-")} → {esc(remote_disp)}:{esc(alert.get("remote_port") or "-")} ({esc(alert.get("exposure") or "unknown")})</div>
    </div>
    <div class="quote">&ldquo;When a monk nods off on the cushion, the keisaku wakes them up. What is your judgment?&rdquo;</div>
    <label class="fw-opt">
      <input type="checkbox" id="fw-box" />
      Also block offender via OS firewall on Strike (Windows Firewall / macOS ALF / Linux ufw·firewalld)
    </label>
    <div id="status"></div>
    <div class="actions">
      <button type="button" class="strike" onclick="judge('strike')">STRIKE WITH KEISAKU<br><small style="font-weight:500;">Kill + Forensics</small></button>
      <button type="button" class="pass" onclick="judge('pass')">LET IT PASS<br><small style="font-weight:500;">Snooze Alert</small></button>
      <button type="button" class="trust" onclick="judge('not_a_threat')">NOT A THREAT<br><small style="font-weight:500;">Trust / Allowlist</small></button>
    </div>
  </main>
  <footer>
    <div class="footer-links">
      <a href="{esc(daemon_url)}" target="_blank" rel="noopener">Open Full Dashboard</a>
      <button type="button" class="turn-off-btn" id="btn-turn-off-keisaku" onclick="turnOffKeisaku()" title="Turn off Keisaku security monitoring &amp; popups (server management keeps working)">Turn Off Keisaku Alerts</button>
    </div>
    <span>Alert ID: {aid}</span>
  </footer>
  <script>
    window.focus();
    async function turnOffKeisaku() {{
      if (!confirm("Turn off Roshi's Watch (Keisaku) security monitoring & alerts?\\n\\nServer & port management will keep working normally, and you can turn Keisaku back on anytime in the Dashboard.")) return;
      document.querySelectorAll('button').forEach((b) => b.disabled = true);
      const st = document.getElementById('status');
      st.textContent = 'Turning off Keisaku security alerts...';
      try {{
        const res = await fetch('/api/v1/keisaku/toggle', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ enabled: false }})
        }});
        const data = await res.json().catch(() => ({{}}));
        if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
        st.style.color = '#34d399';
        st.textContent = 'Keisaku turned off. You can turn it back on anytime in the Dashboard.';
        setTimeout(() => window.close(), 1300);
      }} catch (e) {{
        st.style.color = '#f87171';
        st.textContent = 'Error: ' + e.message;
        document.querySelectorAll('button').forEach((b) => b.disabled = false);
      }}
    }}
    async function judge(decision) {{
      document.querySelectorAll('button').forEach((b) => b.disabled = true);
      const st = document.getElementById('status');
      st.textContent = 'Applying judgment...';
      try {{
        const res = await fetch('/api/v1/alerts/{aid}/resolve', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{
            decision,
            block_firewall: document.getElementById('fw-box').checked,
            dry_run: false
          }})
        }});
        const data = await res.json().catch(() => ({{}}));
        if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
        st.style.color = '#34d399';
        st.textContent = decision === 'strike'
          ? 'Keisaku struck! Forensic snapshot saved.'
          : (decision === 'pass' ? 'Allowed to pass (snoozed).' : 'Marked not a threat & allowlisted.');
        setTimeout(() => window.close(), 1000);
      }} catch (e) {{
        st.style.color = '#f87171';
        st.textContent = 'Error: ' + e.message;
        document.querySelectorAll('button').forEach((b) => b.disabled = false);
      }}
    }}
    (function syncKeisakuDocumentLocale() {{
      try {{
        const sp = new URLSearchParams(window.location.search).get('lang');
        const raw = sp || (navigator.languages && navigator.languages[0]) || navigator.language || 'en';
        const loc = (typeof Intl !== 'undefined' && Intl.Locale) ? new Intl.Locale(raw) : null;
        const base = loc ? loc.language : String(raw).split('-')[0].toLowerCase();
        document.documentElement.lang = sp ? raw : (base || 'en');
        document.documentElement.dir = ['ar', 'he', 'fa', 'ur'].includes(base) ? 'rtl' : 'ltr';
      }} catch (_) {{}}
    }})();
  </script>
</body>
</html>"""


# ── Cross-Platform Blatant Desktop Alert Popup Launcher ───────────────────────

_POPUP_RATE_LOCK = threading.Lock()
_LAST_POPUP_BY_FP: dict[str, float] = {}
_LAST_GLOBAL_POPUP_TS: float = 0.0


def trigger_blatant_alert(
    cfg: ServerManagerConfig,
    db: ServerManagerDB,
    alert: dict[str, Any],
    *,
    bypass_rate_limit: bool = False,
) -> dict[str, Any]:
    """Launch Roshi's blatant desktop alert (Arcane-style standalone browser app / Tkinter), OS toast, and optional Roshi Speech MCP audio.

    Enforces per-fingerprint (300s) and global (10s) cooldowns so no noisy process can ever flood the desktop.
    """
    global _LAST_GLOBAL_POPUP_TS
    is_test = bool((alert.get("evidence") or {}).get("is_test"))
    if not cfg.keisaku_enabled and not is_test:
        return {
            "popup_launched": False,
            "disabled": True,
            "reason": "Roshi's Watch (Keisaku) security monitoring is turned off.",
        }
    fp = str(alert.get("fingerprint") or alert.get("alert_id") or "")
    now = time.time()

    if not (bypass_rate_limit or is_test):
        with _POPUP_RATE_LOCK:
            last_fp = _LAST_POPUP_BY_FP.get(fp, 0.0)
            if (now - last_fp) < 300.0:
                return {
                    "popup_launched": False,
                    "rate_limited": True,
                    "reason": "Same threat fingerprint already alerted within 300s (coalesced & escalated instead).",
                }
            if (now - _LAST_GLOBAL_POPUP_TS) < 10.0:
                return {
                    "popup_launched": False,
                    "rate_limited": True,
                    "reason": "Global desktop popup cooldown active (max 1 popup per 10s).",
                }
            _LAST_POPUP_BY_FP[fp] = now
            _LAST_GLOBAL_POPUP_TS = now

    launched = False
    methods: list[str] = []
    toast_method = "none"
    mode = (cfg.popup_mode or "standalone_browser").strip().lower()

    if cfg.popup_alerts_enabled and mode != "dashboard_only":
        if mode in ("standalone_browser", "both"):
            ok_b, m_b = spawn_standalone_browser_keisaku(cfg, alert)
            if ok_b:
                launched = True
                methods.append(m_b)
            elif mode == "standalone_browser":
                # Graceful automatic fallback to Tkinter if no Chromium browser exists
                ok_t, m_t = spawn_keisaku_popup(cfg, alert)
                if ok_t:
                    launched = True
                    methods.append(m_t)

        if mode in ("tkinter", "both"):
            ok_t, m_t = spawn_keisaku_popup(cfg, alert)
            if ok_t:
                launched = True
                methods.append(m_t)

        if launched:
            db.mark_alert_popup_shown(alert["alert_id"])

        # Always also fire non-blocking native OS toast (when not suppressed by OS DND)
        toast_method = send_os_toast_notification(alert)

    if cfg.speech_alerts_enabled:
        threading.Thread(
            target=notify_roshi_speech,
            args=(cfg, alert),
            daemon=True,
            name="rsm-speech-notify",
        ).start()

    # Best-effort broadcast to Roshi's Agent Board (https://roshi.board.local)
    # so peer threads, projects, Hermes/Codex/Antigravity agents, and remote sync boards stay informed.
    if not is_test:
        threading.Thread(
            target=_notify_roshi_agent_board,
            args=(alert,),
            daemon=True,
            name="rsm-board-notify",
        ).start()

    return {
        "popup_launched": launched,
        "popup_mode": mode,
        "method": ", ".join(methods) if methods else "none",
        "toast_method": toast_method,
        "speech_enabled": cfg.speech_alerts_enabled,
    }


def _notify_roshi_agent_board(alert: dict[str, Any]) -> None:
    """Publish a non-blocking security alert to Roshi's Agent Board when running locally."""
    primary_url = os.environ.get("ROSHI_AGENT_BOARD_URL", "https://roshi.board.local").rstrip("/")
    candidates = [primary_url]
    if "http://127.0.0.1:8785" not in candidates:
        candidates.append("http://127.0.0.1:8785")
    verify = build_client_ssl_context()
    for board_url in candidates:
        try:
            with httpx.Client(timeout=1.5, trust_env=False, verify=verify) as client:
                h = client.get(f"{board_url}/api/health")
                if h.status_code != 200:
                    continue
                sev = (alert.get("severity") or "medium").lower()
                prio = "urgent" if sev == "critical" else ("high" if sev == "high" else "normal")
                client.post(
                    f"{board_url}/api/messages",
                    json={
                        "scope": "channel",
                        "channel_name": "announcements",
                        "topic": "security.keisaku_alert",
                        "priority": prio,
                        "subject": f"[Keisaku {sev.upper()}] {alert.get('title', 'Security alert')}",
                        "body": (
                            f"{alert.get('summary', '')}\n"
                            f"Process: {alert.get('process_name', 'unknown')} (PID {alert.get('pid', '?')}) | "
                            f"Endpoint: {alert.get('local_addr', '-')}:{alert.get('local_port', '-')} -> "
                            f"{alert.get('remote_addr', '-')}:{alert.get('remote_port', '-')}"
                        ),
                    },
                )
                return
        except Exception:
            continue


def send_os_toast_notification(alert: dict[str, Any]) -> str:
    """Fire a non-blocking cross-platform OS toast notification (Windows WinRT, macOS osascript, Linux notify-send)."""
    title = f"ROSHI KEISAKU [{(alert.get('severity') or 'HIGH').upper()}]"
    body = f"{alert.get('title') or 'Suspicious network activity'} — Choose Strike, Pass, or Not a Threat."

    try:
        if sys.platform == "win32":
            t_xml = (
                title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            )
            b_xml = (
                body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            )
            ps_script = (
                "$ErrorActionPreference='SilentlyContinue';"
                "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;"
                "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null;"
                f"$xml = New-Object Windows.Data.Xml.Dom.XmlDocument;"
                f"$xml.LoadXml('<toast scenario=\"alarm\"><visual><binding template=\"ToastGeneric\"><text>{t_xml}</text><text>{b_xml}</text></binding></visual></toast>');"
                "$toast = New-Object Windows.UI.Notifications.ToastNotification $xml;"
                "$appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';"
                "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast);"
            )
            subprocess.Popen(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return "windows_winrt_toast"

        if sys.platform == "darwin" and shutil.which("osascript"):
            script = f'display notification {json.dumps(body)} with title {json.dumps(title)} sound name "Glass"'
            subprocess.Popen(
                ["osascript", "-e", script],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return "macos_osascript"

        if sys.platform.startswith("linux"):
            if shutil.which("notify-send"):
                subprocess.Popen(
                    ["notify-send", "-u", "critical", "-a", "Roshi Server Manager", title, body],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return "linux_notify_send"
            if shutil.which("kdialog"):
                subprocess.Popen(
                    ["kdialog", "--title", title, "--passivepopup", body, "10"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return "linux_kdialog"
    except Exception:
        pass
    return "unavailable"


def spawn_keisaku_popup(cfg: ServerManagerConfig, alert: dict[str, Any]) -> tuple[bool, str]:
    """Spawn a cross-platform Tkinter always-on-top popup guaranteed visible on Windows, macOS, and Linux."""
    # On headless Linux without DISPLAY/WAYLAND_DISPLAY, skip GUI popup gracefully
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return (False, "headless_no_display")

    try:
        tmp_dir = cfg.state_dir / "popups"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        # Prune stale popup JSON files older than 1 hour
        now = time.time()
        for old in tmp_dir.glob("alert-*.json"):
            try:
                if now - old.stat().st_mtime > 3600:
                    old.unlink(missing_ok=True)
            except Exception:
                pass

        alert_file = tmp_dir / f"alert-{alert['alert_id']}.json"
        alert_file.write_text(json.dumps(alert, indent=2, default=str), encoding="utf-8")

        py_exe = sys.executable
        if sys.platform == "win32":
            pyw = Path(py_exe).with_name("pythonw.exe")
            if pyw.exists():
                py_exe = str(pyw)

        repo_root = str(Path(__file__).resolve().parent.parent)
        env = dict(os.environ)
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = repo_root + (os.pathsep + existing_pp if existing_pp else "")

        cmd = [
            py_exe,
            "-m",
            "server_manager_mcp.keisaku",
            "--alert-file",
            str(alert_file),
            "--daemon-url",
            cfg.daemon_base_url,
        ]
        if cfg.daemon_token:
            env["ROSHI_SERVER_DAEMON_TOKEN"] = cfg.daemon_token

        cfg.logs_dir.mkdir(parents=True, exist_ok=True)
        popup_log = open(cfg.logs_dir / "popup.log", "ab")

        kwargs: dict[str, Any] = {
            "env": env,
            "stdout": popup_log,
            "stderr": subprocess.STDOUT,
            "stdin": subprocess.DEVNULL,
        }
        if sys.platform == "win32":
            # Explicitly force SW_SHOWNORMAL so inherited SW_HIDE from background daemons never hides the Tk window!
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 1  # SW_SHOWNORMAL
            kwargs["startupinfo"] = si
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            kwargs["start_new_session"] = True

        subprocess.Popen(cmd, **kwargs)
        popup_log.close()
        return (True, "tkinter_topmost")
    except Exception:
        return _os_fallback_notification(alert)


def _os_fallback_notification(alert: dict[str, Any]) -> tuple[bool, str]:
    title = f"ROSHI KEISAKU [{alert.get('severity', 'HIGH').upper()}]"
    body = f"{alert.get('title', '')} — Open Roshi Server Manager dashboard to Strike or Pass."
    try:
        if sys.platform == "darwin" and shutil.which("osascript"):
            script = f'display notification {json.dumps(body)} with title {json.dumps(title)}'
            subprocess.Popen(["osascript", "-e", script])
            return (True, "macos_osascript")
        if sys.platform.startswith("linux") and shutil.which("notify-send"):
            subprocess.Popen(["notify-send", "-u", "critical", title, body])
            return (True, "linux_notify_send")
    except Exception:
        pass
    return (False, "failed")


# ── Tkinter Always-On-Top Roshi Keisaku Warning Window ────────────────────────


def run_keisaku_popup_window(alert: dict[str, Any], daemon_url: str, token: str | None = None) -> int:
    """Display Roshi's unmistakable always-on-top Keisaku warning popup with Strike / Pass / Trust controls."""
    try:
        import tkinter as tk
    except Exception:
        _os_fallback_notification(alert)
        return 1

    sev = (alert.get("severity") or "high").upper()
    sev_colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#f59e0b",
        "LOW": "#38bdf8",
    }
    accent_sev = sev_colors.get(sev, "#ef4444")
    ui_font = "Segoe UI" if sys.platform == "win32" else ("Helvetica Neue" if sys.platform == "darwin" else "DejaVu Sans")
    mono_font = "Consolas" if sys.platform == "win32" else ("Menlo" if sys.platform == "darwin" else "DejaVu Sans Mono")

    root = tk.Tk()
    root.title(f"ROSHI'S KEISAKU WARNING — [{sev}]")
    root.configure(bg="#090f1b")
    root.attributes("-topmost", True)
    root.resizable(False, False)

    win_w, win_h = 640, 520
    screen_w = root.winfo_screenwidth()
    screen_h = root.winfo_screenheight()
    pos_x = max(20, (screen_w - win_w) // 2)
    pos_y = max(20, (screen_h - win_h) // 3)
    root.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")

    # Subtle pulsing alert border frame
    outer = tk.Frame(root, bg=accent_sev, padx=3, pady=3)
    outer.pack(fill="both", expand=True)

    inner = tk.Frame(outer, bg="#0b1322", padx=20, pady=16)
    inner.pack(fill="both", expand=True)

    # Top header with Zen Enso + Keisaku stick illustration
    header = tk.Frame(inner, bg="#0b1322")
    header.pack(fill="x", pady=(0, 12))

    logo_png = Path(__file__).resolve().parent.parent / "assets" / "logo.png"
    logo_img_ref = None
    if logo_png.exists():
        try:
            raw_img = tk.PhotoImage(file=str(logo_png))
            # 256x256 -> 64x64 crisp downsample using stdlib PhotoImage
            logo_img_ref = raw_img.subsample(4, 4)
            img_lbl = tk.Label(header, image=logo_img_ref, bg="#0b1322", bd=0)
            img_lbl.image = logo_img_ref  # type: ignore[attr-defined]
            img_lbl.pack(side="left", padx=(0, 14))
        except Exception:
            logo_img_ref = None

    if logo_img_ref is None:
        canvas = tk.Canvas(header, width=68, height=68, bg="#0b1322", highlightthickness=0)
        canvas.pack(side="left", padx=(0, 14))
        canvas.create_oval(8, 8, 60, 60, outline="#d4a853", width=4)
        canvas.create_line(14, 54, 56, 12, fill="#e5b869", width=7, capstyle="round")
        canvas.create_line(18, 50, 52, 16, fill="#9a6b24", width=2, capstyle="round")
        canvas.create_oval(47, 45, 61, 59, fill=accent_sev, outline="#0b1322", width=2)

    title_col = tk.Frame(header, bg="#0b1322")
    title_col.pack(side="left", fill="x", expand=True)

    badge_row = tk.Frame(title_col, bg="#0b1322")
    badge_row.pack(anchor="w")
    tk.Label(
        badge_row,
        text="  警策  ROSHI'S WATCH  ",
        bg="#1e293b",
        fg="#d4a853",
        font=(ui_font, 9, "bold"),
        padx=6,
        pady=2,
    ).pack(side="left", padx=(0, 8))
    tk.Label(
        badge_row,
        text=f" {sev} · {(alert.get('category') or 'threat').upper()} ",
        bg=accent_sev,
        fg="#ffffff",
        font=(ui_font, 9, "bold"),
        padx=6,
        pady=2,
    ).pack(side="left")

    tk.Label(
        title_col,
        text=alert.get("title") or "Suspicious Server or Network Activity!",
        bg="#0b1322",
        fg="#f8fafc",
        font=(ui_font, 13, "bold"),
        wraplength=490,
        justify="left",
        anchor="w",
    ).pack(anchor="w", pady=(6, 0))

    # Summary box
    summary_frame = tk.Frame(inner, bg="#111d33", highlightbackground="#263854", highlightthickness=1, padx=12, pady=10)
    summary_frame.pack(fill="x", pady=(0, 12))
    tk.Label(
        summary_frame,
        text=alert.get("summary") or "Roshi detected suspicious behavior that requires your attention.",
        bg="#111d33",
        fg="#dbe7f7",
        font=(ui_font, 10),
        wraplength=565,
        justify="left",
        anchor="w",
    ).pack(fill="x")

    # Offender details grid
    facts = tk.Frame(inner, bg="#0e182b", highlightbackground="#22324c", highlightthickness=1, padx=12, pady=10)
    facts.pack(fill="x", pady=(0, 12))

    rows = [
        ("Offender Process", f"{alert.get('process_name') or 'unknown'}  (PID: {alert.get('pid') or 'n/a'})"),
        ("Executable Path", alert.get("exe_path") or "(not accessible / synthetic)"),
        (
            "Network Endpoint",
            f"Local {alert.get('local_addr') or '-'}:{alert.get('local_port') or '-'}   →   "
            f"Remote {alert.get('remote_addr') or '-'}:{alert.get('remote_port') or '-'}  ({alert.get('exposure') or 'unknown'})",
        ),
    ]
    for label_txt, val_txt in rows:
        r = tk.Frame(facts, bg="#0e182b")
        r.pack(fill="x", pady=2)
        tk.Label(r, text=f"{label_txt}:", bg="#0e182b", fg="#8ea0b8", font=(ui_font, 9, "bold"), width=17, anchor="w").pack(side="left")
        tk.Label(
            r,
            text=val_txt,
            bg="#0e182b",
            fg="#e2e8f0",
            font=(mono_font, 9),
            wraplength=425,
            justify="left",
            anchor="w",
        ).pack(side="left", fill="x", expand=True)

    # Zen flavor line + firewall option
    tk.Label(
        inner,
        text="\"When a monk nods off on the cushion, the keisaku wakes them up. What is your judgment?\"",
        bg="#0b1322",
        fg="#d4a853",
        font=(ui_font, 9, "italic"),
        anchor="w",
    ).pack(fill="x", pady=(0, 8))

    fw_var = tk.BooleanVar(value=False)
    tk.Checkbutton(
        inner,
        text="Also block offender via OS firewall on Strike (Windows Firewall / macOS ALF / Linux ufw·firewalld)",
        variable=fw_var,
        bg="#0b1322",
        fg="#cbd5e1",
        selectcolor="#162235",
        activebackground="#0b1322",
        activeforeground="#ffffff",
        font=(ui_font, 9),
    ).pack(anchor="w", pady=(0, 12))

    status_var = tk.StringVar(value="")
    status_lbl = tk.Label(inner, textvariable=status_var, bg="#0b1322", fg="#38bdf8", font=(ui_font, 9, "bold"))
    status_lbl.pack(fill="x", pady=(0, 8))

    buttons_frame = tk.Frame(inner, bg="#0b1322")
    buttons_frame.pack(fill="x")

    btn_refs: list[tk.Button] = []

    def send_decision(decision: str) -> None:
        for b in btn_refs:
            b.configure(state="disabled")
        status_var.set("Sending judgment to Roshi's Server Manager...")
        root.update_idletasks()

        def _worker() -> None:
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            verify = build_client_ssl_context()
            urls = [daemon_url.rstrip("/")]
            if "http://127.0.0.1:8790" not in urls:
                urls.append("http://127.0.0.1:8790")
            ok = False
            msg = "Could not reach daemon"
            for base in urls:
                try:
                    with httpx.Client(timeout=8.0, trust_env=False, verify=verify) as client:
                        resp = client.post(
                            f"{base}/api/v1/alerts/{alert['alert_id']}/resolve",
                            json={"decision": decision, "block_firewall": bool(fw_var.get()), "dry_run": False},
                            headers=headers,
                        )
                    ok = resp.status_code < 400
                    msg = (
                        "Keisaku struck! Forensic snapshot captured."
                        if decision == "strike"
                        else ("Allowed to pass (snoozed)." if decision == "pass" else "Marked not a threat & allowlisted.")
                    )
                    if not ok:
                        msg = f"Daemon returned {resp.status_code}: {resp.text[:140]}"
                    break
                except Exception as exc:
                    ok = False
                    msg = f"Could not reach daemon: {exc}"

            def _finish() -> None:
                status_var.set(msg)
                status_lbl.configure(fg="#34d399" if ok else "#f87171")
                root.after(1100 if ok else 2600, root.destroy)

            root.after(0, _finish)

        threading.Thread(target=_worker, daemon=True).start()

    b_strike = tk.Button(
        buttons_frame,
        text="STRIKE WITH KEISAKU\n(Kill + Forensics)",
        command=lambda: send_decision("strike"),
        bg="#dc2626",
        fg="#ffffff",
        activebackground="#b91c1c",
        activeforeground="#ffffff",
        font=("Segoe UI", 10, "bold"),
        relief="flat",
        padx=14,
        pady=10,
        cursor="hand2",
    )
    b_strike.pack(side="left", expand=True, fill="x", padx=(0, 8))

    b_pass = tk.Button(
        buttons_frame,
        text="LET IT PASS\n(Snooze Alert)",
        command=lambda: send_decision("pass"),
        bg="#334155",
        fg="#f8fafc",
        activebackground="#475569",
        activeforeground="#ffffff",
        font=("Segoe UI", 10, "bold"),
        relief="flat",
        padx=12,
        pady=10,
        cursor="hand2",
    )
    b_pass.pack(side="left", expand=True, fill="x", padx=(0, 8))

    b_trust = tk.Button(
        buttons_frame,
        text="NOT A THREAT\n(Trust / Allowlist)",
        command=lambda: send_decision("not_a_threat"),
        bg="#059669",
        fg="#ffffff",
        activebackground="#047857",
        activeforeground="#ffffff",
        font=("Segoe UI", 10, "bold"),
        relief="flat",
        padx=12,
        pady=10,
        cursor="hand2",
    )
    b_trust.pack(side="left", expand=True, fill="x")
    btn_refs.extend([b_strike, b_pass, b_trust])

    footer = tk.Frame(inner, bg="#0b1322")
    footer.pack(fill="x", pady=(10, 0))
    tk.Button(
        footer,
        text="Open Live Dashboard",
        command=lambda: webbrowser.open(daemon_url),
        bg="#0b1322",
        fg="#38bdf8",
        activebackground="#162235",
        activeforeground="#7dd3fc",
        relief="flat",
        font=("Segoe UI", 9, "underline"),
        cursor="hand2",
    ).pack(side="left")

    def _turn_off_keisaku() -> None:
        try:
            from tkinter import messagebox

            if not messagebox.askyesno(
                "Turn Off Keisaku Alerts",
                "Turn off Roshi's Watch (Keisaku) security monitoring & alerts?\n\n"
                "Server & port management will keep working normally, and you can turn Keisaku back on anytime in the Dashboard.",
                parent=root,
            ):
                return
        except Exception:
            pass
        for b in btn_refs:
            b.configure(state="disabled")
        status_var.set("Turning off Keisaku security alerts...")
        root.update_idletasks()

        def _worker() -> None:
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            verify = build_client_ssl_context()
            urls = [daemon_url.rstrip("/")]
            if "http://127.0.0.1:8790" not in urls:
                urls.append("http://127.0.0.1:8790")
            ok = False
            msg = "Could not reach daemon"
            for base in urls:
                try:
                    with httpx.Client(timeout=8.0, trust_env=False, verify=verify) as client:
                        resp = client.post(
                            f"{base}/api/v1/keisaku/toggle",
                            json={"enabled": False},
                            headers=headers,
                        )
                    ok = resp.status_code < 400
                    msg = (
                        "Keisaku turned off. Re-enable anytime in the Dashboard."
                        if ok
                        else f"Daemon returned {resp.status_code}: {resp.text[:140]}"
                    )
                    break
                except Exception as exc:
                    ok = False
                    msg = f"Could not reach daemon: {exc}"

            def _finish() -> None:
                status_var.set(msg)
                status_lbl.configure(fg="#34d399" if ok else "#f87171")
                root.after(1300 if ok else 2600, root.destroy)

            root.after(0, _finish)

        threading.Thread(target=_worker, daemon=True).start()

    b_off = tk.Button(
        footer,
        text="Turn Off Keisaku Alerts",
        command=_turn_off_keisaku,
        bg="#162235",
        fg="#cbd5e1",
        activebackground="#334155",
        activeforeground="#ffffff",
        relief="flat",
        font=("Segoe UI", 8, "bold"),
        padx=8,
        pady=3,
        cursor="hand2",
    )
    b_off.pack(side="left", padx=(12, 0))
    btn_refs.append(b_off)
    tk.Label(footer, text=f"Alert ID: {alert.get('alert_id')}", bg="#0b1322", fg="#64748b", font=("Consolas", 8)).pack(side="right")

    # Gentle border pulse to make it unmistakably noticeable
    pulse_state = {"bright": True}

    def _pulse() -> None:
        pulse_state["bright"] = not pulse_state["bright"]
        outer.configure(bg=accent_sev if pulse_state["bright"] else "#d4a853")
        root.after(750, _pulse)

    # Force visible, topmost, and foreground across Windows, macOS, and Linux
    def _bring_to_front() -> None:
        try:
            root.deiconify()
            root.state("normal")
            root.attributes("-topmost", True)
            root.lift()
            root.focus_force()
            if sys.platform == "win32":
                import ctypes

                user32 = ctypes.windll.user32
                root.update_idletasks()
                hwnd = user32.GetParent(root.winfo_id()) or root.winfo_id()
                # SW_RESTORE = 9; HWND_TOPMOST = -1; SWP_NOSIZE|SWP_NOMOVE|SWP_SHOWWINDOW = 0x0043
                user32.ShowWindow(hwnd, 9)
                user32.SetWindowPos(hwnd, -1, 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0040)
                user32.BringWindowToTop(hwnd)
                user32.SetForegroundWindow(hwnd)
            elif sys.platform == "darwin" and shutil.which("osascript"):
                subprocess.Popen(
                    ["osascript", "-e", 'tell application "System Events" to set frontmost of first process whose unix id is ' + str(os.getpid()) + " to true"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        except Exception:
            pass

    _bring_to_front()
    root.after(160, _bring_to_front)
    root.after(750, _pulse)
    try:
        root.bell()
    except Exception:
        pass
    root.mainloop()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Roshi's Keisaku Desktop Alert Popup")
    parser.add_argument("--alert-file", required=True)
    parser.add_argument("--daemon-url", default="https://roshi.servers.local")
    args = parser.parse_args()

    p = Path(args.alert_file)
    if not p.exists():
        return 1
    alert = json.loads(p.read_text(encoding="utf-8"))
    token = os.environ.get("ROSHI_SERVER_DAEMON_TOKEN") or None
    rc = run_keisaku_popup_window(alert, args.daemon_url, token=token)
    try:
        p.unlink(missing_ok=True)
    except Exception:
        pass
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
