"""Native chromeless desktop app launcher, PWA manifest/SW, and local app installer for Roshi's Server Manager.

Zero third-party dependencies (pure Python stdlib). Implements Rule 12:
  - Prefers launching an already-installed local PWA or Roshi Desktop App shortcut.
  - Otherwise launches Edge/Chrome/Brave/Chromium in chromeless `--app=` mode (1120x840 centered,
    briefly promoted to foreground then released with HWND_NOTOPMOST).
  - Detects isolated Windows desktops (e.g., exebox-*) and delegates to the live local daemon
    on the user's real Default desktop via POST /api/v1/app/open.
  - Provides PWA manifest, minimal Service Worker, and the sleek Roshi install popup widget.
"""

from __future__ import annotations

import datetime as dt
import html
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

APP_NAME = "Roshi's Server Manager"
APP_SHORT_NAME = "Roshi Servers"
APP_DESCRIPTION = (
    "Local-first server & port manager, HTTPS reverse proxy, live network traffic monitor, "
    "and Keisaku security guardian."
)
CANONICAL_HOSTNAME = "roshi.servers.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}/"

SERVICE_WORKER_JS = """// Roshi Local Desktop App — Minimal PWA Service Worker
self.addEventListener('install', (event) => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', (event) => {
  // Pass-through network fetch so live local daemon state is never served stale.
  return;
});
"""


def _is_loopback_ip_str(ip: str | None) -> bool:
    raw = (ip or "").strip()
    if not raw:
        return False
    if raw.lower() == "localhost":
        return True
    if raw.startswith("::ffff:"):
        raw = raw[len("::ffff:") :]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        return ipaddress.ip_address(raw).is_loopback
    except ValueError:
        return False


def is_loopback_request(client_ip: str | None, headers: Any = None) -> bool:
    """Return True only if both TCP peer and any proxy-forwarded headers are loopback."""
    if not _is_loopback_ip_str(client_ip):
        return False
    if headers is not None:
        try:
            xff = str(headers.get("X-Forwarded-For") or "").strip()
            xri = str(headers.get("X-Real-IP") or "").strip()
        except Exception:
            xff = ""
            xri = ""
        if xff:
            first_hop = xff.split(",", 1)[0].strip()
            if first_hop and not _is_loopback_ip_str(first_hop):
                return False
        if xri and not _is_loopback_ip_str(xri):
            return False
    return True


def _restrict_file_permissions(path: Path) -> None:
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _state_file(state_dir: Path | str) -> Path:
    return Path(state_dir).expanduser().resolve() / "app_install.json"


def _load_install_state(state_dir: Path | str) -> dict[str, Any]:
    path = _state_file(state_dir)
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def _save_install_state(state_dir: Path | str, data: dict[str, Any]) -> Path:
    path = _state_file(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    _restrict_file_permissions(tmp)
    tmp.replace(path)
    _restrict_file_permissions(path)
    return path


def _normalize_text(text: str) -> str:
    cleaned = re.sub(r"['’`]", "", (text or "").lower())
    cleaned = re.sub(r"[^a-z0-9.]+", " ", cleaned)
    return " ".join(cleaned.split())


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    if not slug:
        slug = "app"
    if not slug.startswith("roshi-"):
        slug = f"roshi-{slug}"
    return slug


def _matches_app_name(candidate: str, app_name: str, short_name: str, canonical_hostname: str) -> bool:
    cand_norm = _normalize_text(candidate)
    if not cand_norm:
        return False
    targets = [
        _normalize_text(app_name),
        _normalize_text(short_name),
        (canonical_hostname or "").strip().lower(),
    ]
    for tgt in targets:
        if tgt and (cand_norm == tgt or tgt in cand_norm):
            return True
    return False


def get_desktop_session_info() -> dict[str, Any]:
    """Detect whether the current process runs on the interactive Default desktop (vs exebox-* / headless)."""
    info: dict[str, Any] = {
        "os": sys.platform,
        "desktop_name": "Default",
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
                        f"Process is running inside an isolated Windows desktop ('{dname}'), "
                        "so GUI windows spawned here cannot appear on your main Default desktop."
                    )
        except Exception:
            pass
    elif sys.platform.startswith("linux") and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        info["desktop_name"] = "headless"
        info["is_interactive_default"] = False
        info["warning"] = "No DISPLAY/WAYLAND_DISPLAY detected (headless Linux session)."
    return info


def find_app_mode_browser() -> tuple[str | None, str]:
    """Locate Edge/Chrome/Brave/Chromium supporting chromeless `--app=<url>` windows."""
    if sys.platform == "win32":
        candidates = [
            (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "Microsoft Edge"),
            (r"C:\Program Files\Microsoft\Edge\Application\msedge.exe", "Microsoft Edge"),
            (r"C:\Program Files\Google\Chrome\Application\chrome.exe", "Google Chrome"),
            (r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe", "Google Chrome"),
            (str(Path.home() / r"AppData\Local\Google\Chrome\Application\chrome.exe"), "Google Chrome"),
            (r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe", "Brave"),
            (str(Path.home() / r"AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe"), "Brave"),
        ]
        for exe, label in candidates:
            if Path(exe).exists():
                return (exe, label)
    elif sys.platform == "darwin":
        candidates = [
            ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "Google Chrome"),
            ("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "Microsoft Edge"),
            ("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser", "Brave"),
            ("/Applications/Chromium.app/Contents/MacOS/Chromium", "Chromium"),
        ]
        for exe, label in candidates:
            if Path(exe).exists():
                return (exe, label)
    else:
        for bin_name, label in (
            ("google-chrome", "Google Chrome"),
            ("google-chrome-stable", "Google Chrome"),
            ("chromium", "Chromium"),
            ("chromium-browser", "Chromium"),
            ("microsoft-edge", "Microsoft Edge"),
            ("microsoft-edge-stable", "Microsoft Edge"),
            ("brave-browser", "Brave"),
        ):
            found = shutil.which(bin_name)
            if found:
                return (found, label)
    return (None, "")


def find_installed_pwa_or_app(
    app_name: str,
    short_name: str,
    canonical_hostname: str,
    state_dir: Path | str,
) -> dict[str, Any]:
    """Detect whether a local PWA or Roshi Desktop App shortcut is already installed on this OS."""
    saved = _load_install_state(state_dir)
    dismissed = bool(saved.get("dismissed", False))
    canonical_url = f"https://{canonical_hostname}/"
    base_result: dict[str, Any] = {
        "installed": False,
        "shortcut_path": "",
        "kind": "none",
        "dismissed": dismissed,
        "app_name": app_name,
        "short_name": short_name,
        "canonical_hostname": canonical_hostname,
        "canonical_url": canonical_url,
        "browser": str(saved.get("browser") or ""),
    }

    # (a) Recorded shortcut in app_install.json (verified on disk)
    for key in ("shortcut_path", "start_menu_shortcut", "desktop_shortcut", "app_path"):
        raw_p = str(saved.get(key) or "").strip()
        if raw_p:
            p = Path(raw_p)
            if p.exists():
                kind = str(saved.get("kind") or "roshi_desktop_app")
                if kind not in ("installed_pwa", "roshi_desktop_app"):
                    kind = "roshi_desktop_app"
                return {
                    **base_result,
                    "installed": True,
                    "shortcut_path": str(p),
                    "kind": kind,
                    "source": "app_install_json",
                    "installed_at": str(saved.get("installed_at") or ""),
                }

    # (b) Windows Start Menu & Desktop .lnk scan
    if sys.platform == "win32":
        appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
        userprofile = Path(os.environ.get("USERPROFILE") or Path.home())
        programs = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs"
        search_dirs = [
            (programs / "Chrome Apps", "installed_pwa"),
            (programs / "Edge Apps", "installed_pwa"),
            (programs / "Roshi Apps", "roshi_desktop_app"),
            (programs, "installed_pwa"),
            (userprofile / "Desktop", "roshi_desktop_app"),
        ]
        for folder, kind in search_dirs:
            if not folder.exists() or not folder.is_dir():
                continue
            try:
                for entry in folder.iterdir():
                    if entry.suffix.lower() == ".lnk" and _matches_app_name(
                        entry.stem, app_name, short_name, canonical_hostname
                    ):
                        return {
                            **base_result,
                            "installed": True,
                            "shortcut_path": str(entry),
                            "kind": kind,
                            "source": str(folder),
                        }
            except OSError:
                continue

    # (c) macOS ~/Applications & Chrome Apps.localized
    elif sys.platform == "darwin":
        home = Path.home()
        candidates = [
            (home / "Applications" / "Chrome Apps.localized" / f"{app_name}.app", "installed_pwa"),
            (home / "Applications" / "Chrome Apps.localized" / f"{short_name}.app", "installed_pwa"),
            (home / "Applications" / "Edge Apps.localized" / f"{app_name}.app", "installed_pwa"),
            (home / "Applications" / f"{app_name}.app", "roshi_desktop_app"),
            (home / "Applications" / f"{short_name}.app", "roshi_desktop_app"),
        ]
        for cand, kind in candidates:
            if cand.exists():
                return {
                    **base_result,
                    "installed": True,
                    "shortcut_path": str(cand),
                    "kind": kind,
                    "source": str(cand.parent),
                }
        for folder, kind in (
            (home / "Applications" / "Chrome Apps.localized", "installed_pwa"),
            (home / "Applications", "roshi_desktop_app"),
        ):
            if folder.exists() and folder.is_dir():
                try:
                    for entry in folder.iterdir():
                        if entry.suffix.lower() == ".app" and _matches_app_name(
                            entry.stem, app_name, short_name, canonical_hostname
                        ):
                            return {
                                **base_result,
                                "installed": True,
                                "shortcut_path": str(entry),
                                "kind": kind,
                                "source": str(folder),
                            }
                except OSError:
                    continue

    # (d) Linux ~/.local/share/applications/*.desktop
    else:
        apps_dir = Path.home() / ".local" / "share" / "applications"
        slug = _slugify(short_name or app_name)
        direct = apps_dir / f"{slug}.desktop"
        if direct.exists():
            return {
                **base_result,
                "installed": True,
                "shortcut_path": str(direct),
                "kind": "roshi_desktop_app",
                "source": str(apps_dir),
            }
        if apps_dir.exists() and apps_dir.is_dir():
            try:
                for entry in apps_dir.iterdir():
                    if entry.suffix.lower() != ".desktop":
                        continue
                    if _matches_app_name(entry.stem, app_name, short_name, canonical_hostname):
                        return {
                            **base_result,
                            "installed": True,
                            "shortcut_path": str(entry),
                            "kind": "roshi_desktop_app",
                            "source": str(apps_dir),
                        }
                    try:
                        txt = entry.read_text(encoding="utf-8", errors="ignore")
                        if canonical_hostname.lower() in txt.lower():
                            kind = "installed_pwa" if "chrome-" in entry.stem.lower() or "msedge-" in entry.stem.lower() else "roshi_desktop_app"
                            return {
                                **base_result,
                                "installed": True,
                                "shortcut_path": str(entry),
                                "kind": kind,
                                "source": str(apps_dir),
                            }
                    except OSError:
                        continue
            except OSError:
                pass

    return base_result


def get_app_install_status(
    *,
    app_name: str = APP_NAME,
    short_name: str = APP_SHORT_NAME,
    canonical_hostname: str = CANONICAL_HOSTNAME,
    state_dir: Path | str,
) -> dict[str, Any]:
    """Return full local desktop app / PWA installation status for UI & API."""
    found = find_installed_pwa_or_app(app_name, short_name, canonical_hostname, state_dir)
    exe, browser_name = find_app_mode_browser()
    return {
        **found,
        "browser_available": bool(exe),
        "browser_name": browser_name or found.get("browser") or "",
        "desktop_session": get_desktop_session_info(),
        "platform": sys.platform,
    }


def dismiss_app_install_prompt(state_dir: Path | str, *, dismissed: bool = True) -> dict[str, Any]:
    """Persist the user's 'Not now' dismissal preference in app_install.json."""
    cur = _load_install_state(state_dir)
    cur["dismissed"] = bool(dismissed)
    if dismissed:
        cur["dismissed_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    path = _save_install_state(state_dir, cur)
    return {"status": "ok", "dismissed": bool(dismissed), "state_file": str(path)}


def _wrap_png_as_ico(png_bytes: bytes) -> bytes:
    """Wrap PNG bytes inside a valid Windows 32-bit PNG-in-ICO container (pure stdlib)."""
    w, h = 256, 256
    if len(png_bytes) >= 24 and png_bytes[:8] == b"\x89PNG\r\n\x1a\n":
        try:
            w, h = struct.unpack(">II", png_bytes[16:24])
        except struct.error:
            w, h = 256, 256
    w_byte = 0 if (w <= 0 or w >= 256) else int(w)
    h_byte = 0 if (h <= 0 or h >= 256) else int(h)
    header = struct.pack("<HHH", 0, 1, 1)  # Reserved=0, Type=1 (ICO), Count=1
    entry = struct.pack(
        "<BBBBHHII",
        w_byte,
        h_byte,
        0,  # ColorCount
        0,  # Reserved
        1,  # Planes
        32,  # BitCount
        len(png_bytes),
        22,  # ImageOffset (6 + 16)
    )
    return header + entry + png_bytes


def _convert_logo_to_ico(logo_path: Path, ico_path: Path) -> Path | None:
    """Convert assets/logo.png to a crisp 256x256 .ico file using zero third-party packages."""
    if not logo_path.exists() or not logo_path.is_file():
        return None
    ico_path.parent.mkdir(parents=True, exist_ok=True)
    png_bytes = logo_path.read_bytes()

    # On Windows, downscale >256px PNGs cleanly to 256x256 via System.Drawing before ICO wrapping
    w, h = 0, 0
    if len(png_bytes) >= 24 and png_bytes[:8] == b"\x89PNG\r\n\x1a\n":
        try:
            w, h = struct.unpack(">II", png_bytes[16:24])
        except struct.error:
            w, h = 0, 0

    if sys.platform == "win32" and (w > 256 or h > 256):
        tmp_png = ico_path.with_suffix(".256.png")
        ps_src = str(logo_path).replace("'", "''")
        ps_dst = str(tmp_png).replace("'", "''")
        ps_script = (
            "Add-Type -AssemblyName System.Drawing; "
            f"$img = [System.Drawing.Image]::FromFile('{ps_src}'); "
            "$bmp = New-Object System.Drawing.Bitmap(256, 256); "
            "$g = [System.Drawing.Graphics]::FromImage($bmp); "
            "$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic; "
            "$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality; "
            "$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality; "
            "$g.Clear([System.Drawing.Color]::Transparent); "
            "$g.DrawImage($img, 0, 0, 256, 256); "
            f"$bmp.Save('{ps_dst}', [System.Drawing.Imaging.ImageFormat]::Png); "
            "$g.Dispose(); $bmp.Dispose(); $img.Dispose();"
        )
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                capture_output=True,
                timeout=12.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res.returncode == 0 and tmp_png.exists() and tmp_png.stat().st_size > 0:
                png_bytes = tmp_png.read_bytes()
        except Exception:
            pass
        finally:
            try:
                tmp_png.unlink(missing_ok=True)
            except OSError:
                pass

    ico_path.write_bytes(_wrap_png_as_ico(png_bytes))
    return ico_path


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _create_windows_shortcut(
    lnk_path: Path,
    *,
    target_exe: str,
    arguments: str,
    icon_path: Path | None,
    description: str,
) -> None:
    lnk_path.parent.mkdir(parents=True, exist_ok=True)
    icon_loc = f"{icon_path},0" if (icon_path and icon_path.exists()) else f"{target_exe},0"
    work_dir = str(Path(target_exe).parent)
    ps_script = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$sc = $ws.CreateShortcut({_ps_quote(str(lnk_path))}); "
        f"$sc.TargetPath = {_ps_quote(target_exe)}; "
        f"$sc.Arguments = {_ps_quote(arguments)}; "
        f"$sc.WorkingDirectory = {_ps_quote(work_dir)}; "
        f"$sc.Description = {_ps_quote(description)}; "
        f"$sc.IconLocation = {_ps_quote(icon_loc)}; "
        "$sc.Save();"
    )
    res = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=15.0,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if res.returncode != 0:
        raise RuntimeError(f"Failed to create Windows shortcut {lnk_path}: {(res.stderr or res.stdout).strip()}")


def install_local_desktop_app(
    *,
    app_name: str = APP_NAME,
    short_name: str = APP_SHORT_NAME,
    canonical_hostname: str = CANONICAL_HOSTNAME,
    port: int = 8790,
    logo_path: Path | str,
    state_dir: Path | str,
    create_desktop_shortcut: bool = True,
) -> dict[str, Any]:
    """Install OS-native Start Menu / Desktop / Applications shortcut for this Roshi Local Desktop App."""
    state_root = Path(state_dir).expanduser().resolve()
    state_root.mkdir(parents=True, exist_ok=True)
    logo = Path(logo_path).expanduser().resolve()
    canonical_url = f"https://{canonical_hostname}/"

    exe, browser_name = find_app_mode_browser()
    if not exe:
        return {
            "status": "error",
            "installed": False,
            "error": "No Chromium-based browser (Microsoft Edge, Google Chrome, Brave, or Chromium) was found.",
            "canonical_url": canonical_url,
        }

    profile_dir = state_root / "desktop_app_profile"
    profile_dir.mkdir(parents=True, exist_ok=True)
    app_args = (
        f"--app={canonical_url} "
        f'--user-data-dir="{profile_dir}" '
        "--window-size=1120,840 "
        "--no-proxy-server"
    )

    shortcut_path = ""
    start_menu_shortcut = ""
    desktop_shortcut = ""
    icon_out = ""

    if sys.platform == "win32":
        ico_file = _convert_logo_to_ico(logo, state_root / "app_icon.ico")
        icon_out = str(ico_file) if ico_file else ""
        appdata = Path(os.environ.get("APPDATA") or (Path.home() / "AppData" / "Roaming"))
        userprofile = Path(os.environ.get("USERPROFILE") or Path.home())
        sm_lnk = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Roshi Apps" / f"{app_name}.lnk"
        _create_windows_shortcut(
            sm_lnk,
            target_exe=exe,
            arguments=app_args,
            icon_path=ico_file,
            description=f"{app_name} — Local Desktop App ({canonical_url})",
        )
        start_menu_shortcut = str(sm_lnk)
        shortcut_path = start_menu_shortcut
        if create_desktop_shortcut:
            desk_lnk = userprofile / "Desktop" / f"{app_name}.lnk"
            _create_windows_shortcut(
                desk_lnk,
                target_exe=exe,
                arguments=app_args,
                icon_path=ico_file,
                description=f"{app_name} — Local Desktop App ({canonical_url})",
            )
            desktop_shortcut = str(desk_lnk)

    elif sys.platform == "darwin":
        bundle = Path.home() / "Applications" / f"{app_name}.app"
        macos_dir = bundle / "Contents" / "MacOS"
        res_dir = bundle / "Contents" / "Resources"
        macos_dir.mkdir(parents=True, exist_ok=True)
        res_dir.mkdir(parents=True, exist_ok=True)
        if logo.exists():
            shutil.copy2(logo, res_dir / "icon.png")
            icon_out = str(res_dir / "icon.png")
        launcher = macos_dir / "launch"
        launcher.write_text(
            "#!/bin/sh\n"
            f'exec "{exe}" --app="{canonical_url}" '
            f'--user-data-dir="{profile_dir}" '
            "--window-size=1120,840 --no-proxy-server\n",
            encoding="utf-8",
        )
        os.chmod(launcher, 0o755)
        slug = _slugify(short_name or app_name)
        plist = bundle / "Contents" / "Info.plist"
        plist.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict>\n'
            f"  <key>CFBundleName</key><string>{html.escape(app_name)}</string>\n"
            f"  <key>CFBundleDisplayName</key><string>{html.escape(app_name)}</string>\n"
            f"  <key>CFBundleIdentifier</key><string>local.roshi.{html.escape(slug)}</string>\n"
            "  <key>CFBundleExecutable</key><string>launch</string>\n"
            "  <key>CFBundlePackageType</key><string>APPL</string>\n"
            "  <key>CFBundleVersion</key><string>1.0</string>\n"
            "</dict></plist>\n",
            encoding="utf-8",
        )
        shortcut_path = str(bundle)
        start_menu_shortcut = shortcut_path

    else:
        slug = _slugify(short_name or app_name)
        apps_dir = Path.home() / ".local" / "share" / "applications"
        apps_dir.mkdir(parents=True, exist_ok=True)
        desktop_file = apps_dir / f"{slug}.desktop"
        icon_val = str(logo) if logo.exists() else ""
        icon_out = icon_val
        desktop_file.write_text(
            "[Desktop Entry]\n"
            "Version=1.0\n"
            "Type=Application\n"
            f"Name={app_name}\n"
            f"Comment={app_name} Local Desktop App ({canonical_url})\n"
            f'Exec="{exe}" --app={canonical_url} --user-data-dir="{profile_dir}" --window-size=1120,840 --no-proxy-server\n'
            f"Icon={icon_val}\n"
            "Terminal=false\n"
            "Categories=Network;Utility;\n"
            f"StartupWMClass={canonical_hostname}\n",
            encoding="utf-8",
        )
        os.chmod(desktop_file, 0o755)
        shortcut_path = str(desktop_file)
        start_menu_shortcut = shortcut_path

    record = {
        "installed": True,
        "dismissed": False,
        "kind": "roshi_desktop_app",
        "app_name": app_name,
        "short_name": short_name,
        "canonical_hostname": canonical_hostname,
        "canonical_url": canonical_url,
        "port": int(port),
        "browser": browser_name,
        "shortcut_path": shortcut_path,
        "start_menu_shortcut": start_menu_shortcut,
        "desktop_shortcut": desktop_shortcut,
        "icon_path": icon_out,
        "installed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    state_file = _save_install_state(state_root, record)
    return {
        "status": "ok",
        **record,
        "state_file": str(state_file),
    }


def _hostname_resolves(hostname: str) -> bool:
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except OSError:
        return False


def _win32_promote_app_window(title_markers: list[str]) -> None:
    """Center the desktop app window (1120x840) and briefly bring to foreground, then release HWND_NOTOPMOST."""
    if sys.platform != "win32":
        return
    markers = [m.upper() for m in title_markers if m]
    if not markers:
        return
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        for _ in range(32):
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
                upper = buf.value.upper()
                if any(mk in upper for mk in markers):
                    found.append(hwnd)
                return True

            user32.EnumWindows(EnumWindowsProc(_cb), 0)
            if found:
                hwnd = found[0]
                sw = user32.GetSystemMetrics(0)
                sh = user32.GetSystemMetrics(1)
                w = min(1120, max(760, sw - 80))
                h = min(840, max(680, sh - 80))
                x = max(20, (sw - w) // 2)
                y = max(20, (sh - h) // 2)
                fg = user32.GetForegroundWindow()
                fg_tid = user32.GetWindowThreadProcessId(fg, None) if fg else 0
                cur_tid = ctypes.windll.kernel32.GetCurrentThreadId()
                attached = False
                if fg_tid and fg_tid != cur_tid:
                    attached = bool(user32.AttachThreadInput(fg_tid, cur_tid, True))
                try:
                    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                    # Briefly promote with HWND_TOPMOST then immediately release with HWND_NOTOPMOST
                    user32.SetWindowPos(hwnd, -1, x, y, w, h, 0x0040)
                    user32.SetWindowPos(hwnd, -2, 0, 0, 0, 0, 0x0043)
                    user32.BringWindowToTop(hwnd)
                    user32.SetForegroundWindow(hwnd)
                finally:
                    if attached:
                        user32.AttachThreadInput(fg_tid, cur_tid, False)
                return
    except Exception:
        pass


def _promote_app_window(proc_pid: int | None, title_markers: list[str]) -> None:
    if sys.platform == "win32":
        _win32_promote_app_window(title_markers)
        return
    if sys.platform == "darwin" and proc_pid and shutil.which("osascript"):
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
    elif sys.platform.startswith("linux") and title_markers:
        wmctrl = shutil.which("wmctrl")
        xdotool = shutil.which("xdotool")
        marker = title_markers[0]
        for _ in range(15):
            time.sleep(0.3)
            try:
                if wmctrl:
                    r = subprocess.run([wmctrl, "-a", marker], capture_output=True, timeout=2.0)
                    if r.returncode == 0:
                        return
                elif xdotool:
                    r = subprocess.run(
                        [xdotool, "search", "--name", marker, "windowactivate"],
                        capture_output=True,
                        timeout=2.0,
                    )
                    if r.returncode == 0:
                        return
            except Exception:
                return


def _delegate_open_via_daemon(
    *,
    port: int,
    canonical_url: str,
    bearer_token: str = "",
    prefer_https: bool = True,
    start_path: str = "/",
) -> dict[str, Any] | None:
    """Delegate launching the desktop app window to the live local daemon running on the Default desktop."""
    url = f"http://127.0.0.1:{int(port)}/api/v1/app/open"
    payload = json.dumps({"prefer_https": bool(prefer_https), "path": start_path or "/"}).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict):
                data["dashboard_url"] = canonical_url
                data["delegated_via_daemon"] = True
                return data
    except Exception:
        return None
    return None


def open_dashboard_window(
    *,
    app_name: str = APP_NAME,
    short_name: str = APP_SHORT_NAME,
    canonical_hostname: str = CANONICAL_HOSTNAME,
    port: int = 8790,
    state_dir: Path | str,
    ensure_daemon_fn: Callable[[], Any] | None = None,
    bearer_token: str = "",
    start_path: str = "/",
    prefer_https: bool = True,
    allow_daemon_delegate: bool = True,
    wait_for_promote: bool = False,
) -> dict[str, Any]:
    """Open the dashboard as an installed local PWA/Desktop App (preferred) or chromeless `--app=` window."""
    canonical_url = f"https://{canonical_hostname}/"

    # 1. Ensure the local daemon is running
    if ensure_daemon_fn is not None:
        try:
            ensure_daemon_fn()
        except Exception:
            pass

    # 2. If running inside an isolated Windows desktop (e.g., exebox-*), delegate to the live daemon on Default desktop
    desk = get_desktop_session_info()
    if not desk.get("is_interactive_default", True):
        if sys.platform == "win32" and allow_daemon_delegate:
            delegated = _delegate_open_via_daemon(
                port=port,
                canonical_url=canonical_url,
                bearer_token=bearer_token,
                prefer_https=prefer_https,
                start_path=start_path,
            )
            if delegated is not None:
                return delegated
        pwa_info = find_installed_pwa_or_app(app_name, short_name, canonical_hostname, state_dir)
        return {
            "status": "isolated_desktop",
            "launched": False,
            "launch_mode": "none",
            "installed": bool(pwa_info.get("installed")),
            "dashboard_url": canonical_url,
            "browser": "",
            "desktop_session": desk,
            "message": desk.get("warning") or "Cannot launch GUI from a non-interactive desktop session.",
        }

    # 3. Prefer launching an already-installed local PWA or Roshi Desktop App shortcut
    pwa = find_installed_pwa_or_app(app_name, short_name, canonical_hostname, state_dir)
    if pwa.get("installed") and pwa.get("shortcut_path") and Path(pwa["shortcut_path"]).exists():
        shortcut = pwa["shortcut_path"]
        try:
            proc_pid: int | None = None
            if sys.platform == "win32":
                os.startfile(shortcut)  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                proc = subprocess.Popen(
                    ["open", "-a", shortcut],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                )
                proc_pid = proc.pid
            else:
                gtk_launch = shutil.which("gtk-launch")
                if gtk_launch and shortcut.endswith(".desktop"):
                    proc = subprocess.Popen(
                        [gtk_launch, Path(shortcut).stem],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        stdin=subprocess.DEVNULL,
                        start_new_session=True,
                    )
                    proc_pid = proc.pid
                else:
                    exe, _ = find_app_mode_browser()
                    if not exe:
                        raise RuntimeError("No browser found to launch installed desktop app.")
                    proc = subprocess.Popen(
                        [exe, f"--app={canonical_url}", "--window-size=1120,840", "--no-proxy-server"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        stdin=subprocess.DEVNULL,
                        start_new_session=True,
                    )
                    proc_pid = proc.pid

            t = threading.Thread(
                target=_promote_app_window,
                args=(proc_pid, [app_name, short_name]),
                daemon=True,
            )
            t.start()
            if wait_for_promote:
                t.join(timeout=2.5)
            return {
                "status": "ok",
                "launched": True,
                "launch_mode": "installed_pwa",
                "installed": True,
                "installed_kind": pwa.get("kind", "installed_pwa"),
                "shortcut_path": shortcut,
                "dashboard_url": canonical_url,
                "browser": pwa.get("browser") or "installed_pwa",
            }
        except Exception as exc:
            # Fall through to chromeless browser launch if shortcut launch fails
            pwa_err = str(exc)
        else:
            pwa_err = ""
    else:
        pwa_err = ""

    # 4. Launch Edge/Chrome/Brave/Chromium in chromeless --app= mode (1120x840 centered)
    exe, browser_name = find_app_mode_browser()
    if not exe:
        return {
            "status": "no_browser",
            "launched": False,
            "launch_mode": "none",
            "installed": bool(pwa.get("installed")),
            "dashboard_url": canonical_url,
            "browser": "",
            "error": pwa_err or "No Chromium-based browser (Edge, Chrome, Brave, or Chromium) found.",
        }

    clean_path = "/" + (start_path or "/").lstrip("/")
    if prefer_https and _hostname_resolves(canonical_hostname):
        launch_url = f"https://{canonical_hostname}{clean_path}"
    else:
        launch_url = f"http://127.0.0.1:{int(port)}{clean_path}"

    profile_dir = Path(state_dir).expanduser().resolve() / "desktop_app_profile"
    profile_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        exe,
        f"--app={launch_url}",
        f"--user-data-dir={profile_dir}",
        "--window-size=1120,840",
        "--new-window",
        "--no-first-run",
        "--no-default-browser-check",
        "--no-proxy-server",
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
        kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0)
        )
    else:
        kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd, **kwargs)
        t = threading.Thread(
            target=_promote_app_window,
            args=(proc.pid, [app_name, short_name]),
            daemon=True,
        )
        t.start()
        if wait_for_promote:
            t.join(timeout=2.5)
        return {
            "status": "ok",
            "launched": True,
            "launch_mode": "chromeless_app",
            "installed": False,
            "dashboard_url": canonical_url,
            "browser": browser_name,
        }
    except Exception as exc:
        return {
            "status": "error",
            "launched": False,
            "launch_mode": "none",
            "installed": False,
            "dashboard_url": canonical_url,
            "browser": browser_name,
            "error": str(exc),
        }


def build_manifest_json(
    app_name: str = APP_NAME,
    short_name: str = APP_SHORT_NAME,
    description: str = APP_DESCRIPTION,
) -> dict[str, Any]:
    """Return a standards-compliant Web App Manifest for local PWA installation."""
    return {
        "name": app_name,
        "short_name": short_name,
        "description": description,
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#08101c",
        "theme_color": "#08101c",
        "icons": [
            {
                "src": "/assets/logo.png",
                "sizes": "512x512",
                "type": "image/png",
                "purpose": "any maskable",
            }
        ],
    }


def render_app_install_widget(app_name: str = APP_NAME, canonical_url: str = CANONICAL_URL) -> str:
    """Render Roshi-themed Local Desktop App / PWA install popup + subtle Install App pill."""
    esc_name = html.escape(app_name)
    esc_url = html.escape(canonical_url)
    js_name = json.dumps(app_name)
    js_dismiss_key = json.dumps(f"roshi_pwa_dismissed_{_slugify(app_name)}")

    return f"""
  <!-- Roshi Local Desktop App / PWA Install Widget -->
  <style>
    .roshi-pwa-pill {{
      display: none;
      align-items: center;
      gap: 6px;
      background: rgba(212, 168, 83, 0.16);
      color: #f2cc7c;
      border: 1px solid rgba(212, 168, 83, 0.48);
      border-radius: 999px;
      padding: 6px 12px;
      font-size: 12px;
      font-weight: 700;
      cursor: pointer;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      transition: filter 0.15s ease, transform 0.15s ease;
    }}
    .roshi-pwa-pill:hover {{ filter: brightness(1.12); transform: translateY(-1px); }}
    .roshi-pwa-pill.floating {{
      position: fixed;
      right: 18px;
      bottom: 18px;
      z-index: 9990;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45);
      backdrop-filter: blur(8px);
    }}
    .roshi-pwa-backdrop {{
      display: none;
      position: fixed;
      inset: 0;
      z-index: 9999;
      background: rgba(4, 9, 18, 0.74);
      backdrop-filter: blur(6px);
      align-items: center;
      justify-content: center;
      padding: 18px;
    }}
    .roshi-pwa-backdrop.open {{ display: flex; }}
    .roshi-pwa-card {{
      width: 100%;
      max-width: 470px;
      background: linear-gradient(165deg, #0f1b2e 0%, #08101c 100%);
      border: 1px solid rgba(212, 168, 83, 0.45);
      border-radius: 16px;
      padding: 22px 24px 20px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.65), 0 0 0 1px rgba(56, 189, 248, 0.12);
      color: #e6eef8;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }}
    .roshi-pwa-head {{
      display: flex;
      align-items: center;
      gap: 14px;
      margin-bottom: 12px;
    }}
    .roshi-pwa-head img {{
      width: 50px;
      height: 50px;
      object-fit: contain;
      flex: 0 0 auto;
    }}
    .roshi-pwa-badge {{
      display: inline-block;
      font-size: 10px;
      font-weight: 800;
      letter-spacing: 0.09em;
      text-transform: uppercase;
      color: #d4a853;
      background: rgba(212, 168, 83, 0.14);
      border: 1px solid rgba(212, 168, 83, 0.35);
      padding: 2px 8px;
      border-radius: 999px;
      margin-bottom: 5px;
    }}
    .roshi-pwa-title {{
      margin: 0;
      font-size: 17px;
      line-height: 1.28;
      font-weight: 750;
      color: #f3f7fd;
    }}
    .roshi-pwa-body {{
      margin: 0 0 14px;
      font-size: 13px;
      line-height: 1.52;
      color: #9bb0ca;
    }}
    .roshi-pwa-url {{
      display: inline-block;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: #38bdf8;
      background: rgba(56, 189, 248, 0.1);
      border: 1px solid rgba(56, 189, 248, 0.25);
      border-radius: 6px;
      padding: 2px 7px;
    }}
    .roshi-pwa-msg {{
      min-height: 18px;
      font-size: 12.5px;
      font-weight: 600;
      color: #38bdf8;
      margin-bottom: 12px;
    }}
    .roshi-pwa-actions {{
      display: flex;
      gap: 10px;
      justify-content: flex-end;
      flex-wrap: wrap;
    }}
    .roshi-pwa-btn-gold {{
      background: linear-gradient(135deg, #d4a853, #b5842e);
      color: #08101c;
      border: 1px solid #f0cb7a;
      border-radius: 9px;
      padding: 9px 16px;
      font-size: 13px;
      font-weight: 750;
      cursor: pointer;
    }}
    .roshi-pwa-btn-gold:hover {{ filter: brightness(1.08); }}
    .roshi-pwa-btn-gold:disabled {{ opacity: 0.55; cursor: wait; }}
    .roshi-pwa-btn-ghost {{
      background: #142238;
      color: #c5d4e8;
      border: 1px solid #283c58;
      border-radius: 9px;
      padding: 9px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }}
    .roshi-pwa-btn-ghost:hover {{ border-color: #38bdf8; color: #fff; }}
  </style>

  <button type="button" id="roshi-pwa-install-pill" class="roshi-pwa-pill" title="Install {esc_name} as a Local Desktop App">
    <span>Install App</span>
  </button>

  <div id="roshi-pwa-modal" class="roshi-pwa-backdrop" role="dialog" aria-modal="true" aria-labelledby="roshi-pwa-title">
    <div class="roshi-pwa-card">
      <div class="roshi-pwa-head">
        <img src="/assets/logo.png" alt="{esc_name}" />
        <div>
          <span class="roshi-pwa-badge">Local Desktop App</span>
          <h2 id="roshi-pwa-title" class="roshi-pwa-title">Install {esc_name} as a Local Desktop App</h2>
        </div>
      </div>
      <p class="roshi-pwa-body">
        Pin <strong>{esc_name}</strong> to your Start Menu &amp; Desktop as a standalone local app at
        <span class="roshi-pwa-url">{esc_url}</span> — chromeless window, instant launch, and 100% local on your machine.
      </p>
      <div id="roshi-pwa-msg" class="roshi-pwa-msg"></div>
      <div class="roshi-pwa-actions">
        <button type="button" id="roshi-pwa-dismiss" class="roshi-pwa-btn-ghost">Not now</button>
        <button type="button" id="roshi-pwa-confirm" class="roshi-pwa-btn-gold">Install Local Desktop App</button>
      </div>
    </div>
  </div>

  <script>
    (function () {{
      const APP_NAME = {js_name};
      const DISMISS_KEY = {js_dismiss_key};
      const pill = document.getElementById('roshi-pwa-install-pill');
      const modal = document.getElementById('roshi-pwa-modal');
      const btnConfirm = document.getElementById('roshi-pwa-confirm');
      const btnDismiss = document.getElementById('roshi-pwa-dismiss');
      const msgEl = document.getElementById('roshi-pwa-msg');
      let deferredPrompt = null;

      // Mount subtle Install App button into header-actions if present, else float bottom-right
      const headerActions = document.querySelector('.header-actions');
      if (headerActions && pill) {{
        headerActions.appendChild(pill);
      }} else if (pill) {{
        pill.classList.add('floating');
      }}

      if ('serviceWorker' in navigator) {{
        navigator.serviceWorker.register('/sw.js').catch(() => {{}});
      }}

      window.addEventListener('beforeinstallprompt', (ev) => {{
        ev.preventDefault();
        deferredPrompt = ev;
      }});

      function hideInstallUi() {{
        if (modal) modal.classList.remove('open');
        if (pill) pill.style.display = 'none';
      }}

      function openModal() {{
        if (msgEl) {{ msgEl.textContent = ''; msgEl.style.color = '#38bdf8'; }}
        if (modal) modal.classList.add('open');
      }}

      window.addEventListener('appinstalled', hideInstallUi);

      if (pill) {{
        pill.addEventListener('click', openModal);
      }}

      if (modal) {{
        modal.addEventListener('click', (ev) => {{
          if (ev.target === modal) modal.classList.remove('open');
        }});
      }}

      if (btnDismiss) {{
        btnDismiss.addEventListener('click', async () => {{
          try {{ sessionStorage.setItem(DISMISS_KEY, '1'); }} catch (_) {{}}
          if (modal) modal.classList.remove('open');
          try {{
            await fetch('/api/v1/app/dismiss-install', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ dismissed: true }}),
            }});
          }} catch (_) {{}}
        }});
      }}

      if (btnConfirm) {{
        btnConfirm.addEventListener('click', async () => {{
          btnConfirm.disabled = true;
          if (msgEl) {{ msgEl.style.color = '#38bdf8'; msgEl.textContent = 'Installing ' + APP_NAME + ' desktop shortcuts...'; }}
          if (deferredPrompt) {{
            try {{
              deferredPrompt.prompt();
              await deferredPrompt.userChoice;
            }} catch (_) {{}}
            deferredPrompt = null;
          }}
          try {{
            const res = await fetch('/api/v1/app/install', {{
              method: 'POST',
              headers: {{ 'Content-Type': 'application/json' }},
              body: JSON.stringify({{ create_desktop_shortcut: true }}),
            }});
            const data = await res.json().catch(() => ({{}}));
            if (!res.ok || !data.installed) {{
              throw new Error(data.error || ('HTTP ' + res.status));
            }}
            if (msgEl) {{
              msgEl.style.color = '#34d399';
              msgEl.textContent = 'Installed! ' + APP_NAME + ' is now pinned to your local apps.';
            }}
            setTimeout(hideInstallUi, 1100);
          }} catch (err) {{
            if (msgEl) {{
              msgEl.style.color = '#f87171';
              msgEl.textContent = 'Install failed: ' + (err && err.message ? err.message : String(err));
            }}
          }} finally {{
            btnConfirm.disabled = false;
          }}
        }});
      }}

      async function checkInstallStatus() {{
        try {{
          const res = await fetch('/api/v1/app/status');
          if (!res.ok) return;
          const data = await res.json();
          if (data && data.installed) {{
            hideInstallUi();
            return;
          }}
          if (pill) pill.style.display = 'inline-flex';
          let sessionDismissed = false;
          try {{ sessionDismissed = sessionStorage.getItem(DISMISS_KEY) === '1'; }} catch (_) {{}}
          if (!data.dismissed && !sessionDismissed) {{
            setTimeout(openModal, 350);
          }}
        }} catch (_) {{}}
      }}

      checkInstallStatus();
    }})();
  </script>
"""
