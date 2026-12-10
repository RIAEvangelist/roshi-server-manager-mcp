"""Configuration, cross-platform paths, and secret-safe settings for Roshi's Server Manager."""

from __future__ import annotations

import json
import os
import secrets
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_DAEMON_HOST = "127.0.0.1"
DEFAULT_DAEMON_PORT = 8790
CANONICAL_DAEMON_URL = "https://roshi.servers.local"
CANONICAL_DASHBOARD_URL = "https://roshi.servers.local/"

EXPOSURE_LEVELS = ("local_only", "intranet", "exposed_internet")
HOSTING_MODES = ("local_only", "intranet")
TRAFFIC_SCOPES = ("local", "intranet", "internet")
ALERT_SEVERITIES = ("low", "medium", "high", "critical")


def mask_token(token: str | None) -> str:
    """Return a non-secret masked preview of a Bearer token (never leaks the raw secret)."""
    raw = (token or "").strip()
    if not raw:
        return ""
    if len(raw) <= 8:
        return "***"
    return f"{raw[:4]}...{raw[-4:]}"


def _restrict_secret_file_permissions(path: Path) -> None:
    """Enforce owner-only 0600 permissions on secret-bearing config files where supported."""
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


@dataclass
class ServerManagerConfig:
    data_dir: Path = field(default_factory=lambda: Path.home() / "RoshiServers")
    state_dir: Path = field(default_factory=lambda: Path.home() / ".roshi-server-manager-mcp")
    daemon_host: str = DEFAULT_DAEMON_HOST
    daemon_port: int = DEFAULT_DAEMON_PORT
    daemon_token: str | None = None
    hosting_mode: str = "local_only"  # local_only | intranet
    require_auth: bool = False
    scan_interval_sec: float = 4.0
    keisaku_enabled: bool = True
    popup_alerts_enabled: bool = True
    popup_mode: str = "standalone_browser"  # standalone_browser | tkinter | both | dashboard_only
    speech_alerts_enabled: bool = False
    speech_daemon_url: str = "https://roshi.speech.local"
    speech_profile: str = "fast"  # fast | quality | instant
    speech_voice_profile: str = ""
    speech_chime: str = "alert"
    speech_chime_only: bool = False
    check_upnp: bool = True
    check_firewall: bool = True
    alert_snooze_minutes: int = 30
    beacon_min_samples: int = 5
    beacon_max_cv: float = 0.22
    alert_on_new_intranet_listener: bool = True
    alert_on_new_internet_listener: bool = True
    threat_intel_enabled: bool = True

    @property
    def db_path(self) -> Path:
        return self.state_dir / "state.db"

    @property
    def logs_dir(self) -> Path:
        return self.state_dir / "logs"

    @property
    def settings_path(self) -> Path:
        return self.state_dir / "settings.json"

    @property
    def daemon_pid_path(self) -> Path:
        return self.state_dir / "daemon.pid"

    @property
    def avatars_dir(self) -> Path:
        return self.data_dir / "avatars"

    @property
    def forensics_dir(self) -> Path:
        return self.data_dir / "forensics"

    @property
    def threat_intel_path(self) -> Path:
        return self.state_dir / "threat_intel.json"

    @property
    def daemon_base_url(self) -> str:
        """Canonical HTTPS base URL for Roshi's Server Manager."""
        return CANONICAL_DAEMON_URL

    @property
    def dashboard_url(self) -> str:
        """Canonical HTTPS dashboard URL for Roshi's Server Manager."""
        return CANONICAL_DASHBOARD_URL

    @property
    def daemon_loopback_url(self) -> str:
        """Internal loopback fallback URL used silently if HTTPS proxy is not yet active."""
        host = "127.0.0.1" if self.daemon_host in ("0.0.0.0", "::", "") else self.daemon_host
        return f"http://{host}:{self.daemon_port}"

    def ensure_dirs(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.avatars_dir.mkdir(parents=True, exist_ok=True)
        self.forensics_dir.mkdir(parents=True, exist_ok=True)

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "data_dir": str(self.data_dir),
            "state_dir": str(self.state_dir),
            "db_path": str(self.db_path),
            "avatars_dir": str(self.avatars_dir),
            "forensics_dir": str(self.forensics_dir),
            "daemon_host": self.daemon_host,
            "daemon_port": self.daemon_port,
            "daemon_base_url": self.daemon_base_url,
            "dashboard_url": self.dashboard_url,
            "hosting_mode": self.hosting_mode,
            "require_auth": bool(self.require_auth),
            "daemon_auth_enabled": bool(self.daemon_token),
            "token_configured": bool(self.daemon_token),
            "token_preview": mask_token(self.daemon_token),
            "scan_interval_sec": self.scan_interval_sec,
            "keisaku_enabled": bool(self.keisaku_enabled),
            "popup_alerts_enabled": self.popup_alerts_enabled,
            "popup_mode": self.popup_mode,
            "speech_alerts_enabled": self.speech_alerts_enabled,
            "speech_daemon_url": self.speech_daemon_url,
            "speech_profile": self.speech_profile,
            "speech_voice_profile": self.speech_voice_profile,
            "speech_chime": self.speech_chime,
            "speech_chime_only": self.speech_chime_only,
            "check_upnp": self.check_upnp,
            "check_firewall": self.check_firewall,
            "alert_snooze_minutes": self.alert_snooze_minutes,
            "beacon_min_samples": self.beacon_min_samples,
            "beacon_max_cv": self.beacon_max_cv,
            "alert_on_new_intranet_listener": self.alert_on_new_intranet_listener,
            "alert_on_new_internet_listener": self.alert_on_new_internet_listener,
            "threat_intel_enabled": self.threat_intel_enabled,
        }


def load_config() -> ServerManagerConfig:
    cfg = ServerManagerConfig()

    if env_data := os.environ.get("ROSHI_SERVERS_DATA_DIR"):
        cfg.data_dir = Path(env_data).expanduser()
    if env_state := os.environ.get("ROSHI_SERVER_MANAGER_STATE_DIR"):
        cfg.state_dir = Path(env_state).expanduser()

    cfg.ensure_dirs()

    if cfg.settings_path.exists():
        try:
            raw = json.loads(cfg.settings_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for key in (
                    "daemon_host",
                    "daemon_port",
                    "daemon_token",
                    "hosting_mode",
                    "require_auth",
                    "scan_interval_sec",
                    "keisaku_enabled",
                    "popup_alerts_enabled",
                    "popup_mode",
                    "speech_alerts_enabled",
                    "speech_daemon_url",
                    "speech_profile",
                    "speech_voice_profile",
                    "speech_chime",
                    "speech_chime_only",
                    "check_upnp",
                    "check_firewall",
                    "alert_snooze_minutes",
                    "beacon_min_samples",
                    "beacon_max_cv",
                    "alert_on_new_intranet_listener",
                    "alert_on_new_internet_listener",
                    "threat_intel_enabled",
                ):
                    if key in raw and raw[key] is not None:
                        setattr(cfg, key, raw[key])
        except Exception:
            pass

    if env_host := os.environ.get("ROSHI_SERVER_DAEMON_HOST"):
        cfg.daemon_host = env_host
    if env_port := os.environ.get("ROSHI_SERVER_DAEMON_PORT"):
        try:
            cfg.daemon_port = int(env_port)
        except ValueError:
            pass
    if env_token := os.environ.get("ROSHI_SERVER_DAEMON_TOKEN"):
        cfg.daemon_token = env_token.strip() or None
    if env_keisaku := os.environ.get("ROSHI_SERVER_KEISAKU_ENABLED"):
        cfg.keisaku_enabled = env_keisaku.strip().lower() not in ("0", "false", "no", "off")
    if env_popups := os.environ.get("ROSHI_SERVER_POPUP_ALERTS"):
        cfg.popup_alerts_enabled = env_popups.strip().lower() not in ("0", "false", "no", "off")

    if cfg.speech_daemon_url.rstrip("/") in ("http://127.0.0.1:8765", "http://localhost:8765"):
        cfg.speech_daemon_url = "https://roshi.speech.local"
    if cfg.hosting_mode not in HOSTING_MODES:
        cfg.hosting_mode = "intranet" if cfg.daemon_host not in ("127.0.0.1", "localhost", "::1", "") else "local_only"

    return cfg


def ensure_daemon_token(cfg: ServerManagerConfig, *, rotate: bool = False) -> str:
    """Ensure a high-entropy Bearer token exists in cfg and settings.json (0600 perms)."""
    if rotate or not cfg.daemon_token:
        cfg.daemon_token = f"rsm_{secrets.token_urlsafe(32)}"
        save_hosting_settings(cfg, daemon_token=cfg.daemon_token)
    return cfg.daemon_token


def save_hosting_settings(
    cfg: ServerManagerConfig,
    *,
    hosting_mode: str | None = None,
    daemon_host: str | None = None,
    require_auth: bool | None = None,
    daemon_token: str | None = None,
) -> ServerManagerConfig:
    """Persist hosting mode, bind host, auth requirement, and token into settings.json with 0600 permissions."""
    current: dict[str, Any] = {}
    if cfg.settings_path.exists():
        try:
            loaded = json.loads(cfg.settings_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                current = loaded
        except Exception:
            current = {}

    if hosting_mode is not None:
        cfg.hosting_mode = hosting_mode
        current["hosting_mode"] = hosting_mode
    if daemon_host is not None:
        cfg.daemon_host = daemon_host
        current["daemon_host"] = daemon_host
    if require_auth is not None:
        cfg.require_auth = bool(require_auth)
        current["require_auth"] = bool(require_auth)
    if daemon_token is not None:
        cfg.daemon_token = daemon_token
        current["daemon_token"] = daemon_token

    cfg.ensure_dirs()
    cfg.settings_path.write_text(json.dumps(current, indent=2), encoding="utf-8")
    _restrict_secret_file_permissions(cfg.settings_path)
    return cfg


def save_settings(cfg: ServerManagerConfig, updates: dict[str, Any]) -> ServerManagerConfig:
    allowed = {
        "scan_interval_sec": float,
        "keisaku_enabled": bool,
        "popup_alerts_enabled": bool,
        "popup_mode": str,
        "speech_alerts_enabled": bool,
        "speech_daemon_url": str,
        "speech_profile": str,
        "speech_voice_profile": str,
        "speech_chime": str,
        "speech_chime_only": bool,
        "check_upnp": bool,
        "check_firewall": bool,
        "alert_snooze_minutes": int,
        "beacon_min_samples": int,
        "beacon_max_cv": float,
        "alert_on_new_intranet_listener": bool,
        "alert_on_new_internet_listener": bool,
        "threat_intel_enabled": bool,
    }
    current: dict[str, Any] = {}
    if cfg.settings_path.exists():
        try:
            current = json.loads(cfg.settings_path.read_text(encoding="utf-8"))
        except Exception:
            current = {}

    for key, val in updates.items():
        if key not in allowed or val is None:
            continue
        caster = allowed[key]
        if caster is bool and isinstance(val, str):
            coerced: Any = val.strip().lower() in ("1", "true", "yes", "on")
        else:
            coerced = caster(val)
        setattr(cfg, key, coerced)
        current[key] = coerced

    cfg.ensure_dirs()
    cfg.settings_path.write_text(json.dumps(current, indent=2), encoding="utf-8")
    if "daemon_token" in current:
        _restrict_secret_file_permissions(cfg.settings_path)
    if cfg.speech_daemon_url.rstrip("/") in ("http://127.0.0.1:8765", "http://localhost:8765"):
        cfg.speech_daemon_url = "https://roshi.speech.local"

    return cfg
