"""HTTP client for talking to Roshi's Server Manager Daemon (auto-starts daemon if needed)."""

from __future__ import annotations

from typing import Any

import httpx

from .config import ServerManagerConfig
from .daemon import is_daemon_running, start_daemon_background


class ServerManagerClient:
    def __init__(self, cfg: ServerManagerConfig, auto_start: bool = True) -> None:
        self.cfg = cfg
        self.auto_start = auto_start

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.cfg.daemon_token}"} if self.cfg.daemon_token else {}

    def _ensure_up(self) -> None:
        if not self.auto_start:
            return
        up, _ = is_daemon_running(self.cfg)
        if not up:
            start_daemon_background(self.cfg)

    def get(self, path: str, params: dict[str, Any] | None = None, timeout: float = 15.0) -> Any:
        self._ensure_up()
        url = f"{self.cfg.daemon_base_url}{path}"
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            resp = client.get(url, params=params, headers=self._headers())
            resp.raise_for_status()
            return resp.json()

    def post(self, path: str, payload: dict[str, Any] | None = None, timeout: float = 20.0) -> Any:
        self._ensure_up()
        url = f"{self.cfg.daemon_base_url}{path}"
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            resp = client.post(url, json=payload or {}, headers=self._headers())
            if resp.status_code >= 400:
                try:
                    return resp.json()
                except Exception:
                    resp.raise_for_status()
            return resp.json()

    def delete(self, path: str, timeout: float = 15.0) -> Any:
        self._ensure_up()
        url = f"{self.cfg.daemon_base_url}{path}"
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            resp = client.delete(url, headers=self._headers())
            if resp.status_code >= 400:
                try:
                    return resp.json()
                except Exception:
                    resp.raise_for_status()
            return resp.json()
