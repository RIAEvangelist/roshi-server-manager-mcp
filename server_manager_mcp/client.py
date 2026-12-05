"""HTTP client for talking to Roshi's Server Manager Daemon (auto-starts daemon if needed)."""

from __future__ import annotations

from typing import Any

import httpx

from .config import ServerManagerConfig
from .daemon import is_daemon_running, start_daemon_background
from .tls import build_client_ssl_context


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

    def _candidate_base_urls(self) -> list[str]:
        urls = [self.cfg.daemon_base_url.rstrip("/")]
        lb = self.cfg.daemon_loopback_url.rstrip("/")
        if lb not in urls:
            urls.append(lb)
        return urls

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_payload: dict[str, Any] | None = None,
        timeout: float = 15.0,
        return_error_json: bool = False,
    ) -> Any:
        self._ensure_up()
        verify = build_client_ssl_context(self.cfg)
        last_exc: Exception | None = None
        for base in self._candidate_base_urls():
            url = f"{base}{path}"
            try:
                with httpx.Client(timeout=timeout, trust_env=False, verify=verify) as client:
                    resp = client.request(
                        method,
                        url,
                        params=params,
                        json=json_payload,
                        headers=self._headers(),
                    )
                    if resp.status_code >= 400:
                        if return_error_json:
                            try:
                                return resp.json()
                            except Exception:
                                resp.raise_for_status()
                        resp.raise_for_status()
                    return resp.json()
            except (httpx.TransportError, OSError) as exc:
                last_exc = exc
                continue
        if last_exc is not None:
            raise last_exc
        raise RuntimeError(f"Failed to contact Server Manager daemon for {method} {path}")

    def get(self, path: str, params: dict[str, Any] | None = None, timeout: float = 15.0) -> Any:
        return self._request("GET", path, params=params, timeout=timeout, return_error_json=False)

    def post(self, path: str, payload: dict[str, Any] | None = None, timeout: float = 20.0) -> Any:
        return self._request("POST", path, json_payload=payload or {}, timeout=timeout, return_error_json=True)

    def delete(self, path: str, timeout: float = 15.0) -> Any:
        return self._request("DELETE", path, timeout=timeout, return_error_json=True)

    def get_hosting(self) -> Any:
        return self.get("/api/v1/hosting")

    def set_hosting(
        self,
        *,
        mode: str | None = None,
        action: str | None = None,
        require_auth: bool = True,
        rotate_token: bool = False,
    ) -> Any:
        payload: dict[str, Any] = {"require_auth": require_auth, "rotate_token": rotate_token}
        if mode is not None:
            payload["mode"] = mode
        if action is not None:
            payload["action"] = action
        return self.post("/api/v1/hosting", payload)

    def set_server_exposure(
        self,
        server_id: str,
        exposure: str = "local_only",
        *,
        require_auth: bool = True,
        dry_run: bool = False,
    ) -> Any:
        return self.post(
            f"/api/v1/servers/{server_id}/exposure",
            {"exposure": exposure, "require_auth": require_auth, "dry_run": dry_run},
        )
