"""Unit tests for Rule 12 Native Chromeless Desktop App, PWA Manifest/SW, and Install Popup in Roshi's Server Manager."""

from __future__ import annotations

import json
import os
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from server_manager_mcp import cli, desktop_app, server
from server_manager_mcp.config import ServerManagerConfig
from server_manager_mcp.daemon import DaemonCore, build_http_server


def _http_req(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


def _make_cfg(tmp_path: Path) -> ServerManagerConfig:
    cfg = ServerManagerConfig(
        data_dir=tmp_path / "RoshiServers",
        state_dir=tmp_path / ".roshi-server-manager-mcp",
        popup_alerts_enabled=False,
        check_upnp=False,
        check_firewall=False,
    )
    cfg.ensure_dirs()
    return cfg


def test_manifest_sw_status_dismiss_and_loopback_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Isolate Windows Start Menu / Desktop env vars so real host shortcuts don't affect test
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "userprofile"))

    cfg = _make_cfg(tmp_path)
    core = DaemonCore(cfg)
    httpd = build_http_server(core, host="127.0.0.1", port=0)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://127.0.0.1:{port}"

    try:
        # Dashboard HTML includes manifest link, install widget, and zero raw 127.0.0.1 URLs
        st, _, html_bytes = _http_req(opener, f"{base}/")
        assert st == 200
        html_doc = html_bytes.decode("utf-8")
        assert '<link rel="manifest" href="/manifest.webmanifest" />' in html_doc
        assert "Install Roshi&#x27;s Server Manager as a Local Desktop App" in html_doc
        assert "/api/v1/app/status" in html_doc
        assert "/api/v1/app/install" in html_doc
        assert "/api/v1/app/dismiss-install" in html_doc
        assert "http://127.0.0.1:" not in html_doc

        # Manifest endpoint (GET & HEAD)
        st, hdrs, raw = _http_req(opener, f"{base}/manifest.webmanifest")
        assert st == 200
        assert "manifest+json" in hdrs.get("Content-Type", "")
        manifest = json.loads(raw.decode("utf-8"))
        assert manifest["name"] == "Roshi's Server Manager"
        assert manifest["short_name"] == "Roshi Servers"
        assert manifest["display"] == "standalone"
        assert manifest["background_color"] == "#08101c"
        assert manifest["icons"][0]["src"] == "/assets/logo.png"

        st_head, _, _ = _http_req(opener, f"{base}/manifest.webmanifest", method="HEAD")
        assert st_head == 200

        # Service worker endpoint (GET & HEAD)
        st, hdrs, sw_raw = _http_req(opener, f"{base}/sw.js")
        assert st == 200
        assert "javascript" in hdrs.get("Content-Type", "")
        assert hdrs.get("Service-Worker-Allowed") == "/"
        sw_text = sw_raw.decode("utf-8")
        assert "skipWaiting" in sw_text
        assert "clients.claim" in sw_text

        st_sw_head, _, _ = _http_req(opener, f"{base}/sw.js", method="HEAD")
        assert st_sw_head == 200

        # GET /api/v1/app/status -> initially not installed, not dismissed
        st, _, raw = _http_req(opener, f"{base}/api/v1/app/status")
        assert st == 200
        status = json.loads(raw.decode("utf-8"))
        assert status["installed"] is False
        assert status["dismissed"] is False
        assert status["canonical_url"] == "https://roshi.servers.local/"

        # POST /api/v1/app/dismiss-install persists dismissed=True
        st, _, raw = _http_req(opener, f"{base}/api/v1/app/dismiss-install", method="POST", body={"dismissed": True})
        assert st == 200
        assert json.loads(raw.decode("utf-8"))["dismissed"] is True

        st, _, raw = _http_req(opener, f"{base}/api/v1/app/status")
        assert json.loads(raw.decode("utf-8"))["dismissed"] is True

        # Loopback-only guard on /api/v1/app/install, /api/v1/app/dismiss-install, /api/v1/app/open
        lan_headers = {"X-Forwarded-For": "192.168.1.99"}
        st_inst, _, _ = _http_req(opener, f"{base}/api/v1/app/install", method="POST", body={}, headers=lan_headers)
        assert st_inst == 403

        st_dis, _, _ = _http_req(
            opener, f"{base}/api/v1/app/dismiss-install", method="POST", body={"dismissed": True}, headers=lan_headers
        )
        assert st_dis == 403

        st_open, _, _ = _http_req(opener, f"{base}/api/v1/app/open", method="POST", body={}, headers=lan_headers)
        assert st_open == 403
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_installed_pwa_detection_and_launch_preference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    appdata = tmp_path / "appdata"
    userprofile = tmp_path / "userprofile"
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("APPDATA", str(appdata))
    monkeypatch.setenv("USERPROFILE", str(userprofile))

    # 1. Nothing installed initially
    res0 = desktop_app.find_installed_pwa_or_app(
        desktop_app.APP_NAME, desktop_app.APP_SHORT_NAME, desktop_app.CANONICAL_HOSTNAME, state_dir
    )
    assert res0["installed"] is False
    assert res0["kind"] == "none"

    # 2. Stale app_install.json path is ignored if shortcut was deleted
    (state_dir / "app_install.json").write_text(
        json.dumps({"installed": True, "shortcut_path": str(tmp_path / "missing.lnk")}),
        encoding="utf-8",
    )
    res_stale = desktop_app.find_installed_pwa_or_app(
        desktop_app.APP_NAME, desktop_app.APP_SHORT_NAME, desktop_app.CANONICAL_HOSTNAME, state_dir
    )
    assert res_stale["installed"] is False

    # 3. Real Chrome Apps shortcut detected as installed_pwa
    if sys.platform == "win32":
        chrome_apps = appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Chrome Apps"
        chrome_apps.mkdir(parents=True, exist_ok=True)
        pwa_lnk = chrome_apps / "Roshi's Server Manager.lnk"
        pwa_lnk.write_bytes(b"fake-lnk")

        res_pwa = desktop_app.find_installed_pwa_or_app(
            desktop_app.APP_NAME, desktop_app.APP_SHORT_NAME, desktop_app.CANONICAL_HOSTNAME, state_dir
        )
        assert res_pwa["installed"] is True
        assert res_pwa["kind"] == "installed_pwa"
        assert res_pwa["shortcut_path"] == str(pwa_lnk)

        # open_dashboard_window prefers launching installed PWA directly
        launched_paths: list[str] = []
        monkeypatch.setattr(
            desktop_app,
            "get_desktop_session_info",
            lambda: {"os": "win32", "desktop_name": "Default", "is_interactive_default": True, "warning": ""},
        )
        monkeypatch.setattr(os, "startfile", lambda p: launched_paths.append(str(p)), raising=False)
        monkeypatch.setattr(desktop_app, "_promote_app_window", lambda *a, **kw: None)

        opened = desktop_app.open_dashboard_window(
            app_name=desktop_app.APP_NAME,
            short_name=desktop_app.APP_SHORT_NAME,
            canonical_hostname=desktop_app.CANONICAL_HOSTNAME,
            port=8790,
            state_dir=state_dir,
        )
        assert opened["launched"] is True
        assert opened["launch_mode"] == "installed_pwa"
        assert opened["installed"] is True
        assert opened["dashboard_url"] == "https://roshi.servers.local/"
        assert "127.0.0.1" not in json.dumps(opened)
        assert launched_paths == [str(pwa_lnk)]
    else:
        # Recorded shortcut in app_install.json detected on non-Windows
        fake_shortcut = state_dir / "roshi-servers.desktop"
        fake_shortcut.write_text("[Desktop Entry]\n", encoding="utf-8")
        (state_dir / "app_install.json").write_text(
            json.dumps({"installed": True, "shortcut_path": str(fake_shortcut), "kind": "roshi_desktop_app"}),
            encoding="utf-8",
        )
        res_rec = desktop_app.find_installed_pwa_or_app(
            desktop_app.APP_NAME, desktop_app.APP_SHORT_NAME, desktop_app.CANONICAL_HOSTNAME, state_dir
        )
        assert res_rec["installed"] is True
        assert res_rec["shortcut_path"] == str(fake_shortcut)


def test_open_dashboard_isolated_desktop_delegation_and_ico_header(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ICO container header check
    fake_png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8 + (64).to_bytes(4, "big") + (64).to_bytes(4, "big") + b"\x00" * 16
    ico_bytes = desktop_app._wrap_png_as_ico(fake_png)
    assert ico_bytes[:6] == b"\x00\x00\x01\x00\x01\x00"
    assert ico_bytes[22:] == fake_png

    # Isolated Windows desktop delegates to live daemon POST /api/v1/app/open
    if sys.platform == "win32":
        cfg = _make_cfg(tmp_path)
        core = DaemonCore(cfg)
        httpd = build_http_server(core, host="127.0.0.1", port=0)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            monkeypatch.setattr(
                desktop_app,
                "get_desktop_session_info",
                lambda: {
                    "os": "win32",
                    "desktop_name": "exebox-test",
                    "is_interactive_default": False,
                    "warning": "Isolated",
                },
            )
            res = desktop_app.open_dashboard_window(
                app_name=desktop_app.APP_NAME,
                short_name=desktop_app.APP_SHORT_NAME,
                canonical_hostname=desktop_app.CANONICAL_HOSTNAME,
                port=port,
                state_dir=cfg.state_dir,
            )
            assert res.get("delegated_via_daemon") is True
            assert res["dashboard_url"] == "https://roshi.servers.local/"
            assert "127.0.0.1" not in json.dumps(res)
        finally:
            httpd.shutdown()
            httpd.server_close()


def test_open_dashboard_mcp_tool_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ROSHI_SERVER_MANAGER_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("ROSHI_SERVERS_DATA_DIR", str(tmp_path / "data"))

    # Verify open_dashboard is registered on the FastMCP server
    tool_names: set[str] = set()
    if hasattr(server.mcp, "_tool_manager") and hasattr(server.mcp._tool_manager, "_tools"):
        tool_names = set(server.mcp._tool_manager._tools.keys())
    elif hasattr(server.mcp, "list_tools"):
        import asyncio

        listed = asyncio.run(server.mcp.list_tools())
        tool_names = {t.name for t in listed}
    assert "open_dashboard" in tool_names

    fake_open_result = {
        "status": "ok",
        "launched": True,
        "launch_mode": "chromeless_app",
        "installed": False,
        "dashboard_url": "https://roshi.servers.local/",
        "browser": "Microsoft Edge",
    }
    monkeypatch.setattr(server, "open_dashboard_window", lambda **kw: fake_open_result)
    raw = server.open_dashboard()
    parsed = json.loads(raw)
    assert parsed["launched"] is True
    assert parsed["dashboard_url"] == "https://roshi.servers.local/"
    assert "127.0.0.1" not in raw

    # CLI hosting open-dashboard & hosting install-app
    monkeypatch.setattr(cli, "open_dashboard_window", lambda **kw: fake_open_result)
    monkeypatch.setattr(
        cli,
        "install_local_desktop_app",
        lambda **kw: {
            "status": "ok",
            "installed": True,
            "kind": "roshi_desktop_app",
            "canonical_url": "https://roshi.servers.local/",
        },
    )
    monkeypatch.setattr(sys, "argv", ["roshi-servers", "hosting", "open-dashboard"])
    assert cli.main() == 0
    out_open = json.loads(capsys.readouterr().out)
    assert out_open["dashboard_url"] == "https://roshi.servers.local/"

    monkeypatch.setattr(sys, "argv", ["roshi-servers", "hosting", "install-app"])
    assert cli.main() == 0
    out_inst = json.loads(capsys.readouterr().out)
    assert out_inst["installed"] is True
