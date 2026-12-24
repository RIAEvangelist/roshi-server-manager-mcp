"""HTTP/HTTPS security regression tests for Roshi's Server Manager MCP (DNS rebinding, CSRF, PNA, CORS)."""

from __future__ import annotations

import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from server_manager_mcp.config import ServerManagerConfig
from server_manager_mcp.daemon import DaemonCore, build_http_server
from server_manager_mcp.lan_share import is_allowed_host_header, is_trusted_twin_web_origin


def _raw_http(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=dict(headers or {}))
        resp = conn.getresponse()
        raw = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, raw
    finally:
        conn.close()


def test_host_and_twin_web_origin_validators() -> None:
    for ok in (
        "https://bosslibraries.com",
        "https://ai.bosslibraries.com",
        "https://precrisis.ai",
        "https://ai.precrisis.ai",
        "https://thewizardnexus.com",
        "https://portal.thewizardnexus.com",
        "https://sub.ai.precrisis.ai:443",
    ):
        assert is_trusted_twin_web_origin(ok) is True, ok

    for bad in (
        "http://precrisis.ai",
        "http://ai.bosslibraries.com",
        "https://evil-precrisis.ai",
        "https://precrisis.ai.evil.com",
        "https://evil.com",
        "https://precrisis.ai:8443",
        "https://user@precrisis.ai",
        "https://precrisis.ai/path",
        "null",
        "",
    ):
        assert is_trusted_twin_web_origin(bad) is False, bad

    assert is_allowed_host_header("127.0.0.1:8790") is True
    assert is_allowed_host_header("localhost:8790") is True
    assert is_allowed_host_header("[::1]:8790") is True
    assert is_allowed_host_header("roshi.servers.local", local_hostname="roshi.servers.local") is True
    assert is_allowed_host_header("roshi.servers.localhost", local_hostname="roshi.servers.local") is True
    assert is_allowed_host_header("evil.com:8790", local_hostname="roshi.servers.local") is False
    assert is_allowed_host_header("unregistered.local", local_hostname="roshi.servers.local") is False
    assert is_allowed_host_header("evil.com@127.0.0.1", local_hostname="roshi.servers.local") is False
    assert is_allowed_host_header("192.168.1.50:8790", intranet_enabled=False, lan_ips=["192.168.1.50"]) is False
    assert is_allowed_host_header("192.168.1.50:8790", intranet_enabled=True, lan_ips=["192.168.1.50"]) is True
    assert is_allowed_host_header("10.9.8.7:8790", intranet_enabled=True, lan_ips=["192.168.1.50"]) is True
    assert is_allowed_host_header("evil.com:8790", intranet_enabled=True, lan_ips=["192.168.1.50"]) is False
    assert is_allowed_host_header("roshi.home.arpa:8790", registered_hosts=["roshi.home.arpa"]) is True
    assert is_allowed_host_header("unreg.home.arpa:8790", registered_hosts=["roshi.home.arpa"]) is False


def test_server_manager_dns_rebinding_csrf_cors_pna_and_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ROSHI_SERVERS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ROSHI_SERVER_MANAGER_STATE_DIR", str(tmp_path / "state"))

    class _MockUpstream(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps({"upstream": "recorder", "path": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _MockUpstream)
    up_port = int(upstream.server_address[1])
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    cfg = ServerManagerConfig(data_dir=tmp_path / "data", state_dir=tmp_path / "state")
    cfg.ensure_dirs()
    core = DaemonCore(cfg)
    core.db.upsert_server(
        {
            "server_id": "roshi-recorder-mcp",
            "name": "Roshi Recorder",
            "local_hostname": "roshi.recorder.local",
            "port": up_port,
            "bind_host": "127.0.0.1",
            "expected_exposure": "local_only",
            "managed": True,
        }
    )

    httpd = build_http_server(core, host="127.0.0.1", port=0, require_auth=False, allow_loopback_without_auth=True)
    port = int(httpd.server_address[1])
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        # 1. DNS rebinding: external/unregistered Host headers are blocked with 403 everywhere
        for method, path in (
            ("GET", "/"),
            ("GET", "/api/v1/servers"),
            ("GET", "/trust"),
            ("HEAD", "/api/v1/health"),
            ("OPTIONS", "/api/v1/servers"),
            ("POST", "/api/v1/servers"),
        ):
            st, _, _ = _raw_http(
                port,
                method,
                path,
                headers={"Host": "evil.com:8790", "Content-Type": "application/json", "Connection": "close"},
                body=b"{}" if method == "POST" else None,
            )
            assert st == 403, (method, path, st)

        st_unreg, _, _ = _raw_http(port, "GET", "/api/v1/servers", headers={"Host": "attacker.local", "Connection": "close"})
        assert st_unreg == 403

        # Allowed hosts succeed (own canonical host + registered proxied upstream host)
        st_self, _, _ = _raw_http(port, "GET", "/api/v1/servers", headers={"Host": "roshi.servers.local", "Connection": "close"})
        assert st_self == 200
        st_up, _, raw_up = _raw_http(port, "GET", "/ping", headers={"Host": "roshi.recorder.local", "Connection": "close"})
        assert st_up == 200
        assert json.loads(raw_up.decode("utf-8"))["upstream"] == "recorder"

        # 2. Cross-site CSRF & Content-Type lockdown
        st_sec_get, _, _ = _raw_http(
            port,
            "GET",
            "/api/v1/servers",
            headers={"Host": f"127.0.0.1:{port}", "Sec-Fetch-Site": "cross-site", "Connection": "close"},
        )
        assert st_sec_get == 403

        st_evil_post, hdr_evil_post, _ = _raw_http(
            port,
            "POST",
            "/api/v1/servers",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": "https://evil.com",
                "Sec-Fetch-Site": "cross-site",
                "Content-Type": "application/json",
                "Connection": "close",
            },
            body=b"{}",
        )
        assert st_evil_post == 403
        assert "access-control-allow-origin" not in hdr_evil_post

        # Cross-site attack against proxied host is blocked before touching upstream
        st_proxy_csrf, _, _ = _raw_http(
            port,
            "GET",
            "/ping",
            headers={
                "Host": "roshi.recorder.local",
                "Origin": "https://evil.com",
                "Sec-Fetch-Site": "cross-site",
                "Connection": "close",
            },
        )
        assert st_proxy_csrf == 403

        for bad_ct in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data"):
            st_ct, _, _ = _raw_http(
                port,
                "POST",
                "/api/v1/allowlist",
                headers={"Host": f"127.0.0.1:{port}", "Content-Type": bad_ct, "Connection": "close"},
                body=b'{"a":1}',
            )
            assert st_ct == 415, bad_ct

        # 3. Trusted TWiN websites + PNA preflight + strict CORS reflection
        for origin in ("https://ai.precrisis.ai", "https://ai.bosslibraries.com", "https://thewizardnexus.com"):
            st_opt, hdr_opt, _ = _raw_http(
                port,
                "OPTIONS",
                "/api/v1/servers",
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Origin": origin,
                    "Access-Control-Request-Private-Network": "true",
                    "Connection": "close",
                },
            )
            assert st_opt == 204
            assert hdr_opt.get("access-control-allow-origin") == origin
            assert hdr_opt.get("access-control-allow-private-network") == "true"
            assert "Origin" in hdr_opt.get("vary", "")

            st_get, hdr_get, _ = _raw_http(
                port,
                "GET",
                "/api/v1/servers",
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Origin": origin,
                    "Sec-Fetch-Site": "cross-site",
                    "Connection": "close",
                },
            )
            assert st_get == 200
            assert hdr_get.get("access-control-allow-origin") == origin
            assert "Origin" in hdr_get.get("vary", "")

        # Lookalike/HTTP-only origins must fail closed with 403 and no ACAO header
        for spoof in ("http://precrisis.ai", "https://evil-precrisis.ai", "https://precrisis.ai.evil.com"):
            st_sp, hdr_sp, _ = _raw_http(
                port,
                "OPTIONS",
                "/api/v1/servers",
                headers={"Host": f"127.0.0.1:{port}", "Origin": spoof, "Connection": "close"},
            )
            assert st_sp == 403
            assert "access-control-allow-origin" not in hdr_sp

        # 4. Host-only endpoints remain closed to cross-origin TWiN websites (including sub-routes & slash variants)
        for restricted_path in (
            "/api/v1/hosting",
            "/api/v1/hosting/",
            "/api/v1//hosting",
            "/api/v1/app/open",
            "/api/v1/twin-bridge/dispatch",
            "/api/v1/tls/trust",
            "/api/v1/certs/issued",
            "/api/v1/certs/ca/export-sync",
            "/api/v1/certs/ca/import-sync",
            "/api/v1/daemon/shutdown",
            "/api/v1/daemon/autostart",
            "/api/v1/allowlist/rule-1",
            "/api/v1/browser/open",
        ):
            st_host_only, hdr_ho, _ = _raw_http(
                port,
                "OPTIONS",
                restricted_path,
                headers={"Host": f"127.0.0.1:{port}", "Origin": "https://ai.precrisis.ai", "Connection": "close"},
            )
            assert st_host_only == 403, restricted_path
            assert "access-control-allow-origin" not in hdr_ho

        # Non-.local custom domain registered via cert manager works while unregistered custom domain is 403
        from server_manager_mcp.tls import add_custom_domain

        add_custom_domain(cfg, "roshi.home.arpa")
        st_cd_ok, _, _ = _raw_http(port, "GET", "/api/v1/servers", headers={"Host": "roshi.home.arpa", "Connection": "close"})
        assert st_cd_ok == 200
        st_cd_bad, _, _ = _raw_http(port, "GET", "/api/v1/servers", headers={"Host": "evil.home.arpa", "Connection": "close"})
        assert st_cd_bad == 403

        # Intranet mode enabled: secondary RFC1918 IP works and external Host/Origin fail with 403 (zero NameError)
        core.set_hosting_mode(mode="intranet", require_auth=False)
        st_int_lan, _, _ = _raw_http(port, "GET", "/api/v1/servers", headers={"Host": "10.9.8.7:8790", "Connection": "close"})
        assert st_int_lan == 200
        st_int_evil, _, _ = _raw_http(port, "GET", "/api/v1/servers", headers={"Host": "evil.com:8790", "Connection": "close"})
        assert st_int_evil == 403
        st_int_orig, _, _ = _raw_http(
            port,
            "GET",
            "/api/v1/servers",
            headers={"Host": f"127.0.0.1:{port}", "Origin": "https://evil.com", "Connection": "close"},
        )
        assert st_int_orig == 403
        core.set_hosting_mode(mode="local_only", require_auth=True)

        # HEAD 403 returns empty body and Content-Length: 0
        st_head, hdr_head, raw_head = _raw_http(
            port, "HEAD", "/api/v1/health", headers={"Host": "evil.com", "Connection": "close"}
        )
        assert st_head == 403
        assert hdr_head.get("content-length") == "0"
        assert raw_head == b""

        # Extension origins remain permitted on /api/v1/twin-bridge/* preflight only
        ext_origin = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        st_ext_ok, hdr_ext_ok, _ = _raw_http(
            port,
            "OPTIONS",
            "/api/v1/twin-bridge/register",
            headers={"Host": f"127.0.0.1:{port}", "Origin": ext_origin, "Connection": "close"},
        )
        assert st_ext_ok == 204
        assert hdr_ext_ok.get("access-control-allow-origin") == ext_origin
        assert hdr_ext_ok.get("access-control-allow-private-network") == "true"

        st_ext_denied, _, _ = _raw_http(
            port,
            "OPTIONS",
            "/api/v1/servers",
            headers={"Host": f"127.0.0.1:{port}", "Origin": ext_origin, "Connection": "close"},
        )
        assert st_ext_denied == 403
    finally:
        core.stop_monitor()
        httpd.shutdown()
        httpd.server_close()
        upstream.shutdown()
        upstream.server_close()
