"""Comprehensive test suite for Roshi's Server Manager MCP."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

from server_manager_mcp.avatars import auto_match_avatar, save_uploaded_avatar
from server_manager_mcp.config import ServerManagerConfig
from server_manager_mcp.daemon import DaemonCore, build_http_server
from server_manager_mcp.db import ServerManagerDB
from server_manager_mcp.keisaku import resolve_threat_alert
from server_manager_mcp.platform_net import build_firewall_block_commands, classify_ip_scope
from server_manager_mcp.scanner import scan_listening_ports
from server_manager_mcp.supervisor import ServerSupervisor
from server_manager_mcp.threat_detector import ThreatDetector
from server_manager_mcp.traffic import NetworkTrafficMonitor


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


def test_classify_ip_scope_cross_platform() -> None:
    assert classify_ip_scope("127.0.0.1") == "local"
    assert classify_ip_scope("::1") == "local"
    assert classify_ip_scope("::ffff:127.0.0.1") == "local"
    assert classify_ip_scope("localhost") == "local"
    assert classify_ip_scope("192.168.1.42") == "intranet"
    assert classify_ip_scope("10.0.0.9") == "intranet"
    assert classify_ip_scope("172.20.5.1") == "intranet"
    assert classify_ip_scope("100.64.12.5") == "intranet"  # Tailscale / CGNAT
    assert classify_ip_scope("0.0.0.0") == "wildcard"
    assert classify_ip_scope("::") == "wildcard"
    assert classify_ip_scope("8.8.8.8") == "internet"
    assert classify_ip_scope("2606:4700:4700::1111") == "internet"


def test_cross_platform_firewall_command_builders(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake_exe = tmp_path / "bad.bin"
    fake_exe.write_bytes(b"fake")

    monkeypatch.setattr("server_manager_mcp.platform_net.detect_firewall_backend", lambda: "windows_advfirewall")
    win_plan = build_firewall_block_commands(rule_name="TestRule", exe_path=str(fake_exe), remote_ip="203.0.113.5")
    assert any("netsh" in cmd and "dir=out" in cmd for cmd in win_plan["shell_preview"])
    assert any("remoteip=203.0.113.5" in cmd for cmd in win_plan["shell_preview"])

    monkeypatch.setattr("server_manager_mcp.platform_net.detect_firewall_backend", lambda: "macos_alf")
    mac_plan = build_firewall_block_commands(rule_name="TestRule", exe_path=str(fake_exe))
    assert any("socketfilterfw --blockapp" in cmd for cmd in mac_plan["shell_preview"])

    monkeypatch.setattr("server_manager_mcp.platform_net.detect_firewall_backend", lambda: "linux_ufw")
    ufw_plan = build_firewall_block_commands(rule_name="TestRule", remote_ip="203.0.113.5", local_port=4444)
    assert any("ufw deny out to 203.0.113.5" in cmd for cmd in ufw_plan["shell_preview"])
    assert any("ufw deny 4444" in cmd for cmd in ufw_plan["shell_preview"])


def test_avatars_auto_match_and_upload(tmp_path: Path) -> None:
    assert auto_match_avatar(name="Ollama Local", port=11434)[0] == "ai-shrine"
    assert auto_match_avatar(name="Postgres Main", port=5432)[0] == "database-pagoda"
    assert auto_match_avatar(name="Redis Cache", port=6379)[0] == "cache-bolt"

    tiny_svg = base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>").decode("ascii")
    res = save_uploaded_avatar(tmp_path / "avatars", "custom.svg", f"data:image/svg+xml;base64,{tiny_svg}")
    assert res["avatar_kind"] == "file"
    assert (tmp_path / "avatars" / res["avatar_value"]).exists()


def test_server_lifecycle_and_port_discovery(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    db = ServerManagerDB(cfg.db_path)
    sup = ServerSupervisor(cfg, db)

    port = sup.allocate_free_port(start_port=18100, end_port=18999)
    srv = sup.register_server(
        {
            "name": "Test Mini HTTP",
            "blurb": "Ephemeral test HTTP server",
            "port": port,
            "bind_host": "127.0.0.1",
            "expected_exposure": "local_only",
            "command": sys.executable,
            "args": ["-m", "http.server", str(port), "--bind", "127.0.0.1"],
            "cwd": str(tmp_path),
        }
    )
    assert srv["port"] == port
    assert srv["avatar_url"].startswith("/api/v1/avatars/preset/")

    # Port conflict protection
    with pytest.raises(ValueError, match="already registered"):
        sup.register_server({"name": "Duplicate Port", "port": port})

    started = sup.start_server(srv["server_id"])
    assert started["status"] == "started"
    assert started["pid"] > 0

    try:
        # Wait briefly for listener socket to bind
        healthy = False
        for _ in range(20):
            h = sup.check_health(srv["server_id"])
            if h["healthy"]:
                healthy = True
                break
            time.sleep(0.15)
        assert healthy

        scan = scan_listening_ports(db, include_upnp=False, include_firewall=False)
        found = [l for l in scan["listeners"] if l["port"] == port]
        assert found, "Started server should appear in port scan"
        assert found[0]["exposure"] == "local_only"
        assert found[0]["registered"] is True
        assert found[0]["server_id"] == srv["server_id"]

        logs = sup.read_server_logs(srv["server_id"])
        assert any("Starting Test Mini HTTP" in line for line in logs["lines"])
    finally:
        stopped = sup.stop_server(srv["server_id"])
        assert stopped["status"] == "stopped"


def test_threat_detector_beaconing_lolbin_allowlist_and_keisaku(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    cfg.beacon_min_samples = 5
    db = ServerManagerDB(cfg.db_path)
    detector = ThreatDetector(cfg, db)

    # 1. Seed baseline cleanly
    detector.evaluate({"listeners": []}, {"connections": []})

    # 2. LOLBin talking to public internet -> fires reverse_shell_lolbin
    alerts = detector.evaluate(
        {"listeners": []},
        {
            "connections": [
                {
                    "scope": "internet",
                    "pid": 999991,
                    "process_name": "powershell.exe",
                    "exe_path": "",
                    "local_ip": "192.168.1.10",
                    "local_port": 51234,
                    "remote_ip": "198.51.100.77",
                    "remote_port": 443,
                    "remote_hostname": "",
                    "status": "ESTABLISHED",
                }
            ]
        },
    )
    assert any(a["category"] == "reverse_shell_lolbin" for a in alerts)
    lol_alert = next(a for a in alerts if a["category"] == "reverse_shell_lolbin")

    # 3. "Let it pass" snoozes the alert and prevents immediate re-trigger
    snoozed = resolve_threat_alert(cfg, db, lol_alert["alert_id"], decision="pass", snooze_minutes=30)
    assert snoozed["status"] == "snoozed"
    alerts_again = detector.evaluate(
        {"listeners": []},
        {
            "connections": [
                {
                    "scope": "internet",
                    "pid": 999991,
                    "process_name": "powershell.exe",
                    "exe_path": "",
                    "local_ip": "192.168.1.10",
                    "local_port": 51234,
                    "remote_ip": "198.51.100.77",
                    "remote_port": 443,
                    "remote_hostname": "",
                    "status": "ESTABLISHED",
                }
            ]
        },
    )
    assert not alerts_again

    # 4. "Not a threat" allowlists and stops alerts permanently
    trusted = resolve_threat_alert(cfg, db, lol_alert["alert_id"], decision="not_a_threat")
    assert trusted["status"] == "trusted"
    assert db.is_allowlisted(category="reverse_shell_lolbin", process_name="powershell.exe")

    # 5. Beaconing cadence detection (5 periodic callbacks ~10s apart -> low jitter CV)
    from collections import deque

    beacon_hits = deque([1000.0, 1010.0, 1020.2, 1030.1, 1040.0])
    b_res = detector._analyze_beaconing(beacon_hits)
    assert b_res is not None
    assert b_res["cv"] < 0.05

    # 6. Keisaku Strike on a real disposable sleeper process -> forensic snapshot + termination
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        strike_alert, _ = db.create_or_bump_alert(
            {
                "fingerprint": "strike-test-fp",
                "category": "known_c2_ioc",
                "severity": "critical",
                "title": "Test disposable offender",
                "summary": "Disposable python sleeper for Keisaku strike verification",
                "pid": sleeper.pid,
                "process_name": "python",
                "exe_path": sys.executable,
                "remote_addr": "203.0.113.9",
                "remote_port": 4444,
            }
        )
        # Dry run first
        preview = resolve_threat_alert(cfg, db, strike_alert["alert_id"], decision="strike", block_firewall=True, dry_run=True)
        assert preview["status"] == "dry_run"
        assert preview["would_kill_pid"] == sleeper.pid

        # Real strike
        struck = resolve_threat_alert(cfg, db, strike_alert["alert_id"], decision="strike", block_firewall=False, dry_run=False)
        assert struck["status"] == "struck"
        assert struck["kill_result"]["killed"] is True
        fpath = Path(struck["forensic_path"])
        assert fpath.exists()
        dump = json.loads(fpath.read_text(encoding="utf-8"))
        assert dump["process_snapshot"]["pid"] == sleeper.pid
    finally:
        if sleeper.poll() is None:
            sleeper.kill()


def test_daemon_http_api_end_to_end(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    core = DaemonCore(cfg)
    httpd = build_http_server(core, host="127.0.0.1", port=0)
    port = httpd.server_address[1]
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()

    try:
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            r_html = client.get(f"{base}/")
            assert r_html.status_code == 200
            assert "Roshi's Server Manager" in r_html.text

            r_head_root = client.head(f"{base}/")
            assert r_head_root.status_code == 200
            assert int(r_head_root.headers.get("content-length", "0")) > 0

            r_head_health = client.head(f"{base}/api/v1/health")
            assert r_head_health.status_code == 200

            r_doc = client.get(f"{base}/api/v1/doctor")
            assert r_doc.status_code == 200
            assert r_doc.json()["status"] == "ok"

            r_pre = client.get(f"{base}/api/v1/avatars/presets")
            assert len(r_pre.json()["presets"]) >= 10

            r_reg = client.post(
                f"{base}/api/v1/servers",
                json={"name": "API Demo", "blurb": "Local API test", "port": 18991},
            )
            assert r_reg.status_code == 200
            sid = r_reg.json()["server"]["server_id"]

            r_tr = client.get(f"{base}/api/v1/traffic")
            assert r_tr.status_code == 200
            assert "scope_counts" in r_tr.json()

            r_test = client.post(f"{base}/api/v1/alerts/test", json={"launch_popup": False})
            assert r_test.status_code == 200
            aid = r_test.json()["alert"]["alert_id"]

            r_kei_page = client.get(f"{base}/keisaku/{aid}")
            assert r_kei_page.status_code == 200
            assert "ROSHI'S WATCH" in r_kei_page.text
            assert "STRIKE WITH KEISAKU" in r_kei_page.text

            r_res = client.post(f"{base}/api/v1/alerts/{aid}/resolve", json={"decision": "strike", "dry_run": False})
            assert r_res.status_code == 200
            assert r_res.json()["status"] == "struck"

            r_doc2 = client.get(f"{base}/api/v1/doctor")
            doc_json = r_doc2.json()
            assert "os_notifications" in doc_json
            assert "speech_status" in doc_json
            assert "app_browser" in doc_json

            r_del = client.delete(f"{base}/api/v1/servers/{sid}")
            assert r_del.status_code == 200
    finally:
        core.stop_monitor()
        httpd.shutdown()
        httpd.server_close()


def test_cross_platform_macos_and_linux_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from server_manager_mcp.keisaku import find_app_mode_browser
    from server_manager_mcp.platform_net import get_os_notification_status, install_os_autostart

    cfg = _make_cfg(tmp_path)

    # Linux browser discovery (shutil.which)
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/chromium" if name == "chromium" else None)
    exe, label = find_app_mode_browser()
    assert exe == "/usr/bin/chromium"
    assert label == "Chromium"

    # Linux GNOME DND detection
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/gsettings" if name == "gsettings" else None)
    monkeypatch.setattr("server_manager_mcp.platform_net._run_quiet", lambda cmd, timeout=2.5: (0, "false\n", ""))
    st_linux = get_os_notification_status()
    assert st_linux["dnd_active"] is True
    assert st_linux["toasts_enabled"] is False

    # Linux XDG autostart dry-run fallback when systemctl isn't present
    monkeypatch.setattr("shutil.which", lambda name: None)
    auto_xdg = install_os_autostart(cfg, dry_run=True)
    assert auto_xdg["platform"] == "linux_xdg"
    assert ".desktop" in auto_xdg["target"]

    # macOS LaunchAgent autostart dry-run + Do Not Disturb check
    monkeypatch.setattr("platform.system", lambda: "Darwin")
    auto_mac = install_os_autostart(cfg, dry_run=True)
    assert auto_mac["platform"] == "macos"
    assert "com.roshi.server-manager.plist" in auto_mac["target"]

    monkeypatch.setattr("server_manager_mcp.platform_net._run_quiet", lambda cmd, timeout=2.5: (0, "1\n", ""))
    st_mac = get_os_notification_status()
    assert st_mac["dnd_active"] is True
    assert st_mac["toasts_enabled"] is False


def test_alert_coalescing_escalation_and_local_hostnames(tmp_path: Path) -> None:
    from server_manager_mcp.hostnames import get_hosts_sync_status, localhost_alias_for, slugify_hostname

    cfg = _make_cfg(tmp_path)
    db = ServerManagerDB(cfg.db_path)

    # 1. Repeated hits for same fingerprint coalesce into ONE alert and escalate severity
    first_alert, pop1 = db.create_or_bump_alert(
        {
            "fingerprint": "same-proc-fp",
            "category": "exfil_or_scan_burst",
            "severity": "low",
            "title": "High external fan-out burst",
            "summary": "Burst 1",
            "process_name": "noisy.exe",
            "remote_addr": "1.1.1.1",
            "remote_port": 443,
        }
    )
    assert pop1 is True
    assert first_alert["severity"] == "low"

    for i in range(2, 11):
        bumped, pop_n = db.create_or_bump_alert(
            {
                "fingerprint": "same-proc-fp",
                "category": "exfil_or_scan_burst",
                "severity": "low",
                "title": "High external fan-out burst",
                "summary": f"Burst {i}",
                "process_name": "noisy.exe",
                "remote_addr": f"198.51.100.{i}",
                "remote_port": 443,
            }
        )
        assert pop_n is False
        assert bumped["alert_id"] == first_alert["alert_id"]

    all_alerts = db.list_alerts(status="all")
    assert len(all_alerts) == 1
    assert all_alerts[0]["severity"] == "critical"  # escalated after 10 hits
    assert all_alerts[0]["evidence"]["occurrence_count"] == 10
    assert "[×10]" in all_alerts[0]["title"]

    # 2. Canonical Roshi local hostnames & zero-config .localhost aliases
    assert slugify_hostname("roshi-recorder-mcp") == "roshi.recorder.local"
    assert slugify_hostname("roshi-speech-mcp") == "roshi.speech.local"
    assert localhost_alias_for("roshi.speech.local") == "roshi.speech.localhost"

    sup = ServerSupervisor(cfg, db)
    s = sup.register_server({"name": "roshi-speech-mcp", "blurb": "Local TTS", "port": 8765})
    assert s["local_hostname"] == "roshi.speech.local"
    assert s["localhost_alias"] == "roshi.speech.localhost"

    hstatus = get_hosts_sync_status(db, daemon_port=8790)
    hosts = [r["hostname"] for r in hstatus["routes"]]
    assert "roshi.servers.local" in hosts
    assert "roshi.speech.local" in hosts
    assert "roshi.models.local" in hosts
    assert "roshi.board.local" in hosts
    assert "roshi.env.local" in hosts
    assert "roshi.onelegal.local" in hosts
    route_by_host = {r["hostname"]: r for r in hstatus["routes"]}
    assert route_by_host["roshi.servers.local"]["url"] == "https://roshi.servers.local/"
    assert route_by_host["roshi.env.local"]["url"] == "https://roshi.env.local/"
    assert route_by_host["roshi.env.local"]["port"] == 8795
    assert route_by_host["roshi.onelegal.local"]["url"] == "https://roshi.onelegal.local/"
    assert route_by_host["roshi.onelegal.local"]["port"] == 8794
    assert cfg.dashboard_url == "https://roshi.servers.local/"
    assert cfg.daemon_base_url == "https://roshi.servers.local"

    # 3. Verify mDNS A-record packet encoding & question parsing
    from server_manager_mcp.hostnames import _encode_dns_name, _parse_dns_questions, build_mdns_a_response
    import struct

    q_pkt = struct.pack("!HHHHHH", 0x1234, 0, 1, 0, 0, 0) + _encode_dns_name("roshi.servers.local") + struct.pack("!HH", 1, 1)
    parsed = _parse_dns_questions(q_pkt)
    assert parsed == [("roshi.servers.local", 1, 1)]
    resp = build_mdns_a_response("roshi.servers.local", "127.0.0.1")
    assert b"\x7f\x00\x00\x01" in resp


def test_shared_roshi_tls_ca_and_leaf_sans(tmp_path: Path) -> None:
    from server_manager_mcp.tls import build_ssl_context, ensure_roshi_tls_certs, install_ca_trust

    cfg = _make_cfg(tmp_path)
    info = ensure_roshi_tls_certs(cfg, ["roshi.custom.local", "roshi.servers.local"])
    assert info["ready"] is True
    assert Path(info["ca_cert_path"]).exists()
    assert Path(info["leaf_cert_path"]).exists()
    assert "roshi.servers.local" in info["dns_sans"]
    assert "roshi.models.local" in info["dns_sans"]
    assert "roshi.board.local" in info["dns_sans"]
    assert "roshi.env.local" in info["dns_sans"]
    assert "roshi.onelegal.local" in info["dns_sans"]
    assert "roshi.custom.local" in info["dns_sans"]
    assert "roshi.custom.localhost" in info["dns_sans"]

    ctx, _ = build_ssl_context(cfg, ["roshi.custom.local"])
    assert ctx is not None

    dry = install_ca_trust(cfg, ["roshi.servers.local"], dry_run=True)
    assert dry["status"] == "dry_run"


def test_unified_ecosystem_install_flow(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from server_manager_mcp.installer import get_install_marker_path, run_ecosystem_install, run_elevated_worker

    cfg = _make_cfg(tmp_path)
    fake_hosts = tmp_path / "hosts"
    fake_hosts.write_text("# existing hosts\n127.0.0.1 localhost\n", encoding="utf-8")

    # Keep test hermetic even on machines where Roshi CA & hosts are already installed
    monkeypatch.setattr("server_manager_mcp.hostnames.get_hosts_file_path", lambda: fake_hosts)
    monkeypatch.setattr("server_manager_mcp.installer.get_ca_trust_status", lambda *a, **kw: {"trusted": False})

    # 1. Dry run generates CA + leaf cert and previews trust + hosts sync without touching OS
    dry = run_ecosystem_install(cfg, dry_run=True)
    assert dry["status"] == "dry_run"
    assert dry["certs"]["ready"] is True
    assert Path(dry["certs"]["ca_cert_path"]).exists()
    assert not get_install_marker_path(cfg).exists()

    # 2. Non-interactive (pytest / CI / isolated desktop) generates certs safely without hanging on GUI prompts
    deferred = run_ecosystem_install(cfg, dry_run=False)
    assert deferred["interactive_desktop"] is False
    assert deferred["status"] != "configured"
    assert deferred["certs"]["ready"] is True
    assert not get_install_marker_path(cfg).exists()

    # 3. Single-instance lock prevents parallel MCP launches from popping duplicate prompts
    run_lock = cfg.state_dir / ".install_run.lock"
    run_lock.write_text("99999", encoding="utf-8")
    try:
        dup = run_ecosystem_install(cfg, first_run_only=True)
        assert dup["status"] == "already_in_progress"
    finally:
        run_lock.unlink(missing_ok=True)

    # 4. Elevated worker writes managed roshi.*.local block cleanly into hosts file
    monkeypatch.setattr("server_manager_mcp.hostnames.is_admin_or_root", lambda: True)
    monkeypatch.setattr("server_manager_mcp.installer.is_admin_or_root", lambda: True)
    monkeypatch.setattr("server_manager_mcp.installer.install_ca_trust", lambda *a, **kw: {"status": "trusted"})
    monkeypatch.setattr("server_manager_mcp.installer.get_ca_trust_status", lambda *a, **kw: {"trusted": True})

    wres = run_elevated_worker(cfg, trust_ca=True, sync_hosts=True)
    assert wres["status"] == "ok"
    assert wres["hosts_sync"]["status"] == "synced"
    hosts_text = fake_hosts.read_text(encoding="utf-8")
    assert "127.0.0.1 roshi.servers.local" in hosts_text
    assert "127.0.0.1 roshi.models.local" in hosts_text
    assert "127.0.0.1 roshi.board.local" in hosts_text
    assert "127.0.0.1 roshi.speech.local" in hosts_text

    # 5. Subsequent first_run_only call sees both configured, writes marker, and short-circuits on repeat
    done = run_ecosystem_install(cfg, first_run_only=True)
    assert done["status"] == "configured"
    assert get_install_marker_path(cfg).exists()

    again = run_ecosystem_install(cfg, first_run_only=True)
    assert again["status"] == "already_initialized"





