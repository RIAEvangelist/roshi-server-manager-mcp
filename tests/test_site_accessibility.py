"""WAI-ARIA, keyboard navigation, responsive overflow, and auto-locale tests."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from server_manager_mcp import dashboard, keisaku, lan_share, tls

ROOT = Path(__file__).resolve().parent.parent
SITE_DIR = ROOT / "site"
HTML_PAGES = ("index.html", "ecosystem.html", "security.html")


def _extract_script_blocks(html_text: str) -> list[str]:
    return re.findall(r"<script[^>]*>(.*?)</script>", html_text, flags=re.S | re.I)


def test_site_pages_have_skip_links_landmarks_and_i18n_hooks() -> None:
    for name in HTML_PAGES:
        text = (SITE_DIR / name).read_text(encoding="utf-8")
        assert 'class="skip-link" href="#main-content"' in text, f"{name} missing skip-link"
        assert '<main id="main-content" tabindex="-1">' in text, f"{name} missing main landmark"
        assert 'data-i18n="nav_overview"' in text, f"{name} missing nav_overview i18n key"
        assert 'aria-current="page"' in text, f"{name} missing aria-current"
        assert 'src="app.js"' in text, f"{name} missing app.js script"


def test_site_css_has_skip_link_focus_overflow_and_mobile_rules() -> None:
    css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    for token in (
        ":focus-visible",
        ".skip-link",
        ".sr-only",
        ".site-lang-select",
        "overflow-wrap: anywhere;",
        "min-width: 0;",
        "max-inline-size: 100%;",
    ):
        assert token in css, f"Missing CSS safeguard: {token}"


def test_site_app_js_uses_no_innerhtml_and_supports_10_locales(tmp_path: Path) -> None:
    app_js = (SITE_DIR / "app.js").read_text(encoding="utf-8")
    assert "innerHTML" not in app_js
    assert "navigator.languages" in app_js
    assert "Intl.Locale" in app_js

    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js not installed")

    syntax = subprocess.run([node, "--check", str(SITE_DIR / "app.js")], capture_output=True, text=True)
    assert syntax.returncode == 0, syntax.stderr

    probe = tmp_path / "probe_i18n.js"
    probe.write_text(
        "const fs = require('fs');\n"
        "global.window = { location: { search: '' }, localStorage: { getItem: () => null, setItem: () => {} } };\n"
        "global.navigator = { languages: ['es-MX', 'en-US'], language: 'es-MX' };\n"
        "global.document = {\n"
        "  documentElement: { lang: 'en', dir: 'ltr' },\n"
        "  addEventListener: () => {},\n"
        "  querySelector: () => null,\n"
        "  querySelectorAll: () => [],\n"
        "  getElementById: () => null,\n"
        "  createElement: () => ({ setAttribute: () => {}, appendChild: () => {}, addEventListener: () => {} }),\n"
        "};\n"
        f"eval(fs.readFileSync({json.dumps(str(SITE_DIR / 'app.js'))}, 'utf8'));\n"
        "const i18n = global.window.RoshiServerManagerSiteI18n;\n"
        "if (i18n.locales.length !== 10) throw new Error('expected 10 locales, got ' + i18n.locales.length);\n"
        "if (i18n.resolveLocale(['es-MX', 'en']) !== 'es') throw new Error('es-MX mismatch');\n"
        "if (i18n.resolveLocale(['zh-TW']) !== 'zh-Hans') throw new Error('zh-TW mismatch');\n"
        "if (i18n.resolveLocale(['ar-SA']) !== 'ar') throw new Error('ar-SA mismatch');\n"
        "i18n.applyLocale('ar', false);\n"
        "if (global.document.documentElement.dir !== 'rtl') throw new Error('rtl mismatch');\n"
        "console.log(JSON.stringify(i18n.locales));\n",
        encoding="utf-8",
    )
    res = subprocess.run([node, str(probe)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout.strip()) == [
        "en", "es", "zh-Hans", "hi", "ar", "pt", "fr", "ja", "ko", "de"
    ]


def test_rendered_ui_templates_have_landmarks_locale_init_and_valid_scripts(tmp_path: Path) -> None:
    dash_html = dashboard.DASHBOARD_HTML
    pairing_html = lan_share.render_lan_signin_gate_html(
        "Roshi's Server Manager", canonical_hostname="roshi.servers.local"
    ).decode("utf-8")
    keisaku_html = keisaku.render_keisaku_standalone_html(
        {"id": "a1", "title": "Test Alert", "severity": "high", "category": "beacon"},
        "https://roshi.servers.local",
    )
    trust_html = tls.render_trust_bootstrap_html(
        fingerprint_sha256="AA:BB:CC", machine_name="TestHost", lan_ip="127.0.0.1"
    ).decode("utf-8")

    for name, doc in (
        ("dashboard", dash_html),
        ("pairing", pairing_html),
        ("keisaku", keisaku_html),
        ("trust", trust_html),
    ):
        assert 'class="skip-link" href="#main-content"' in doc, f"{name} missing skip-link"
        assert 'id="main-content"' in doc and 'tabindex="-1"' in doc, f"{name} missing main landmark"
        assert "Intl.Locale" in doc, f"{name} missing auto-locale init"

    assert 'aria-controls="panel-servers"' in dash_html
    assert "ArrowRight" in dash_html and "ArrowLeft" in dash_html
    assert 'role="alert" aria-live="assertive"' in pairing_html

    node = shutil.which("node")
    if node:
        combined = dash_html + "\n" + pairing_html + "\n" + keisaku_html + "\n" + trust_html
        for idx, block in enumerate(_extract_script_blocks(combined)):
            script_file = tmp_path / f"ui_block_{idx}.js"
            script_file.write_text(block, encoding="utf-8")
            chk = subprocess.run([node, "--check", str(script_file)], capture_output=True, text=True)
            assert chk.returncode == 0, f"Script block {idx} failed node --check: {chk.stderr}"
