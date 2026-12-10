"""Shared Roshi Local Root CA & multi-SAN TLS certificate manager (cross-platform: Windows, macOS, Linux).

Generates ONE reusable local Root CA (`~/.roshi-server-manager-mcp/certs/roshi-local-ca.crt`)
and signs a multi-SAN leaf certificate covering all `roshi.<service>.local` and `*.localhost`
domains so every Roshi MCP and local TWiN app gets trusted HTTPS behind Server Manager's
Port-443 reverse proxy without per-service certificate sprawl.
"""

from __future__ import annotations

import datetime
import ipaddress
import os
import platform
import shutil
import ssl
import subprocess
import sys
from pathlib import Path
from typing import Any

from .config import ServerManagerConfig
from .platform_net import is_admin_or_root

CA_COMMON_NAME = "Roshi Local Ecosystem Root CA"


def get_certs_dir(cfg: ServerManagerConfig) -> Path:
    d = cfg.state_dir / "certs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _restrict_key_permissions(path: Path) -> None:
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def ensure_roshi_tls_certs(
    cfg: ServerManagerConfig,
    hostnames: list[str] | set[str],
    *,
    extra_ips: list[str] | set[str] | None = None,
    force_regenerate_leaf: bool = False,
) -> dict[str, Any]:
    """Ensure the shared Roshi Local Root CA and multi-SAN leaf certificate exist and cover all hostnames."""
    certs_dir = get_certs_dir(cfg)
    ca_crt = certs_dir / "roshi-local-ca.crt"
    ca_key = certs_dir / "roshi-local-ca.key"
    leaf_crt = certs_dir / "roshi-local-leaf.crt"
    leaf_key = certs_dir / "roshi-local-leaf.key"
    sans_meta = certs_dir / "leaf_sans.txt"

    desired_dns: set[str] = {
        "localhost",
        "*.roshi.local",
        "*.roshi.localhost",
        "roshi.servers.local",
        "roshi.servers.localhost",
        "roshi.models.local",
        "roshi.models.localhost",
        "roshi.board.local",
        "roshi.board.localhost",
        "roshi.speech.local",
        "roshi.speech.localhost",
        "roshi.recorder.local",
        "roshi.recorder.localhost",
        "roshi.signal.local",
        "roshi.signal.localhost",
        "roshi.chat.local",
        "roshi.chat.localhost",
        "roshi.messages.local",
        "roshi.messages.localhost",
        "roshi.transcription.local",
        "roshi.transcription.localhost",
        "roshi.env.local",
        "roshi.env.localhost",
        "roshi.onelegal.local",
        "roshi.onelegal.localhost",
        "roshi.disk.local",
        "roshi.disk.localhost",
        "roshi.tyler.local",
        "roshi.tyler.localhost",
        "roshi.ftr.local",
        "roshi.ftr.localhost",
    }
    for hn in hostnames:
        clean = (hn or "").strip().lower()
        if clean and "." in clean:
            desired_dns.add(clean)
            if clean.endswith(".local"):
                desired_dns.add(clean[: -len(".local")] + ".localhost")

    desired_ips: list[str] = ["127.0.0.1", "::1"]
    for raw_ip in extra_ips or []:
        clean_ip = (raw_ip or "").strip().strip("[]").split("%", 1)[0]
        try:
            ipaddress.ip_address(clean_ip)
        except ValueError:
            continue
        if clean_ip not in desired_ips:
            desired_ips.append(clean_ip)

    sorted_dns = sorted(desired_dns)
    sorted_meta_lines = [*sorted_dns, *(f"IP:{ip}" for ip in desired_ips)]
    lock_file = certs_dir / ".certgen.lock"
    acquired = False
    for _ in range(40):
        try:
            fd = os.open(str(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            acquired = True
            break
        except FileExistsError:
            try:
                if (datetime.datetime.now().timestamp() - lock_file.stat().st_mtime) > 15.0:
                    lock_file.unlink(missing_ok=True)
            except OSError:
                pass
            import time

            time.sleep(0.05)

    try:
        existing_sans = sans_meta.read_text(encoding="utf-8").splitlines() if sans_meta.exists() else []
        need_ca = not (ca_crt.exists() and ca_key.exists())
        need_leaf = (
            need_ca
            or force_regenerate_leaf
            or not (leaf_crt.exists() and leaf_key.exists())
            or set(sorted_meta_lines) != set(existing_sans)
        )

        if need_ca or need_leaf:
            _generate_with_cryptography(
                ca_crt=ca_crt,
                ca_key=ca_key,
                leaf_crt=leaf_crt,
                leaf_key=leaf_key,
                dns_names=sorted_dns,
                ip_names=desired_ips,
                create_ca=need_ca,
            )
            sans_meta.write_text("\n".join(sorted_meta_lines) + "\n", encoding="utf-8")
    finally:
        if acquired:
            try:
                lock_file.unlink(missing_ok=True)
            except OSError:
                pass

    return {
        "ready": ca_crt.exists() and leaf_crt.exists() and leaf_key.exists(),
        "ca_cert_path": str(ca_crt),
        "leaf_cert_path": str(leaf_crt),
        "leaf_key_path": str(leaf_key),
        "dns_sans": sorted_dns,
        "ip_sans": desired_ips,
        "ca_common_name": CA_COMMON_NAME,
    }


def _generate_with_cryptography(
    *,
    ca_crt: Path,
    ca_key: Path,
    leaf_crt: Path,
    leaf_key: Path,
    dns_names: list[str],
    ip_names: list[str] | None = None,
    create_ca: bool,
) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)

    if create_ca:
        root_priv = ec.generate_private_key(ec.SECP256R1())
        ca_subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Roshi / TWiN Local Ecosystem"),
                x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME),
            ]
        )
        root_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_subject)
            .issuer_name(ca_subject)
            .public_key(root_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_priv.public_key()), critical=False)
            .sign(private_key=root_priv, algorithm=hashes.SHA256())
        )
        ca_key.write_bytes(
            root_priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        _restrict_key_permissions(ca_key)
        ca_crt.write_bytes(root_cert.public_bytes(serialization.Encoding.PEM))
    else:
        root_priv = serialization.load_pem_private_key(ca_key.read_bytes(), password=None)
        root_cert = x509.load_pem_x509_certificate(ca_crt.read_bytes())

    # Generate multi-SAN leaf cert (397 days max for modern Chrome/Edge/Safari compliance)
    srv_priv = ec.generate_private_key(ec.SECP256R1())
    srv_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Roshi / TWiN Local Ecosystem"),
            x509.NameAttribute(NameOID.COMMON_NAME, "roshi.servers.local"),
        ]
    )
    san_entries: list[x509.GeneralName] = [x509.DNSName(d) for d in dns_names]
    for ip_str in ip_names or ["127.0.0.1", "::1"]:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))

    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_subject)
        .issuer_name(root_cert.subject)
        .public_key(srv_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=397))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_priv.public_key()), critical=False)
        .sign(private_key=root_priv, algorithm=hashes.SHA256())
    )

    leaf_key.write_bytes(
        srv_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    _restrict_key_permissions(leaf_key)
    # Include leaf + root CA chain so clients verify cleanly
    leaf_crt.write_bytes(
        srv_cert.public_bytes(serialization.Encoding.PEM) + root_cert.public_bytes(serialization.Encoding.PEM)
    )


def build_ssl_context(
    cfg: ServerManagerConfig,
    hostnames: list[str] | set[str],
    *,
    extra_ips: list[str] | set[str] | None = None,
) -> tuple[ssl.SSLContext, dict[str, Any]]:
    info = ensure_roshi_tls_certs(cfg, hostnames, extra_ips=extra_ips)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=info["leaf_cert_path"], keyfile=info["leaf_key_path"])
    return (ctx, info)


def build_client_ssl_context(cfg: ServerManagerConfig | None = None) -> ssl.SSLContext | bool:
    """Return a client SSLContext trusting both system CAs and the shared Roshi Local Root CA if present."""
    candidates: list[Path] = []
    if cfg is not None:
        candidates.append(cfg.state_dir / "certs" / "roshi-local-ca.crt")
    candidates.append(Path.home() / ".roshi-server-manager-mcp" / "certs" / "roshi-local-ca.crt")
    for ca_path in candidates:
        if ca_path.exists():
            try:
                ctx = ssl.create_default_context()
                ctx.load_verify_locations(cafile=str(ca_path))
                return ctx
            except Exception:
                continue
    return True


def _run_quiet(cmd: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    try:
        kwargs: dict[str, Any] = {"capture_output": True, "text": True, "timeout": timeout}
        if sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(cmd, **kwargs)
        return (p.returncode, p.stdout or "", p.stderr or "")
    except Exception as exc:
        return (-1, "", str(exc))


def _get_ca_sha1_thumbprint(ca_crt: Path) -> str:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        cert = x509.load_pem_x509_certificate(ca_crt.read_bytes())
        return cert.fingerprint(hashes.SHA1()).hex().lower()
    except Exception:
        return ""


def get_ca_trust_status(cfg: ServerManagerConfig, *, port_443_active: bool = False) -> dict[str, Any]:
    """Check whether the exact current shared Roshi Local Root CA is trusted by the OS trust store."""
    certs_dir = get_certs_dir(cfg)
    ca_crt = certs_dir / "roshi-local-ca.crt"
    leaf_crt = certs_dir / "roshi-local-leaf.crt"
    sys_name = platform.system().lower()
    trusted = False
    detail = "CA certificate not generated yet."
    thumbprint = _get_ca_sha1_thumbprint(ca_crt) if ca_crt.exists() else ""

    if ca_crt.exists():
        if sys_name == "windows":
            query = thumbprint or CA_COMMON_NAME
            rc_user, out_user, _ = _run_quiet(["certutil", "-user", "-verifystore", "Root", query], timeout=5.0)
            trusted_user = rc_user == 0 and (thumbprint in out_user.replace(" ", "").lower() if thumbprint else CA_COMMON_NAME.lower() in out_user.lower())
            rc_mach, out_mach, _ = _run_quiet(["certutil", "-verifystore", "Root", query], timeout=5.0)
            trusted_mach = rc_mach == 0 and (thumbprint in out_mach.replace(" ", "").lower() if thumbprint else CA_COMMON_NAME.lower() in out_mach.lower())
            trusted = trusted_user or trusted_mach
            if trusted_mach:
                detail = "Trusted in Windows LocalMachine Root Store (all browsers, Antigravity, PowerShell, local apps)."
            elif trusted_user:
                detail = "Trusted in Windows Current-User Root Store (Chrome, Edge, Antigravity, PowerShell)."
            else:
                detail = "CA generated, not yet trusted in Windows Root Store — click 'Trust Roshi Local CA' (or run 'roshi-servers setup')."
        elif sys_name == "darwin":
            rc, out, _ = _run_quiet(["security", "find-certificate", "-c", CA_COMMON_NAME], timeout=5.0)
            trusted = rc == 0 and CA_COMMON_NAME.lower() in out.lower()
            detail = (
                "Trusted in macOS Keychain."
                if trusted
                else "CA generated, not yet added to macOS Keychain — run 'roshi-servers setup' or click 'Trust Roshi Local CA'."
            )
        else:
            sys_paths = (
                Path("/usr/local/share/ca-certificates/roshi-local-ca.crt"),
                Path("/etc/pki/ca-trust/source/anchors/roshi-local-ca.crt"),
            )
            sys_trusted = any(p.exists() for p in sys_paths)
            nss_trusted = False
            nss_db = Path.home() / ".pki" / "nssdb"
            if shutil.which("certutil") and nss_db.exists():
                rc_nss, out_nss, _ = _run_quiet(["certutil", "-d", f"sql:{nss_db}", "-L", "-n", CA_COMMON_NAME], timeout=4.0)
                nss_trusted = rc_nss == 0 and CA_COMMON_NAME.lower() in out_nss.lower()
            trusted = sys_trusted or nss_trusted
            if sys_trusted:
                detail = "Installed in Linux system CA trust store."
            elif nss_trusted:
                detail = "Trusted in Linux user NSS browser store (~/.pki/nssdb)."
            else:
                detail = "CA generated, not yet installed in Linux trust store — run 'roshi-servers setup'."

    return {
        "os": platform.system(),
        "ca_exists": ca_crt.exists(),
        "leaf_exists": leaf_crt.exists(),
        "ca_cert_path": str(ca_crt),
        "ca_download_url": "/api/v1/tls/ca.crt",
        "ca_common_name": CA_COMMON_NAME,
        "trusted": trusted,
        "port_443_active": port_443_active,
        "detail": detail,
    }


def install_ca_trust(cfg: ServerManagerConfig, hostnames: list[str] | set[str], *, dry_run: bool = False) -> dict[str, Any]:
    """Install the shared Roshi Local Root CA into the OS trust store (Windows/macOS/Linux)."""
    cert_info = ensure_roshi_tls_certs(cfg, hostnames)
    ca_crt = cert_info["ca_cert_path"]
    sys_name = platform.system().lower()
    elevated = is_admin_or_root()

    if not dry_run:
        cur_status = get_ca_trust_status(cfg)
        if cur_status.get("trusted"):
            return {
                "status": "already_trusted",
                "platform": sys_name,
                "ca_cert_path": ca_crt,
                "trust": cur_status,
            }

    if sys_name == "windows":
        # When running elevated (e.g. inside installer UAC), LocalMachine Root installs silently with zero extra prompt!
        # Otherwise CurrentUser Root needs no admin (Windows shows a standard 1-click user confirmation).
        cmd = ["certutil", "-addstore", "Root", ca_crt] if elevated else ["certutil", "-user", "-addstore", "Root", ca_crt]
        if dry_run:
            return {
                "status": "dry_run",
                "platform": "windows",
                "store": "LocalMachine" if elevated else "CurrentUser",
                "command": " ".join(cmd),
                "ca_cert_path": ca_crt,
            }
        kwargs: dict[str, Any] = {"capture_output": True, "text": True, "timeout": 45.0}
        if elevated:
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(cmd, **kwargs)
            ok = proc.returncode == 0
            return {
                "status": "trusted" if ok else "failed",
                "platform": "windows",
                "store": "LocalMachine" if elevated else "CurrentUser",
                "command": " ".join(cmd),
                "stdout": (proc.stdout or "").strip(),
                "stderr": (proc.stderr or "").strip(),
                "trust": get_ca_trust_status(cfg),
            }
        except Exception as exc:
            return {"status": "error", "platform": "windows", "error": str(exc), "command": " ".join(cmd)}

    if sys_name == "darwin":
        if elevated:
            cmd = ["security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", ca_crt]
        else:
            keychain = str(Path.home() / "Library" / "Keychains" / "login.keychain-db")
            cmd = ["security", "add-trusted-cert", "-r", "trustRoot", "-k", keychain, ca_crt]
        if dry_run:
            return {"status": "dry_run", "platform": "macos", "command": " ".join(cmd), "ca_cert_path": ca_crt}
        rc, out, err = _run_quiet(cmd, timeout=30.0)
        return {
            "status": "trusted" if rc == 0 else "elevation_or_prompt_required",
            "platform": "macos",
            "command": " ".join(cmd),
            "stdout": out.strip(),
            "stderr": err.strip(),
            "trust": get_ca_trust_status(cfg),
        }

    # Linux: if root, install into system CA store (Debian/Ubuntu or RHEL/Fedora) AND user NSS DB; else user NSS DB
    nss_db = Path.home() / ".pki" / "nssdb"
    nss_cmd = ["certutil", "-d", f"sql:{nss_db}", "-A", "-t", "C,,", "-n", CA_COMMON_NAME, "-i", ca_crt]
    sudo_hint = f"sudo cp {ca_crt} /usr/local/share/ca-certificates/roshi-local-ca.crt && sudo update-ca-certificates"
    if dry_run:
        return {"status": "dry_run", "platform": "linux", "nss_command": " ".join(nss_cmd), "system_command": sudo_hint}

    sys_ok = False
    if elevated:
        try:
            deb_dir = Path("/usr/local/share/ca-certificates")
            rhel_dir = Path("/etc/pki/ca-trust/source/anchors")
            if deb_dir.exists() and shutil.which("update-ca-certificates"):
                shutil.copy2(ca_crt, deb_dir / "roshi-local-ca.crt")
                rc_u, _, _ = _run_quiet(["update-ca-certificates"], timeout=15.0)
                sys_ok = rc_u == 0
            elif rhel_dir.exists() and shutil.which("update-ca-trust"):
                shutil.copy2(ca_crt, rhel_dir / "roshi-local-ca.crt")
                rc_u, _, _ = _run_quiet(["update-ca-trust", "extract"], timeout=15.0)
                sys_ok = rc_u == 0
        except OSError:
            sys_ok = False

    nss_ok = False
    if shutil.which("certutil") and nss_db.exists():
        rc, _, _ = _run_quiet(nss_cmd, timeout=8.0)
        nss_ok = rc == 0

    status = "trusted" if sys_ok else ("trusted_nss" if nss_ok else "elevation_required")
    return {
        "status": status,
        "platform": "linux",
        "system_trusted": sys_ok,
        "nss_trusted": nss_ok,
        "system_command": sudo_hint,
        "trust": get_ca_trust_status(cfg),
    }


def _pem_cert_to_der(pem_bytes: bytes) -> bytes:
    """Extract raw DER bytes from the first PEM certificate block (pure stdlib)."""
    import base64

    lines = [
        l.strip()
        for l in pem_bytes.decode("ascii", errors="ignore").splitlines()
        if l.strip() and not l.strip().startswith("-----")
    ]
    return base64.b64decode("".join(lines)) if lines else b""


def get_ca_cert_fingerprint_sha256(ca_crt_path: Path) -> str:
    """Return colon-separated SHA-256 fingerprint of the public Root CA cert for visual verification."""
    import hashlib

    if not ca_crt_path.is_file():
        return ""
    der = _pem_cert_to_der(ca_crt_path.read_bytes())
    if not der:
        return ""
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def build_ios_mobileconfig(ca_crt_path: Path, *, machine_name: str = "") -> bytes:
    """Build a valid Apple `.mobileconfig` XML profile embedding the public Roshi Local Root CA."""
    import base64
    import html as _html
    import uuid

    der = _pem_cert_to_der(ca_crt_path.read_bytes()) if ca_crt_path.is_file() else b""
    b64 = base64.b64encode(der).decode("ascii")
    # Wrap at 64 chars for clean XML plist readability
    b64_wrapped = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    host_label = _html.escape(machine_name.strip() or "Local Host")
    cert_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"roshi-local-ca-cert:{b64[:32]}"))
    prof_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"roshi-local-ca-profile:{b64[:32]}"))
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>roshi-local-ca.crt</string>
      <key>PayloadContent</key>
      <data>
{b64_wrapped}
      </data>
      <key>PayloadDescription</key>
      <string>Trusts local HTTPS dashboards hosted by Roshi MCPs on {host_label}.</string>
      <key>PayloadDisplayName</key>
      <string>{_html.escape(CA_COMMON_NAME)}</string>
      <key>PayloadIdentifier</key>
      <string>local.roshi.ca.cert</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>{cert_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>1-time public Root CA certificate for trusted local HTTPS &amp; installable PWAs across Roshi MCPs on {host_label}.</string>
  <key>PayloadDisplayName</key>
  <string>Roshi Local HTTPS ({host_label})</string>
  <key>PayloadIdentifier</key>
  <string>local.roshi.ca.profile</string>
  <key>PayloadOrganization</key>
  <string>Roshi / TWiN Local Ecosystem</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{prof_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"""
    return xml.encode("utf-8")


def render_trust_bootstrap_html(*, fingerprint_sha256: str, machine_name: str = "", lan_ip: str = "") -> bytes:
    """Render sleek dark-gold LAN-only certificate install guide for iOS, Android, macOS, Windows, and Linux."""
    import html as _html

    safe_host = _html.escape(machine_name.strip() or "this computer")
    safe_fp = _html.escape(fingerprint_sha256 or "unavailable")
    safe_ip = _html.escape(lan_ip or "")
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Trust Roshi Local HTTPS Certificate</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
    background: radial-gradient(circle at 50% 25%, #111d30 0%, #08101c 75%);
    color: #e6eef8; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    padding: 18px;
  }}
  .card {{
    width: 100%; max-width: 500px; padding: 26px 24px; border-radius: 18px;
    background: rgba(14, 23, 38, 0.95); border: 1px solid rgba(212, 168, 83, 0.36);
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
  }}
  .pill {{
    display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700;
    color: #7dd3fc; background: rgba(56, 189, 248, 0.14); border: 1px solid rgba(56, 189, 248, 0.34);
    margin-bottom: 10px;
  }}
  h1 {{ margin: 0 0 8px; font-size: 21px; color: #f8fafc; }}
  p {{ margin: 0 0 14px; font-size: 13.5px; color: #9aa9be; line-height: 1.5; }}
  .btns {{ display: flex; flex-direction: column; gap: 10px; margin: 16px 0; }}
  a.btn {{
    display: block; text-align: center; text-decoration: none; padding: 12px 16px; border-radius: 10px;
    font-weight: 700; font-size: 14px;
  }}
  a.btn-primary {{ background: linear-gradient(135deg, #d4a853, #e6c278); color: #08101c; }}
  a.btn-secondary {{ background: #132035; color: #e6eef8; border: 1px solid #2b3c54; }}
  .steps {{
    background: #08101c; border: 1px solid #1e2d44; border-radius: 12px; padding: 14px 16px;
    font-size: 13px; color: #c7d4e6; line-height: 1.55; margin-top: 12px;
  }}
  .steps h3 {{ margin: 0 0 6px; font-size: 13px; color: #f3d285; }}
  .steps ol {{ margin: 0; padding-left: 18px; }}
  .fp {{
    margin-top: 14px; padding: 10px 12px; border-radius: 10px; background: rgba(8,16,28,0.85);
    border: 1px solid rgba(255,255,255,0.08); font-family: ui-monospace, Menlo, Consolas, monospace;
    font-size: 11px; color: #9aa9be; word-break: break-all;
  }}
  .fp strong {{ display: block; color: #e6eef8; font-family: system-ui, sans-serif; margin-bottom: 4px; font-size: 11.5px; }}
</style>
</head>
<body>
  <div class="card">
    <div class="pill">LOCAL LAN HTTPS SETUP &bull; PUBLIC CERT ONLY</div>
    <h1>Trust Roshi Local HTTPS</h1>
    <p>Install this 1-time public Root CA certificate from <strong>{safe_host}</strong>{f" ({safe_ip})" if safe_ip else ""} to unlock green-padlock HTTPS and <strong>Add to Home Screen (PWA)</strong> across all Roshi MCPs on your Wi-Fi.</p>
    <div class="btns">
      <a class="btn btn-primary" id="ios-btn" href="/trust/roshi-local-ca.mobileconfig">Download for iPhone / iPad / Mac (.mobileconfig)</a>
      <a class="btn btn-secondary" id="crt-btn" href="/trust/roshi-local-ca.crt">Download for Android / Windows / Linux (.crt)</a>
    </div>
    <div class="steps" id="os-steps"></div>
    <div class="fp">
      <strong>SHA-256 Certificate Fingerprint (verify matches host PC):</strong>
      {safe_fp}
    </div>
  </div>
  <script>
    (function(){{
      var ua = navigator.userAgent || '';
      var box = document.getElementById('os-steps');
      var iosBtn = document.getElementById('ios-btn');
      var crtBtn = document.getElementById('crt-btn');
      if (/iPhone|iPad|iPod/i.test(ua)) {{
        box.innerHTML = '<h3>iPhone / iPad (2 quick steps)</h3><ol><li>Tap the gold <strong>.mobileconfig</strong> button above and tap <strong>Allow</strong>.</li><li>Open <strong>Settings &rarr; Profile Downloaded &rarr; Install</strong>, then enable trust at <strong>Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings</strong>.</li></ol>';
      }} else if (/Android/i.test(ua)) {{
        iosBtn.className = 'btn btn-secondary'; crtBtn.className = 'btn btn-primary';
        box.innerHTML = '<h3>Android (2 quick steps)</h3><ol><li>Tap the gold <strong>.crt</strong> button above to download <code>roshi-local-ca.crt</code>.</li><li>Open <strong>Settings &rarr; Security &rarr; Encryption &amp; credentials &rarr; Install a certificate &rarr; CA certificate</strong> and pick the file.</li></ol>';
      }} else if (/Macintosh/i.test(ua)) {{
        box.innerHTML = '<h3>macOS</h3><ol><li>Download <strong>.mobileconfig</strong> (or <strong>.crt</strong>), open it in <strong>System Settings &rarr; Profiles</strong> or <strong>Keychain Access</strong>, and set to <strong>Always Trust</strong>.</li></ol>';
      }} else if (/Windows/i.test(ua)) {{
        iosBtn.className = 'btn btn-secondary'; crtBtn.className = 'btn btn-primary';
        box.innerHTML = '<h3>Windows (No Admin Required)</h3><ol><li>Download <strong>roshi-local-ca.crt</strong> above.</li><li>Double-click &rarr; <strong>Install Certificate &rarr; Current User &rarr; Place in Trusted Root Certification Authorities</strong> (or run <code>certutil -user -addstore Root roshi-local-ca.crt</code>).</li></ol>';
      }} else {{
        iosBtn.className = 'btn btn-secondary'; crtBtn.className = 'btn btn-primary';
        box.innerHTML = '<h3>Linux / Other Devices</h3><ol><li>Download <strong>roshi-local-ca.crt</strong> and install it into your OS/browser CA store (e.g. <code>sudo cp roshi-local-ca.crt /usr/local/share/ca-certificates/ &amp;&amp; sudo update-ca-certificates</code>).</li></ol>';
      }}
    }})();
  </script>
</body>
</html>"""
    return doc.encode("utf-8")
