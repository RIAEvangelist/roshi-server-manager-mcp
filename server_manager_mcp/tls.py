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
