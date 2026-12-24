"""Zero-config stdlib bootstrapper for Roshi's Server Manager MCP server.

Ensures a dedicated lightweight virtual environment with core packages exists,
triggers the one-time Shared Roshi Local HTTPS CA + `roshi.*.local` hostname
setup in the background (so MCP stdio handshake never blocks or times out),
and logs any setup output strictly to stderr so stdout remains clean MCP JSON-RPC.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent
REQUIREMENTS = [
    "mcp>=2.0.0",
    "psutil>=5.9.0",
    "httpx>=0.27.0",
    "cryptography>=42.0.0",
]


def _venv_python(venv_dir: Path) -> Path:
    if sys.platform == "win32":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _select_base_python() -> str:
    if sys.version_info < (3, 14):
        return sys.executable
    for cand in (
        shutil.which("python3.13"),
        shutil.which("python3.12"),
        shutil.which("python3.11"),
    ):
        if cand and Path(cand).exists():
            return cand
    return sys.executable


def _find_or_create_venv() -> Path:
    local_venv = PLUGIN_DIR / ".venv"
    if _venv_python(local_venv).exists():
        return _venv_python(local_venv)

    cache_root = Path(
        os.environ.get("SERVER_MANAGER_MCP_VENV_DIR")
        or (Path.home() / ".cache" / "roshi-server-manager-mcp" / "venv")
    )
    py = _venv_python(cache_root)
    marker = cache_root / ".deps_ready_v2"

    if not py.exists() or not marker.exists():
        sys.stderr.write(
            f"[roshi-server-manager-mcp] Initializing lightweight Python environment at {cache_root}...\n"
        )
        sys.stderr.flush()
        cache_root.parent.mkdir(parents=True, exist_ok=True)
        if not py.exists():
            base_py = _select_base_python()
            if Path(base_py).resolve() == Path(sys.executable).resolve():
                venv.create(cache_root, with_pip=True)
            else:
                subprocess.run(
                    [base_py, "-m", "venv", str(cache_root)],
                    stdout=sys.stderr,
                    stderr=sys.stderr,
                    check=True,
                )
        subprocess.run(
            [str(py), "-m", "pip", "install", "--quiet", *REQUIREMENTS],
            stdout=sys.stderr,
            stderr=sys.stderr,
            check=True,
        )
        marker.write_text("ok\n", encoding="utf-8")
        sys.stderr.write("[roshi-server-manager-mcp] Environment ready.\n")
        sys.stderr.flush()

    return py


def _maybe_run_first_time_https_install(py: Path, env: dict[str, str]) -> None:
    """Trigger the one-time Shared Roshi Local HTTPS CA + `roshi.*.local` setup on first MCP install."""
    if os.environ.get("ROSHI_SKIP_INTERACTIVE_INSTALL", "").strip().lower() in ("1", "true", "yes"):
        return
    if os.environ.get("CI", "").strip().lower() in ("1", "true", "yes"):
        return

    state_dir = Path(
        os.environ.get("ROSHI_SERVER_MANAGER_STATE_DIR")
        or (Path.home() / ".roshi-server-manager-mcp")
    )
    marker = state_dir / ".install_setup_v1.json"
    ca_crt = state_dir / "certs" / "roshi-local-ca.crt"
    if marker.exists() and ca_crt.exists():
        return

    state_dir.mkdir(parents=True, exist_ok=True)
    # Single-instance guard: hosts like Antigravity may spawn 2+ MCP workers simultaneously;
    # only the first worker should launch the one-time OS trust/hosts prompt!
    spawn_lock = state_dir / ".install_spawn.lock"
    try:
        if spawn_lock.exists():
            import time

            lock_pid: int | None = None
            try:
                raw_pid = spawn_lock.read_text(encoding="utf-8", errors="ignore").strip()
                lock_pid = int(raw_pid) if raw_pid else None
            except Exception:
                lock_pid = None

            pid_alive = False
            if lock_pid and lock_pid > 0:
                if sys.platform == "win32":
                    try:
                        import ctypes

                        handle = ctypes.windll.kernel32.OpenProcess(0x00100000, False, lock_pid)
                        if handle:
                            try:
                                pid_alive = int(ctypes.windll.kernel32.WaitForSingleObject(handle, 0)) == 0x00000102
                            finally:
                                ctypes.windll.kernel32.CloseHandle(handle)
                    except Exception:
                        pid_alive = False
                else:
                    try:
                        os.kill(lock_pid, 0)
                        pid_alive = True
                    except ProcessLookupError:
                        pid_alive = False
                    except PermissionError:
                        pid_alive = True
                    except OSError:
                        pid_alive = False

            if not pid_alive and (time.time() - spawn_lock.stat().st_mtime) > 180.0:
                spawn_lock.unlink(missing_ok=True)
        fd = os.open(str(spawn_lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode("ascii"))
        os.close(fd)
    except FileExistsError:
        return
    except OSError:
        pass
    log_path = state_dir / "install_setup.log"
    sys.stderr.write(
        "[roshi-server-manager-mcp] Running first-time Shared Local HTTPS CA & roshi.*.local setup...\n"
    )
    sys.stderr.flush()

    # Pre-generate CA & leaf cert synchronously (~35ms) so daemon & installer share the exact same CA
    if not ca_crt.exists():
        try:
            subprocess.run(
                [
                    str(py),
                    "-c",
                    "from server_manager_mcp.config import load_config; "
                    "from server_manager_mcp.tls import ensure_roshi_tls_certs; "
                    "ensure_roshi_tls_certs(load_config(), [])",
                ],
                env=env,
                stdout=sys.stderr,
                stderr=sys.stderr,
                timeout=15,
            )
        except Exception:
            pass

    launch_py = str(py)
    if sys.platform == "win32":
        pyw = py.with_name("pythonw.exe")
        if pyw.exists():
            launch_py = str(pyw)

    try:
        log_fh = open(log_path, "a", encoding="utf-8")
        kwargs: dict[str, object] = {
            "env": env,
            "stdout": log_fh,
            "stderr": subprocess.STDOUT,
            "stdin": subprocess.DEVNULL,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = (
                getattr(subprocess, "DETACHED_PROCESS", 0)
                | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen([launch_py, "-m", "server_manager_mcp.installer", "--first-run"], **kwargs)  # type: ignore[arg-type]
        log_fh.close()
    except Exception as exc:
        sys.stderr.write(f"[roshi-server-manager-mcp] First-time HTTPS setup skipped: {exc}\n")
        sys.stderr.flush()


def main() -> int:
    py = _find_or_create_venv()
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(PLUGIN_DIR) + (os.pathsep + existing_pp if existing_pp else "")
    _maybe_run_first_time_https_install(py, env)
    launch_py = py
    try:
        if str(PLUGIN_DIR) not in sys.path:
            sys.path.insert(0, str(PLUGIN_DIR))
        from server_manager_mcp.process_identity import ensure_branded_launcher

        logo_png = PLUGIN_DIR / "assets" / "logo.png"
        branded_exe, extra_env = ensure_branded_launcher(
            plugin_id="roshi-server-manager-mcp",
            display_name="Roshi's Server Manager MCP",
            venv_dir=py.parent.parent,
            logo_png_path=logo_png if logo_png.exists() else None,
        )
        if branded_exe.exists():
            launch_py = branded_exe
            env.update(extra_env)
    except Exception:
        pass
    cmd = [str(launch_py), str(PLUGIN_DIR / "run_mcp.py")]
    if sys.platform != "win32":
        os.execve(cmd[0], cmd, env)
    return subprocess.call(cmd, env=env)


if __name__ == "__main__":
    raise SystemExit(main())
