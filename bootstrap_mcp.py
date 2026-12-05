"""Zero-config stdlib bootstrapper for Roshi's Server Manager MCP server.

Ensures a dedicated lightweight virtual environment with core packages exists,
logging any one-time setup output to stderr so stdout remains clean MCP JSON-RPC.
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
    marker = cache_root / ".deps_ready_v1"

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


def main() -> int:
    py = _find_or_create_venv()
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(PLUGIN_DIR) + (os.pathsep + existing_pp if existing_pp else "")
    return subprocess.call([str(py), str(PLUGIN_DIR / "run_mcp.py")], env=env)


if __name__ == "__main__":
    raise SystemExit(main())
