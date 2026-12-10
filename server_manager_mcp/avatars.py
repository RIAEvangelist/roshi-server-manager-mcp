"""Built-in custom SVG avatars, auto-matched service emblems, and uploaded image management."""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path
from typing import Any

# Curated, crisp, self-contained SVG presets for registered servers.
# Every preset uses rich dark-Zen & neon gradients matching Roshi's dashboard palette.
AVATAR_PRESETS: dict[str, dict[str, str]] = {
    "zen-lantern": {
        "label": "Zen Lantern",
        "category": "web",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#101d32"/>
          <path d="M22 24h36l-4 7H26l-4-7Z" fill="#d4a853"/>
          <rect x="27" y="31" width="26" height="24" rx="4" fill="#1b304f" stroke="#d4a853" stroke-width="2.5"/>
          <circle cx="40" cy="43" r="6" fill="#f59e0b"/>
          <rect x="24" y="55" width="32" height="5" rx="2.5" fill="#d4a853"/>
          <rect x="36" y="16" width="8" height="8" rx="2" fill="#9aa9be"/>
        </svg>""",
    },
    "ai-shrine": {
        "label": "AI Model Shrine",
        "category": "ai",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#111a2e"/>
          <circle cx="40" cy="40" r="24" stroke="#a78bfa" stroke-width="2.5" stroke-dasharray="6 4"/>
          <polygon points="40,18 58,40 40,62 22,40" fill="#1e293b" stroke="#38bdf8" stroke-width="2.5"/>
          <circle cx="40" cy="40" r="7" fill="#a78bfa"/>
        </svg>""",
    },
    "api-gateway": {
        "label": "API Gateway",
        "category": "api",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#0d1c2e"/>
          <path d="M16 40h14m20 0h14M40 16v14m0 20v14" stroke="#38bdf8" stroke-width="3" stroke-linecap="round"/>
          <rect x="29" y="29" width="22" height="22" rx="6" fill="#152b45" stroke="#34d399" stroke-width="2.5"/>
          <circle cx="40" cy="40" r="4" fill="#34d399"/>
        </svg>""",
    },
    "database-pagoda": {
        "label": "Database Pagoda",
        "category": "database",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#0e1b2a"/>
          <ellipse cx="40" cy="24" rx="20" ry="7" fill="#1c3553" stroke="#38bdf8" stroke-width="2.5"/>
          <path d="M20 24v16c0 3.8 9 7 20 7s20-3.2 20-7V24" stroke="#38bdf8" stroke-width="2.5"/>
          <path d="M20 40v16c0 3.8 9 7 20 7s20-3.2 20-7V40" stroke="#34d399" stroke-width="2.5"/>
        </svg>""",
    },
    "cache-bolt": {
        "label": "Cache & Queue",
        "category": "cache",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#1c1424"/>
          <polygon points="44,14 23,44 39,44 35,66 57,35 41,35" fill="#f87171" stroke="#fca5a5" stroke-width="2" stroke-linejoin="round"/>
        </svg>""",
    },
    "web-globe": {
        "label": "Web App",
        "category": "web",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#0c1c30"/>
          <circle cx="40" cy="40" r="22" stroke="#38bdf8" stroke-width="2.5"/>
          <ellipse cx="40" cy="40" rx="10" ry="22" stroke="#34d399" stroke-width="2"/>
          <path d="M19 33h42M19 47h42" stroke="#38bdf8" stroke-width="2"/>
        </svg>""",
    },
    "container-dock": {
        "label": "Container / Docker",
        "category": "infra",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#0c1a2e"/>
          <rect x="18" y="34" width="12" height="10" rx="2" fill="#38bdf8"/>
          <rect x="33" y="34" width="12" height="10" rx="2" fill="#38bdf8"/>
          <rect x="48" y="34" width="12" height="10" rx="2" fill="#38bdf8"/>
          <rect x="33" y="21" width="12" height="10" rx="2" fill="#d4a853"/>
          <path d="M15 47h50c-2 11-10 17-25 17s-23-6-25-17Z" fill="#1b3454" stroke="#38bdf8" stroke-width="2"/>
        </svg>""",
    },
    "ssh-torii": {
        "label": "SSH / Tunnel Gate",
        "category": "network",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#1a1625"/>
          <path d="M16 25c14-4 34-4 48 0" stroke="#f87171" stroke-width="4.5" stroke-linecap="round"/>
          <path d="M20 34h40" stroke="#d4a853" stroke-width="3.5" stroke-linecap="round"/>
          <path d="M27 26v36M53 26v36" stroke="#f87171" stroke-width="4" stroke-linecap="round"/>
        </svg>""",
    },
    "media-wave": {
        "label": "Media & Audio",
        "category": "media",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#12182d"/>
          <rect x="19" y="34" width="6" height="12" rx="3" fill="#38bdf8"/>
          <rect x="29" y="24" width="6" height="32" rx="3" fill="#a78bfa"/>
          <rect x="39" y="18" width="6" height="44" rx="3" fill="#d4a853"/>
          <rect x="49" y="27" width="6" height="26" rx="3" fill="#34d399"/>
          <rect x="59" y="34" width="6" height="12" rx="3" fill="#38bdf8"/>
        </svg>""",
    },
    "vault-shield": {
        "label": "Security / Vault",
        "category": "security",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#0f1d27"/>
          <path d="M40 16l20 8v15c0 13-8.5 22-20 26-11.5-4-20-13-20-26V24l20-8Z" fill="#162d3c" stroke="#34d399" stroke-width="2.5"/>
          <path d="M32 40l5 5 11-11" stroke="#d4a853" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>""",
    },
    "mcp-bridge": {
        "label": "MCP Agent Service",
        "category": "mcp",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#121c30"/>
          <circle cx="24" cy="40" r="8" fill="#1e3556" stroke="#d4a853" stroke-width="2.5"/>
          <circle cx="56" cy="40" r="8" fill="#1e3556" stroke="#38bdf8" stroke-width="2.5"/>
          <path d="M32 40h16" stroke="#34d399" stroke-width="3" stroke-dasharray="4 3"/>
          <circle cx="40" cy="22" r="5" fill="#d4a853"/>
          <path d="M40 27v13" stroke="#d4a853" stroke-width="2"/>
        </svg>""",
    },
    "terminal-bonsai": {
        "label": "Dev Server / CLI",
        "category": "dev",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#0d1624"/>
          <rect x="15" y="19" width="50" height="42" rx="7" fill="#152236" stroke="#9aa9be" stroke-width="2"/>
          <path d="M24 33l8 7-8 7" stroke="#34d399" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
          <line x1="36" y1="47" x2="52" y2="47" stroke="#d4a853" stroke-width="3" stroke-linecap="round"/>
        </svg>""",
    },
    "game-arcade": {
        "label": "Game / Realtime",
        "category": "game",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#17142b"/>
          <rect x="16" y="27" width="48" height="28" rx="12" fill="#231f42" stroke="#a78bfa" stroke-width="2.5"/>
          <path d="M28 36v10M23 41h10" stroke="#34d399" stroke-width="3" stroke-linecap="round"/>
          <circle cx="50" cy="38" r="3" fill="#f87171"/>
          <circle cx="56" cy="44" r="3" fill="#38bdf8"/>
        </svg>""",
    },
    "telemetry-eye": {
        "label": "Monitor & Metrics",
        "category": "monitor",
        "svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 80 80" fill="none">
          <rect width="80" height="80" rx="18" fill="#0f1b2b"/>
          <path d="M14 40c7-12 16-18 26-18s19 6 26 18c-7 12-16 18-26 18S21 52 14 40Z" fill="#16283f" stroke="#38bdf8" stroke-width="2.5"/>
          <circle cx="40" cy="40" r="8" fill="#d4a853"/>
          <circle cx="40" cy="40" r="3" fill="#08101c"/>
        </svg>""",
    },
}

SERVICE_AUTO_MATCH: list[tuple[tuple[str, ...], str, str]] = [
    (("ollama", "llama", "vllm", "comfyui", "whisper", "kokoro", "qwen", "model-manager", "lmstudio"), "ai-shrine", "ai"),
    (("postgres", "psql", "mysql", "mariadb", "mongo", "sqlite", "clickhouse", "cockroach", "influx"), "database-pagoda", "database"),
    (("redis", "valkey", "memcached", "rabbitmq", "kafka", "nats", "celery"), "cache-bolt", "cache"),
    (("mcp", "roshi", "agent"), "mcp-bridge", "mcp"),
    (("docker", "containerd", "podman", "k3s", "kube"), "container-dock", "infra"),
    (("ssh", "sshd", "ngrok", "cloudflared", "tailscale", "wireguard", "frpc", "caddy", "nginx", "traefik"), "ssh-torii", "network"),
    (("plex", "jellyfin", "ffmpeg", "speech", "audio", "recorder", "stream"), "media-wave", "media"),
    (("prometheus", "grafana", "otel", "jaeger", "loki", "datadog"), "telemetry-eye", "monitor"),
    (("vault", "auth", "keycloak", "bitwarden", "guard"), "vault-shield", "security"),
    (("minecraft", "valheim", "terraria", "steam", "factorio", "palworld"), "game-arcade", "game"),
    (("fastapi", "flask", "django", "uvicorn", "gunicorn", "express", "graphql", "api"), "api-gateway", "api"),
    (("vite", "next", "nuxt", "webpack", "astro", "react", "svelte", "http.server", "node", "npm", "pnpm"), "web-globe", "web"),
]

ALLOWED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg"}
PRESET_ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets" / "avatars"


def auto_match_avatar(name: str = "", command: str = "", port: int | None = None) -> tuple[str, str]:
    """Return (preset_id, category) best matching a server's name, command, or well-known port."""
    haystack = f"{name} {command}".lower()
    for keywords, preset_id, cat in SERVICE_AUTO_MATCH:
        if any(k in haystack for k in keywords):
            return (preset_id, cat)

    port_hints: dict[int, tuple[str, str]] = {
        22: ("ssh-torii", "network"),
        80: ("web-globe", "web"),
        443: ("web-globe", "web"),
        3000: ("web-globe", "web"),
        3306: ("database-pagoda", "database"),
        5173: ("web-globe", "web"),
        5432: ("database-pagoda", "database"),
        6379: ("cache-bolt", "cache"),
        8000: ("api-gateway", "api"),
        8080: ("api-gateway", "api"),
        8188: ("ai-shrine", "ai"),
        8765: ("media-wave", "media"),
        8780: ("ai-shrine", "ai"),
        8785: ("mcp-bridge", "mcp"),
        8790: ("vault-shield", "security"),
        8794: ("vault-shield", "security"),
        8795: ("zen-lantern", "mcp"),
        8801: ("media-wave", "media"),
        9090: ("telemetry-eye", "monitor"),
        11434: ("ai-shrine", "ai"),
        27017: ("database-pagoda", "database"),
    }
    if port and int(port) in port_hints:
        return port_hints[int(port)]
    return ("zen-lantern", "web")


def _preset_png_path(preset_id: str) -> Path:
    clean = re.sub(r"\.(?:png|svg)$", "", (preset_id or "").strip().lower())
    if clean not in AVATAR_PRESETS:
        clean = "zen-lantern"
    return PRESET_ASSETS_DIR / f"{clean}.png"


def _preset_ext(preset_id: str) -> str:
    return "png" if _preset_png_path(preset_id).exists() else "svg"


def list_avatar_presets() -> list[dict[str, Any]]:
    return [
        {
            "preset_id": pid,
            "label": meta["label"],
            "category": meta["category"],
            "url": f"/api/v1/avatars/preset/{pid}.{_preset_ext(pid)}",
        }
        for pid, meta in AVATAR_PRESETS.items()
    ]


def get_preset_svg(preset_id: str) -> str:
    clean = re.sub(r"\.(?:png|svg)$", "", (preset_id or "").strip().lower())
    preset = AVATAR_PRESETS.get(clean) or AVATAR_PRESETS["zen-lantern"]
    return preset["svg"]


def get_preset_asset(preset_name: str) -> tuple[bytes, str]:
    """Return (bytes, content_type) for a preset avatar (prefers generated Zen-Cyber PNG, falls back to SVG)."""
    raw = (preset_name or "").strip().lower()
    want_svg = raw.endswith(".svg")
    clean = re.sub(r"\.(?:png|svg)$", "", raw)
    if clean not in AVATAR_PRESETS:
        clean = "zen-lantern"
    png_path = PRESET_ASSETS_DIR / f"{clean}.png"
    if not want_svg and png_path.exists():
        return (png_path.read_bytes(), "image/png")
    return (AVATAR_PRESETS[clean]["svg"].encode("utf-8"), "image/svg+xml")


def save_uploaded_avatar(avatars_dir: Path, filename: str, data_b64: str) -> dict[str, Any]:
    """Decode base64 image (or data URL) and save safely into avatars_dir."""
    avatars_dir.mkdir(parents=True, exist_ok=True)
    raw_b64 = data_b64.strip()
    inferred_ext = ""
    if raw_b64.startswith("data:"):
        header, _, payload = raw_b64.partition(",")
        raw_b64 = payload
        if "image/png" in header:
            inferred_ext = ".png"
        elif "image/jpeg" in header:
            inferred_ext = ".jpg"
        elif "image/webp" in header:
            inferred_ext = ".webp"
        elif "image/gif" in header:
            inferred_ext = ".gif"
        elif "image/svg+xml" in header:
            inferred_ext = ".svg"

    raw_bytes = base64.b64decode(raw_b64)
    if len(raw_bytes) > 4 * 1024 * 1024:
        raise ValueError("Avatar image exceeds 4 MB limit.")

    ext = Path(filename or "").suffix.lower() or inferred_ext or ".png"
    if ext not in ALLOWED_IMAGE_EXTS:
        raise ValueError(f"Unsupported avatar extension '{ext}'. Allowed: {sorted(ALLOWED_IMAGE_EXTS)}")

    digest = hashlib.sha256(raw_bytes).hexdigest()[:16]
    safe_name = f"avatar-{digest}{ext}"
    dest = avatars_dir / safe_name
    dest.write_bytes(raw_bytes)
    return {
        "avatar_kind": "file",
        "avatar_value": safe_name,
        "url": f"/api/v1/avatars/file/{safe_name}",
        "bytes": len(raw_bytes),
    }


def resolve_avatar_url(avatar_kind: str, avatar_value: str) -> str:
    kind = (avatar_kind or "preset").strip().lower()
    val = (avatar_value or "zen-lantern").strip()
    if kind == "url" and (val.startswith("http://") or val.startswith("https://") or val.startswith("/")):
        return val
    if kind == "file" and val and "/" not in val and "\\" not in val and ".." not in val:
        return f"/api/v1/avatars/file/{val}"
    clean = val if val in AVATAR_PRESETS else "zen-lantern"
    return f"/api/v1/avatars/preset/{clean}.{_preset_ext(clean)}"
