"""SQLite WAL state database for registered servers, alerts, allowlists, forensics, and events."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any


def _now() -> float:
    return time.time()


def _json_dumps(value: Any) -> str:
    return json.dumps(value, default=str)


def _json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


class ServerManagerDB:
    """Thread-safe SQLite WAL store for Roshi's Server Manager."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS servers (
                    server_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    blurb TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT 'web',
                    avatar_kind TEXT NOT NULL DEFAULT 'preset',
                    avatar_value TEXT NOT NULL DEFAULT 'zen-lantern',
                    command TEXT NOT NULL DEFAULT '',
                    args_json TEXT NOT NULL DEFAULT '[]',
                    cwd TEXT NOT NULL DEFAULT '',
                    env_json TEXT NOT NULL DEFAULT '{}',
                    port INTEGER,
                    extra_ports_json TEXT NOT NULL DEFAULT '[]',
                    bind_host TEXT NOT NULL DEFAULT '127.0.0.1',
                    expected_exposure TEXT NOT NULL DEFAULT 'local_only',
                    health_url TEXT NOT NULL DEFAULT '',
                    auto_start INTEGER NOT NULL DEFAULT 0,
                    auto_restart INTEGER NOT NULL DEFAULT 0,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    local_hostname TEXT NOT NULL DEFAULT '',
                    managed INTEGER NOT NULL DEFAULT 1,
                    pid INTEGER,
                    status TEXT NOT NULL DEFAULT 'stopped',
                    last_started_at REAL,
                    last_stopped_at REAL,
                    last_exit_code INTEGER,
                    log_path TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS threat_alerts (
                    alert_id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    pid INTEGER,
                    process_name TEXT NOT NULL DEFAULT '',
                    exe_path TEXT NOT NULL DEFAULT '',
                    exe_sha256 TEXT NOT NULL DEFAULT '',
                    local_addr TEXT NOT NULL DEFAULT '',
                    local_port INTEGER,
                    remote_addr TEXT NOT NULL DEFAULT '',
                    remote_port INTEGER,
                    exposure TEXT NOT NULL DEFAULT '',
                    evidence_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'open',
                    decision TEXT NOT NULL DEFAULT '',
                    decision_note TEXT NOT NULL DEFAULT '',
                    snoozed_until REAL,
                    forensic_path TEXT NOT NULL DEFAULT '',
                    popup_shown INTEGER NOT NULL DEFAULT 0,
                    first_seen_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL,
                    resolved_at REAL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_fp ON threat_alerts(fingerprint);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON threat_alerts(status);

                CREATE TABLE IF NOT EXISTS allowlist_rules (
                    rule_id TEXT PRIMARY KEY,
                    match_type TEXT NOT NULL,
                    match_value TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT '*',
                    label TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS forensics (
                    snapshot_id TEXT PRIMARY KEY,
                    alert_id TEXT NOT NULL DEFAULT '',
                    pid INTEGER,
                    process_name TEXT NOT NULL DEFAULT '',
                    exe_path TEXT NOT NULL DEFAULT '',
                    action_taken TEXT NOT NULL DEFAULT '',
                    file_path TEXT NOT NULL,
                    summary_json TEXT NOT NULL DEFAULT '{}',
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'info',
                    message TEXT NOT NULL,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    created_at REAL NOT NULL
                );
                """
            )
            # Safe schema migration for existing DBs
            cols = {row[1] for row in conn.execute("PRAGMA table_info(servers)").fetchall()}
            if "local_hostname" not in cols:
                conn.execute("ALTER TABLE servers ADD COLUMN local_hostname TEXT NOT NULL DEFAULT ''")

    # ── Servers ───────────────────────────────────────────────────────────────

    def _row_to_server(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["args"] = _json_loads(d.pop("args_json", "[]"), [])
        d["env"] = _json_loads(d.pop("env_json", "{}"), {})
        d["extra_ports"] = _json_loads(d.pop("extra_ports_json", "[]"), [])
        d["tags"] = _json_loads(d.pop("tags_json", "[]"), [])
        d["auto_start"] = bool(d.get("auto_start"))
        d["auto_restart"] = bool(d.get("auto_restart"))
        d["managed"] = bool(d.get("managed"))
        # Never expose secret env values directly when listing unless explicitly requested
        d["env_keys"] = sorted(d["env"].keys()) if isinstance(d["env"], dict) else []
        return d

    def upsert_server(self, data: dict[str, Any]) -> dict[str, Any]:
        now = _now()
        server_id = (data.get("server_id") or "").strip() or f"srv-{uuid.uuid4().hex[:8]}"
        existing = self.get_server(server_id, include_env_values=True)
        created_at = existing["created_at"] if existing else now

        incoming_cmd = (data.get("command") or "").strip() if "command" in data else None
        preserve_managed = bool(
            existing
            and existing.get("managed")
            and existing.get("command")
            and not incoming_cmd
            and not data.get("force_unmanage")
        )

        merged: dict[str, Any] = {
            "server_id": server_id,
            "name": (data.get("name") or (existing["name"] if existing else server_id)).strip(),
            "blurb": data.get("blurb", existing["blurb"] if existing else ""),
            "category": data.get("category", existing["category"] if existing else "web"),
            "avatar_kind": data.get("avatar_kind", existing["avatar_kind"] if existing else "preset"),
            "avatar_value": data.get("avatar_value", existing["avatar_value"] if existing else "zen-lantern"),
            "command": existing["command"] if preserve_managed else data.get("command", existing["command"] if existing else ""),
            "args": existing["args"] if preserve_managed else data.get("args", existing["args"] if existing else []),
            "cwd": existing["cwd"] if preserve_managed else data.get("cwd", existing["cwd"] if existing else ""),
            "env": existing["env"] if (preserve_managed and not data.get("env")) else data.get("env", existing["env"] if existing else {}),
            "port": data.get("port", existing["port"] if existing else None),
            "extra_ports": data.get("extra_ports", existing["extra_ports"] if existing else []),
            "bind_host": data.get("bind_host", existing["bind_host"] if existing else "127.0.0.1"),
            "expected_exposure": data.get(
                "expected_exposure", existing["expected_exposure"] if existing else "local_only"
            ),
            "health_url": data.get("health_url", existing["health_url"] if existing else ""),
            "auto_start": 1 if (existing["auto_start"] if (preserve_managed and "auto_start" not in data) else data.get("auto_start", existing["auto_start"] if existing else False)) else 0,
            "auto_restart": 1 if (existing["auto_restart"] if (preserve_managed and "auto_restart" not in data) else data.get("auto_restart", existing["auto_restart"] if existing else False)) else 0,
            "tags": data.get("tags", existing["tags"] if existing else []),
            "local_hostname": data.get("local_hostname", existing.get("local_hostname", "") if existing else ""),
            "managed": 1 if (True if preserve_managed else data.get("managed", existing["managed"] if existing else bool(data.get("command")))) else 0,
            "pid": data.get("pid", existing["pid"] if existing else None),
            "status": data.get("status", existing["status"] if existing else "stopped"),
            "last_started_at": data.get("last_started_at", existing["last_started_at"] if existing else None),
            "last_stopped_at": data.get("last_stopped_at", existing["last_stopped_at"] if existing else None),
            "last_exit_code": data.get("last_exit_code", existing["last_exit_code"] if existing else None),
            "log_path": data.get("log_path", existing["log_path"] if existing else ""),
        }

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO servers (
                    server_id, name, blurb, category, avatar_kind, avatar_value,
                    command, args_json, cwd, env_json, port, extra_ports_json,
                    bind_host, expected_exposure, health_url, auto_start, auto_restart,
                    tags_json, local_hostname, managed, pid, status, last_started_at, last_stopped_at,
                    last_exit_code, log_path, created_at, updated_at
                ) VALUES (
                    :server_id, :name, :blurb, :category, :avatar_kind, :avatar_value,
                    :command, :args_json, :cwd, :env_json, :port, :extra_ports_json,
                    :bind_host, :expected_exposure, :health_url, :auto_start, :auto_restart,
                    :tags_json, :local_hostname, :managed, :pid, :status, :last_started_at, :last_stopped_at,
                    :last_exit_code, :log_path, :created_at, :updated_at
                )
                ON CONFLICT(server_id) DO UPDATE SET
                    name=excluded.name,
                    blurb=excluded.blurb,
                    category=excluded.category,
                    avatar_kind=excluded.avatar_kind,
                    avatar_value=excluded.avatar_value,
                    command=excluded.command,
                    args_json=excluded.args_json,
                    cwd=excluded.cwd,
                    env_json=excluded.env_json,
                    port=excluded.port,
                    extra_ports_json=excluded.extra_ports_json,
                    bind_host=excluded.bind_host,
                    expected_exposure=excluded.expected_exposure,
                    health_url=excluded.health_url,
                    auto_start=excluded.auto_start,
                    auto_restart=excluded.auto_restart,
                    tags_json=excluded.tags_json,
                    local_hostname=excluded.local_hostname,
                    managed=excluded.managed,
                    pid=excluded.pid,
                    status=excluded.status,
                    last_started_at=excluded.last_started_at,
                    last_stopped_at=excluded.last_stopped_at,
                    last_exit_code=excluded.last_exit_code,
                    log_path=excluded.log_path,
                    updated_at=excluded.updated_at
                """,
                {
                    **merged,
                    "args_json": _json_dumps(merged["args"]),
                    "env_json": _json_dumps(merged["env"]),
                    "extra_ports_json": _json_dumps(merged["extra_ports"]),
                    "tags_json": _json_dumps(merged["tags"]),
                    "created_at": created_at,
                    "updated_at": now,
                },
            )
        return self.get_server(server_id) or {}

    def get_server(self, server_id: str, include_env_values: bool = False) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM servers WHERE server_id = ?", (server_id,)).fetchone()
        if not row:
            return None
        item = self._row_to_server(row)
        if not include_env_values:
            item["env"] = {k: "***" for k in item["env_keys"]}
        return item

    def list_servers(self, include_env_values: bool = False) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM servers ORDER BY name COLLATE NOCASE ASC").fetchall()
        out = []
        for row in rows:
            item = self._row_to_server(row)
            if not include_env_values:
                item["env"] = {k: "***" for k in item["env_keys"]}
            out.append(item)
        return out

    def update_server_runtime(
        self,
        server_id: str,
        *,
        status: str | None = None,
        pid: int | None = None,
        clear_pid: bool = False,
        last_started_at: float | None = None,
        last_stopped_at: float | None = None,
        last_exit_code: int | None = None,
        log_path: str | None = None,
    ) -> dict[str, Any] | None:
        fields: list[str] = ["updated_at = ?"]
        params: list[Any] = [_now()]
        if status is not None:
            fields.append("status = ?")
            params.append(status)
        if clear_pid:
            fields.append("pid = NULL")
        elif pid is not None:
            fields.append("pid = ?")
            params.append(pid)
        if last_started_at is not None:
            fields.append("last_started_at = ?")
            params.append(last_started_at)
        if last_stopped_at is not None:
            fields.append("last_stopped_at = ?")
            params.append(last_stopped_at)
        if last_exit_code is not None:
            fields.append("last_exit_code = ?")
            params.append(last_exit_code)
        if log_path is not None:
            fields.append("log_path = ?")
            params.append(log_path)
        params.append(server_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE servers SET {', '.join(fields)} WHERE server_id = ?", params)
        return self.get_server(server_id)

    def delete_server(self, server_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM servers WHERE server_id = ?", (server_id,))
            return cur.rowcount > 0

    def find_port_conflicts(self, port: int, exclude_server_id: str | None = None) -> list[dict[str, Any]]:
        conflicts = []
        for srv in self.list_servers():
            if exclude_server_id and srv["server_id"] == exclude_server_id:
                continue
            ports = set()
            if srv.get("port"):
                ports.add(int(srv["port"]))
            for p in srv.get("extra_ports") or []:
                try:
                    ports.add(int(p))
                except (TypeError, ValueError):
                    pass
            if int(port) in ports:
                conflicts.append(srv)
        return conflicts

    # ── Threat Alerts ─────────────────────────────────────────────────────────

    def _row_to_alert(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["evidence"] = _json_loads(d.pop("evidence_json", "{}"), {})
        d["popup_shown"] = bool(d.get("popup_shown"))
        return d

    def create_or_bump_alert(self, data: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """Insert a new alert or coalesce into an existing open/snoozed alert with same fingerprint.

        Coalescing increments occurrence_count and escalates severity (low -> medium -> high -> critical)
        without spawning duplicate alerts or popup storms for the same offending process.
        Returns (alert_dict, should_trigger_popup).
        """
        now = _now()
        fp = data["fingerprint"]
        sev_order = ("low", "medium", "high", "critical")

        def _sev_rank(s: str) -> int:
            try:
                return sev_order.index((s or "medium").lower())
            except ValueError:
                return 1

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM threat_alerts WHERE fingerprint = ? AND status IN ('open', 'snoozed') ORDER BY last_seen_at DESC LIMIT 1",
                (fp,),
            ).fetchone()
            if existing:
                row = dict(existing)
                prev_ev = _json_loads(row.get("evidence_json"), {})
                new_ev = dict(data.get("evidence") or {})
                occ = int(prev_ev.get("occurrence_count", 1)) + 1
                merged_ev = {**prev_ev, **new_ev, "occurrence_count": occ}

                # Track distinct recent remote endpoints cleanly
                recent_remotes = list(prev_ev.get("recent_remotes") or [])
                rem_ep = f"{data.get('remote_addr', '')}:{data.get('remote_port', '')}".strip(":")
                if rem_ep and rem_ep not in recent_remotes:
                    recent_remotes.append(rem_ep)
                    recent_remotes = recent_remotes[-12:]
                if recent_remotes:
                    merged_ev["recent_remotes"] = recent_remotes

                # Respect active snooze
                if row["status"] == "snoozed" and row.get("snoozed_until") and float(row["snoozed_until"]) > now:
                    conn.execute(
                        "UPDATE threat_alerts SET last_seen_at = ?, evidence_json = ? WHERE alert_id = ?",
                        (now, _json_dumps(merged_ev), row["alert_id"]),
                    )
                    updated = conn.execute(
                        "SELECT * FROM threat_alerts WHERE alert_id = ?", (row["alert_id"],)
                    ).fetchone()
                    return (self._row_to_alert(updated), False)

                # Coalesce & escalate severity on repeated hits instead of creating duplicate alerts
                cur_rank = max(_sev_rank(row["severity"]), _sev_rank(data.get("severity", row["severity"])))
                if occ >= 10:
                    cur_rank = max(cur_rank, 3)  # critical
                elif occ >= 5:
                    cur_rank = max(cur_rank, 2)  # high
                elif occ >= 3:
                    cur_rank = max(cur_rank, 1)  # medium
                new_sev = sev_order[cur_rank]

                base_title = data.get("title") or row["title"]
                base_title = base_title.split(" [×")[0]
                coalesced_title = f"{base_title} [×{occ}]" if occ > 1 else base_title

                # Snooze expired -> reopen and allow popup again; otherwise NEVER re-pop an already-shown open alert
                reopened = row["status"] == "snoozed"
                conn.execute(
                    """
                    UPDATE threat_alerts
                    SET status = 'open', severity = ?, title = ?, summary = ?, pid = ?,
                        local_addr = ?, local_port = ?, remote_addr = ?, remote_port = ?,
                        exposure = ?, evidence_json = ?, last_seen_at = ?,
                        popup_shown = CASE WHEN ? THEN 0 ELSE popup_shown END
                    WHERE alert_id = ?
                    """,
                    (
                        new_sev,
                        coalesced_title,
                        data.get("summary", row["summary"]),
                        data.get("pid", row["pid"]),
                        data.get("local_addr", row["local_addr"]),
                        data.get("local_port", row["local_port"]),
                        data.get("remote_addr", row["remote_addr"]),
                        data.get("remote_port", row["remote_port"]),
                        data.get("exposure", row["exposure"]),
                        _json_dumps(merged_ev),
                        now,
                        1 if reopened else 0,
                        row["alert_id"],
                    ),
                )
                updated = conn.execute(
                    "SELECT * FROM threat_alerts WHERE alert_id = ?", (row["alert_id"],)
                ).fetchone()
                return (self._row_to_alert(updated), reopened)

            alert_id = data.get("alert_id") or f"alt-{uuid.uuid4().hex[:10]}"
            init_ev = dict(data.get("evidence") or {})
            init_ev.setdefault("occurrence_count", 1)
            conn.execute(
                """
                INSERT INTO threat_alerts (
                    alert_id, fingerprint, category, severity, title, summary,
                    pid, process_name, exe_path, exe_sha256, local_addr, local_port,
                    remote_addr, remote_port, exposure, evidence_json, status,
                    popup_shown, first_seen_at, last_seen_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 0, ?, ?)
                """,
                (
                    alert_id,
                    fp,
                    data.get("category", "unknown"),
                    data.get("severity", "medium"),
                    data.get("title", "Suspicious activity detected"),
                    data.get("summary", ""),
                    data.get("pid"),
                    data.get("process_name", ""),
                    data.get("exe_path", ""),
                    data.get("exe_sha256", ""),
                    data.get("local_addr", ""),
                    data.get("local_port"),
                    data.get("remote_addr", ""),
                    data.get("remote_port"),
                    data.get("exposure", ""),
                    _json_dumps(init_ev),
                    now,
                    now,
                ),
            )
            created = conn.execute("SELECT * FROM threat_alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            return (self._row_to_alert(created), True)

    def mark_alert_popup_shown(self, alert_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE threat_alerts SET popup_shown = 1 WHERE alert_id = ?", (alert_id,))

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM threat_alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        return self._row_to_alert(row) if row else None

    def list_alerts(self, status: str = "all", limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if status and status != "all":
                rows = conn.execute(
                    "SELECT * FROM threat_alerts WHERE status = ? ORDER BY last_seen_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM threat_alerts ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'snoozed' THEN 1 ELSE 2 END, last_seen_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def resolve_alert(
        self,
        alert_id: str,
        *,
        status: str,
        decision: str,
        decision_note: str = "",
        snoozed_until: float | None = None,
        forensic_path: str = "",
    ) -> dict[str, Any] | None:
        now = _now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE threat_alerts
                SET status = ?, decision = ?, decision_note = ?, snoozed_until = ?,
                    forensic_path = CASE WHEN ? != '' THEN ? ELSE forensic_path END,
                    resolved_at = ?
                WHERE alert_id = ?
                """,
                (status, decision, decision_note, snoozed_until, forensic_path, forensic_path, now, alert_id),
            )
        return self.get_alert(alert_id)

    # ── Allowlist ─────────────────────────────────────────────────────────────

    def add_allowlist_rule(
        self,
        *,
        match_type: str,
        match_value: str,
        category: str = "*",
        label: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        now = _now()
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM allowlist_rules WHERE match_type = ? AND match_value = ? AND category = ?",
                (match_type, match_value, category),
            ).fetchone()
            if existing:
                return dict(existing)
            rule_id = f"alw-{uuid.uuid4().hex[:8]}"
            conn.execute(
                """
                INSERT INTO allowlist_rules (rule_id, match_type, match_value, category, label, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (rule_id, match_type, match_value, category, label, note, now),
            )
            row = conn.execute("SELECT * FROM allowlist_rules WHERE rule_id = ?", (rule_id,)).fetchone()
            return dict(row)

    def list_allowlist_rules(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM allowlist_rules ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def delete_allowlist_rule(self, rule_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM allowlist_rules WHERE rule_id = ?", (rule_id,))
            return cur.rowcount > 0

    def is_allowlisted(
        self,
        *,
        category: str,
        exe_path: str = "",
        exe_sha256: str = "",
        process_name: str = "",
        remote_addr: str = "",
        local_port: int | None = None,
    ) -> bool:
        rules = self.list_allowlist_rules()
        exe_norm = exe_path.lower().strip()
        proc_norm = process_name.lower().strip()
        for r in rules:
            rcat = r.get("category", "*")
            if rcat != "*" and rcat != category:
                continue
            mtype = r.get("match_type", "")
            mval = str(r.get("match_value", "")).strip()
            if not mval:
                continue
            if mtype == "exe_sha256" and exe_sha256 and exe_sha256.lower() == mval.lower():
                return True
            if mtype == "exe_path" and exe_norm and exe_norm == mval.lower():
                return True
            if mtype == "process_name" and proc_norm and proc_norm == mval.lower():
                return True
            if mtype == "remote_addr" and remote_addr and remote_addr == mval:
                return True
            if mtype == "local_port" and local_port is not None and str(local_port) == mval:
                return True
        return False

    # ── Forensics ─────────────────────────────────────────────────────────────

    def add_forensic_record(
        self,
        *,
        alert_id: str,
        pid: int | None,
        process_name: str,
        exe_path: str,
        action_taken: str,
        file_path: str,
        summary: dict[str, Any],
    ) -> dict[str, Any]:
        snapshot_id = f"for-{uuid.uuid4().hex[:8]}"
        now = _now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO forensics (
                    snapshot_id, alert_id, pid, process_name, exe_path,
                    action_taken, file_path, summary_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot_id,
                    alert_id,
                    pid,
                    process_name,
                    exe_path,
                    action_taken,
                    file_path,
                    _json_dumps(summary),
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM forensics WHERE snapshot_id = ?", (snapshot_id,)).fetchone()
        d = dict(row)
        d["summary"] = _json_loads(d.pop("summary_json", "{}"), {})
        return d

    def list_forensics(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM forensics ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["summary"] = _json_loads(d.pop("summary_json", "{}"), {})
            out.append(d)
        return out

    # ── Events ────────────────────────────────────────────────────────────────

    def add_event(self, kind: str, message: str, severity: str = "info", payload: dict[str, Any] | None = None) -> dict[str, Any]:
        now = _now()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO events (kind, severity, message, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (kind, severity, message, _json_dumps(payload or {}), now),
            )
            event_id = cur.lastrowid
            # Keep event table compact
            conn.execute("DELETE FROM events WHERE event_id <= ?", (max(0, int(event_id or 0) - 500),))
        return {
            "event_id": event_id,
            "kind": kind,
            "severity": severity,
            "message": message,
            "payload": payload or {},
            "created_at": now,
        }

    def list_events(self, limit: int = 80) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM events ORDER BY event_id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["payload"] = _json_loads(d.pop("payload_json", "{}"), {})
            out.append(d)
        return out
