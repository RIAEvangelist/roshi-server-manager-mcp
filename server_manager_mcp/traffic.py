"""Cross-platform live network traffic monitor splitting local (loopback) vs intranet (LAN) vs internet traffic."""

from __future__ import annotations

import socket
import threading
import time
from collections import deque
from typing import Any

import psutil

from .db import ServerManagerDB
from .platform_net import classify_ip_scope
from .scanner import match_registered_server


class NetworkTrafficMonitor:
    """Tracks live system NIC throughput and per-process/per-server local vs intranet vs internet flows."""

    def __init__(self, db: ServerManagerDB, history_size: int = 60) -> None:
        self.db = db
        self._lock = threading.RLock()
        self._prev_ts: float | None = None
        self._prev_nic: dict[str, tuple[int, int]] = {}
        self._history: deque[dict[str, Any]] = deque(maxlen=history_size)
        self._dns_cache: dict[str, str] = {}
        self._dns_pending: set[str] = set()
        self._proc_io_prev: dict[int, tuple[float, int, int]] = {}

    def _resolve_hostname_async(self, ip: str) -> str:
        if not ip or classify_ip_scope(ip) == "local":
            return "localhost"
        with self._lock:
            if ip in self._dns_cache:
                return self._dns_cache[ip]
            if ip in self._dns_pending or len(self._dns_pending) > 32:
                return ""
            self._dns_pending.add(ip)

        def _lookup() -> None:
            host = ""
            try:
                old_to = socket.getdefaulttimeout()
                socket.setdefaulttimeout(1.2)
                try:
                    host = socket.gethostbyaddr(ip)[0]
                finally:
                    socket.setdefaulttimeout(old_to)
            except Exception:
                host = ""
            with self._lock:
                if len(self._dns_cache) > 512:
                    # Evict oldest quarter
                    for k in list(self._dns_cache.keys())[:128]:
                        self._dns_cache.pop(k, None)
                self._dns_cache[ip] = host
                self._dns_pending.discard(ip)

        threading.Thread(target=_lookup, daemon=True, name="rsm-rdns").start()
        return ""

    def _sample_nic_rates(self, now: float) -> dict[str, Any]:
        """Measure bytes/sec split across loopback vs non-loopback interfaces."""
        local_tx_bps = 0.0
        local_rx_bps = 0.0
        net_tx_bps = 0.0
        net_rx_bps = 0.0
        per_nic: list[dict[str, Any]] = []

        try:
            counters = psutil.net_io_counters(pernic=True)
        except Exception:
            counters = {}

        dt = (now - self._prev_ts) if (self._prev_ts and now > self._prev_ts) else 0.0
        new_prev: dict[str, tuple[int, int]] = {}

        for name, c in counters.items():
            sent = int(c.bytes_sent)
            recv = int(c.bytes_recv)
            new_prev[name] = (sent, recv)
            prev = self._prev_nic.get(name)
            tx_bps = max(0.0, (sent - prev[0]) / dt) if (prev and dt > 0.05) else 0.0
            rx_bps = max(0.0, (recv - prev[1]) / dt) if (prev and dt > 0.05) else 0.0
            low = name.lower()
            is_loop = low == "lo" or low.startswith("lo0") or "loopback" in low
            if is_loop:
                local_tx_bps += tx_bps
                local_rx_bps += rx_bps
            else:
                net_tx_bps += tx_bps
                net_rx_bps += rx_bps
            per_nic.append(
                {
                    "name": name,
                    "is_loopback": is_loop,
                    "tx_bps": round(tx_bps, 1),
                    "rx_bps": round(rx_bps, 1),
                    "bytes_sent": sent,
                    "bytes_recv": recv,
                }
            )

        self._prev_nic = new_prev
        self._prev_ts = now
        return {
            "loopback_tx_bps": round(local_tx_bps, 1),
            "loopback_rx_bps": round(local_rx_bps, 1),
            "network_tx_bps": round(net_tx_bps, 1),
            "network_rx_bps": round(net_rx_bps, 1),
            "interfaces": per_nic,
        }

    def snapshot(
        self,
        *,
        scope_filter: str = "all",
        live_listeners: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Collect current connections and per-process/per-server local vs intranet vs internet summary."""
        now = time.time()
        nic_rates = self._sample_nic_rates(now)

        registered = self.db.list_servers()
        reg_by_pid: dict[int, dict[str, Any]] = {}
        reg_by_port: dict[int, dict[str, Any]] = {}
        for s in registered:
            if s.get("pid"):
                reg_by_pid[int(s["pid"])] = s
            if s.get("port"):
                reg_by_port[int(s["port"])] = s
            for ep in s.get("extra_ports") or []:
                try:
                    reg_by_port[int(ep)] = s
                except (TypeError, ValueError):
                    pass

        listening_pids: set[int] = set()
        listening_ports_by_pid: dict[int, set[int]] = {}
        for l in live_listeners or []:
            if l.get("pid"):
                listening_pids.add(int(l["pid"]))
                listening_ports_by_pid.setdefault(int(l["pid"]), set()).add(int(l["port"]))

        try:
            raw_conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            raw_conns = []
            for p in psutil.process_iter(["pid"]):
                try:
                    raw_conns.extend(p.net_connections(kind="inet"))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

        proc_meta: dict[int, dict[str, Any]] = {}
        connections: list[dict[str, Any]] = []
        by_process: dict[int, dict[str, Any]] = {}
        scope_counts = {"local": 0, "intranet": 0, "internet": 0}

        for c in raw_conns:
            if c.status == psutil.CONN_LISTEN:
                continue
            if not c.raddr:
                continue
            remote_ip = c.raddr.ip
            remote_port = int(c.raddr.port)
            local_ip = c.laddr.ip if c.laddr else ""
            local_port = int(c.laddr.port) if c.laddr else 0
            scope = classify_ip_scope(remote_ip)
            if scope == "wildcard":
                scope = "local"
            scope_counts[scope] = scope_counts.get(scope, 0) + 1

            pid = int(c.pid) if c.pid else 0
            if pid not in proc_meta:
                proc_meta[pid] = self._read_proc(pid, now)
            pm = proc_meta[pid]

            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            srv = match_registered_server(
                reg_by_pid,
                reg_by_port,
                pid=pid,
                port=local_port,
                proto=proto,
                process_name=pm["process_name"],
                exe_path=pm["exe_path"],
            )
            hostname = self._resolve_hostname_async(remote_ip)

            conn_item = {
                "protocol": proto,
                "status": c.status or ("UDP" if proto == "UDP" else ""),
                "pid": pid,
                "process_name": pm["process_name"],
                "exe_path": pm["exe_path"],
                "server_id": srv["server_id"] if srv else None,
                "server_name": srv["name"] if srv else None,
                "is_server_process": bool(srv or pid in listening_pids),
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "remote_hostname": hostname,
                "scope": scope,
            }
            if scope_filter in ("all", "", scope):
                connections.append(conn_item)

            agg = by_process.get(pid)
            if agg is None:
                agg = {
                    "pid": pid,
                    "process_name": pm["process_name"],
                    "exe_path": pm["exe_path"],
                    "cmdline": pm["cmdline"],
                    "server_id": srv["server_id"] if srv else None,
                    "server_name": srv["name"] if srv else None,
                    "is_server_process": bool(srv or pid in listening_pids),
                    "listening_ports": sorted(listening_ports_by_pid.get(pid, set())),
                    "local_conns": 0,
                    "intranet_conns": 0,
                    "internet_conns": 0,
                    "total_conns": 0,
                    "remote_endpoints": [],
                    "io_read_bps": pm["io_read_bps"],
                    "io_write_bps": pm["io_write_bps"],
                    "_ep_set": set(),
                }
                by_process[pid] = agg
            agg["total_conns"] += 1
            agg[f"{scope}_conns"] += 1
            ep_label = f"{hostname or remote_ip}:{remote_port}"
            if ep_label not in agg["_ep_set"] and len(agg["remote_endpoints"]) < 12:
                agg["_ep_set"].add(ep_label)
                agg["remote_endpoints"].append({"endpoint": ep_label, "ip": remote_ip, "port": remote_port, "scope": scope})

        # Clean internal helper sets and sort talkers
        talkers: list[dict[str, Any]] = []
        for agg in by_process.values():
            agg.pop("_ep_set", None)
            if scope_filter == "local" and agg["local_conns"] == 0:
                continue
            if scope_filter == "intranet" and agg["intranet_conns"] == 0:
                continue
            if scope_filter == "internet" and agg["internet_conns"] == 0:
                continue
            # Dominant traffic profile label
            if agg["internet_conns"] > 0 and agg["local_conns"] > 0:
                agg["traffic_profile"] = "mixed_local_and_internet"
            elif agg["internet_conns"] > 0:
                agg["traffic_profile"] = "internet"
            elif agg["intranet_conns"] > 0:
                agg["traffic_profile"] = "intranet"
            else:
                agg["traffic_profile"] = "local_only"
            talkers.append(agg)

        talkers.sort(
            key=lambda x: (
                0 if x["is_server_process"] else 1,
                -x["internet_conns"],
                -x["intranet_conns"],
                -x["total_conns"],
            )
        )
        connections.sort(key=lambda x: ({"internet": 0, "intranet": 1, "local": 2}.get(x["scope"], 3), x["process_name"]))

        point = {
            "ts": now,
            "local_conns": scope_counts["local"],
            "intranet_conns": scope_counts["intranet"],
            "internet_conns": scope_counts["internet"],
            "loopback_bps": round(nic_rates["loopback_tx_bps"] + nic_rates["loopback_rx_bps"], 1),
            "network_tx_bps": nic_rates["network_tx_bps"],
            "network_rx_bps": nic_rates["network_rx_bps"],
        }
        with self._lock:
            self._history.append(point)
            history = list(self._history)

        return {
            "sampled_at": now,
            "scope_counts": scope_counts,
            "total_connections": sum(scope_counts.values()),
            "nic_rates": nic_rates,
            "history": history,
            "talkers": talkers,
            "connections": connections[:250],
        }

    def _read_proc(self, pid: int, now: float) -> dict[str, Any]:
        if pid <= 0:
            return {
                "process_name": "system",
                "exe_path": "",
                "cmdline": "",
                "io_read_bps": 0.0,
                "io_write_bps": 0.0,
            }
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                name = p.name() or f"pid:{pid}"
                try:
                    exe = p.exe() or ""
                except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    exe = ""
                try:
                    cmd = " ".join(p.cmdline() or [])[:300]
                except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    cmd = ""
                r_bps = 0.0
                w_bps = 0.0
                try:
                    io = p.io_counters()
                    prev = self._proc_io_prev.get(pid)
                    if prev and now > prev[0] + 0.1:
                        dt = now - prev[0]
                        r_bps = max(0.0, (io.read_bytes - prev[1]) / dt)
                        w_bps = max(0.0, (io.write_bytes - prev[2]) / dt)
                    self._proc_io_prev[pid] = (now, io.read_bytes, io.write_bytes)
                except (psutil.AccessDenied, AttributeError, OSError):
                    pass
                return {
                    "process_name": name,
                    "exe_path": exe,
                    "cmdline": cmd,
                    "io_read_bps": round(r_bps, 1),
                    "io_write_bps": round(w_bps, 1),
                }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return {
                "process_name": f"pid:{pid}",
                "exe_path": "",
                "cmdline": "",
                "io_read_bps": 0.0,
                "io_write_bps": 0.0,
            }
