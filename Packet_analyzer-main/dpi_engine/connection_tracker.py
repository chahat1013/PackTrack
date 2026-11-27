"""Per-FastPath connection tracking and global statistics aggregation."""

from __future__ import annotations

import threading
import time
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Optional

from .types import (
    AppType,
    Connection,
    ConnectionState,
    FiveTuple,
    PacketAction,
    app_type_to_string,
)


@dataclass(slots=True)
class TrackerStats:
    """Statistics for a single FastPath ConnectionTracker."""

    active_connections: int
    total_connections_seen: int
    classified_connections: int
    blocked_connections: int


class ConnectionTracker:
    """Maintains the flow table for a single FastPath processor."""

    def __init__(self, fp_id: int, max_connections: int = 100000) -> None:
        self.fp_id = fp_id
        self.max_connections = max_connections
        self._connections: dict[FiveTuple, Connection] = {}
        self._total_seen: int = 0
        self._classified_count: int = 0
        self._blocked_count: int = 0

    def get_or_create_connection(self, tuple_: FiveTuple) -> Connection:
        conn = self._connections.get(tuple_)
        if conn is not None:
            return conn

        if len(self._connections) >= self.max_connections:
            self._evict_oldest()

        now = time.monotonic()
        conn = Connection(tuple=tuple_, state=ConnectionState.NEW, first_seen=now, last_seen=now)
        self._connections[tuple_] = conn
        self._total_seen += 1
        return conn

    def get_connection(self, tuple_: FiveTuple) -> Optional[Connection]:
        conn = self._connections.get(tuple_)
        if conn is not None:
            return conn
        return self._connections.get(tuple_.reverse())

    def update_connection(self, conn: Connection, packet_size: int, is_outbound: bool) -> None:
        conn.last_seen = time.monotonic()
        if is_outbound:
            conn.packets_out += 1
            conn.bytes_out += packet_size
        else:
            conn.packets_in += 1
            conn.bytes_in += packet_size

    def classify_connection(self, conn: Connection, app: AppType, sni: str) -> None:
        if conn.state != ConnectionState.CLASSIFIED:
            conn.app_type = app
            conn.sni = sni
            conn.state = ConnectionState.CLASSIFIED
            self._classified_count += 1

    def block_connection(self, conn: Connection) -> None:
        if conn.state != ConnectionState.BLOCKED:
            self._blocked_count += 1
        conn.state = ConnectionState.BLOCKED
        conn.action = PacketAction.DROP

    def close_connection(self, tuple_: FiveTuple) -> None:
        conn = self._connections.get(tuple_)
        if conn is not None:
            conn.state = ConnectionState.CLOSED

    def cleanup_stale(self, timeout_sec: float = 300.0) -> int:
        now = time.monotonic()
        to_remove = [
            key
            for key, conn in self._connections.items()
            if (now - conn.last_seen) > timeout_sec or conn.state == ConnectionState.CLOSED
        ]
        for key in to_remove:
            del self._connections[key]
        return len(to_remove)

    def get_all_connections(self) -> list[Connection]:
        return list(self._connections.values())

    def get_active_count(self) -> int:
        return len(self._connections)

    def get_stats(self) -> TrackerStats:
        return TrackerStats(
            active_connections=len(self._connections),
            total_connections_seen=self._total_seen,
            classified_connections=self._classified_count,
            blocked_connections=self._blocked_count,
        )

    def clear(self) -> None:
        self._connections.clear()

    def for_each(self, callback: Callable[[Connection], None]) -> None:
        for conn in self._connections.values():
            callback(conn)

    def _evict_oldest(self) -> None:
        if not self._connections:
            return
        oldest_key = min(self._connections, key=lambda k: self._connections[k].last_seen)
        del self._connections[oldest_key]


@dataclass(slots=True)
class GlobalStats:
    """Aggregated flow statistics across all FastPath trackers."""

    total_active_connections: int
    total_connections_seen: int
    app_distribution: dict[AppType, int]
    top_domains: list[tuple[str, int]]


class GlobalConnectionTable:
    """Aggregates connection statistics across all FastPath processors."""

    def __init__(self, num_fps: int) -> None:
        self._trackers: list[Optional[ConnectionTracker]] = [None] * num_fps
        self._lock = threading.RLock()

    def register_tracker(self, fp_id: int, tracker: ConnectionTracker) -> None:
        with self._lock:
            if 0 <= fp_id < len(self._trackers):
                self._trackers[fp_id] = tracker

    def get_global_stats(self) -> GlobalStats:
        with self._lock:
            total_active = 0
            total_seen = 0
            app_dist: Counter[AppType] = Counter()
            domain_counts: Counter[str] = Counter()

            for tracker in self._trackers:
                if tracker is None:
                    continue
                t_stats = tracker.get_stats()
                total_active += t_stats.active_connections
                total_seen += t_stats.total_connections_seen
                for conn in tracker.get_all_connections():
                    app_dist[conn.app_type] += 1
                    if conn.sni:
                        domain_counts[conn.sni] += 1

            return GlobalStats(
                total_active_connections=total_active,
                total_connections_seen=total_seen,
                app_distribution=dict(app_dist),
                top_domains=domain_counts.most_common(20),
            )

    def generate_report(self) -> str:
        stats = self.get_global_stats()
        lines = [
            "",
            "╔══════════════════════════════════════════════════════════════╗",
            "║               CONNECTION STATISTICS REPORT                   ║",
            "╠══════════════════════════════════════════════════════════════╣",
            f"║ Active Connections:     {stats.total_active_connections:10d}                           ║",
            f"║ Total Connections Seen: {stats.total_connections_seen:10d}                           ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║                    APPLICATION BREAKDOWN                     ║",
            "╠══════════════════════════════════════════════════════════════╣",
        ]

        total = sum(stats.app_distribution.values())
        sorted_apps = sorted(
            stats.app_distribution.items(), key=lambda item: item[1], reverse=True
        )
        for app, count in sorted_apps:
            pct = (100.0 * count / total) if total > 0 else 0.0
            lines.append(
                f"║ {app_type_to_string(app):<20}{count:10d} ({pct:5.1f}%)                      ║"
            )

        if stats.top_domains:
            lines.extend(
                [
                    "╠══════════════════════════════════════════════════════════════╣",
                    "║                      TOP DOMAINS                             ║",
                    "╠══════════════════════════════════════════════════════════════╣",
                ]
            )
            for domain, count in stats.top_domains:
                display = domain if len(domain) <= 35 else domain[:32] + "..."
                lines.append(f"║ {display:<40}{count:10d}           ║")

        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines) + "\n"
