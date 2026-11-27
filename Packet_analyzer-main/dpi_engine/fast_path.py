"""FastPath worker threads for flow tracking, DPI inspection, and rule matching."""

from __future__ import annotations

import threading
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Optional

from .connection_tracker import ConnectionTracker
from .packet_parser import Protocol, TCPFlags
from .rule_manager import BlockReasonType, RuleManager
from .sni_extractor import DNSExtractor, HTTPHostExtractor, QUICSNIExtractor, SNIExtractor
from .thread_safe_queue import ThreadSafeQueue
from .types import (
    AppType,
    Connection,
    ConnectionState,
    PacketAction,
    PacketJob,
    app_type_to_string,
    sni_to_app_type,
)

PacketOutputCallback = Callable[[PacketJob, PacketAction], None]


@dataclass(slots=True)
class FPStats:
    """Statistics for a single FastPathProcessor."""

    packets_processed: int
    packets_forwarded: int
    packets_dropped: int
    connections_tracked: int
    sni_extractions: int
    classification_hits: int


@dataclass(slots=True)
class AggregatedFPStats:
    """Aggregated statistics across all FastPath processors."""

    total_processed: int
    total_forwarded: int
    total_dropped: int
    total_connections: int


class FastPathProcessor:
    """Processes packets assigned to a shard: tracks flows, extracts SNI/Host, checks rules."""

    def __init__(
        self,
        fp_id: int,
        rule_manager: Optional[RuleManager],
        output_callback: Optional[PacketOutputCallback],
        queue_size: int = 10000,
    ) -> None:
        self.fp_id = fp_id
        self._input_queue: ThreadSafeQueue[PacketJob] = ThreadSafeQueue(max_size=queue_size)
        self._conn_tracker = ConnectionTracker(fp_id)
        self._rule_manager = rule_manager
        self._output_callback = output_callback

        self._lock = threading.Lock()
        self._packets_processed = 0
        self._packets_forwarded = 0
        self._packets_dropped = 0
        self._sni_extractions = 0
        self._classification_hits = 0

        self._running = False
        self._thread: Optional[threading.Thread] = None

    @property
    def input_queue(self) -> ThreadSafeQueue[PacketJob]:
        return self._input_queue

    @property
    def connection_tracker(self) -> ConnectionTracker:
        return self._conn_tracker

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._run, name=f"FP-{self.fp_id}", daemon=True
        )
        self._thread.start()
        print(f"[FP{self.fp_id}] Started")

    def stop(self) -> None:
        if not self._running and (self._thread is None or not self._thread.is_alive()):
            return
        self._running = False
        self._input_queue.shutdown()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join()
        print(f"[FP{self.fp_id}] Stopped (processed {self._packets_processed} packets)")

    def _run(self) -> None:
        while self._running or not self._input_queue.empty():
            job = self._input_queue.pop_with_timeout(0.05)
            if job is None:
                continue

            action = self._process_packet(job)
            if self._output_callback is not None:
                self._output_callback(job, action)

            with self._lock:
                self._packets_processed += 1
                if action == PacketAction.DROP:
                    self._packets_dropped += 1
                else:
                    self._packets_forwarded += 1

    def _process_packet(self, job: PacketJob) -> PacketAction:
        conn = self._conn_tracker.get_or_create_connection(job.tuple)
        self._conn_tracker.update_connection(conn, len(job.data), is_outbound=True)

        if job.tuple.protocol == Protocol.TCP:
            self._update_tcp_state(conn, job.tcp_flags)

        if conn.state == ConnectionState.BLOCKED:
            return PacketAction.DROP

        if conn.state != ConnectionState.CLASSIFIED and job.payload_length > 0:
            self._inspect_payload(job, conn)

        return self._check_rules(job, conn)

    def _inspect_payload(self, job: PacketJob, conn: Connection) -> None:
        payload = job.payload
        if not payload:
            return

        if self._try_extract_sni(job, payload, conn):
            return

        if self._try_extract_http_host(job, payload, conn):
            return

        if job.tuple.dst_port == 53 or job.tuple.src_port == 53:
            domain = DNSExtractor.extract_query(payload)
            if domain:
                self._conn_tracker.classify_connection(conn, AppType.DNS, domain)
                return

        if job.tuple.dst_port == 443 and job.tuple.protocol == Protocol.UDP:
            sni = QUICSNIExtractor.extract(payload)
            if sni:
                with self._lock:
                    self._sni_extractions += 1
                    self._classification_hits += 1
                self._conn_tracker.classify_connection(conn, sni_to_app_type(sni), sni)
                return

        if job.tuple.dst_port == 80:
            self._conn_tracker.classify_connection(conn, AppType.HTTP, "")
        elif job.tuple.dst_port == 443:
            self._conn_tracker.classify_connection(conn, AppType.HTTPS, "")

    def _try_extract_sni(self, job: PacketJob, payload: bytes, conn: Connection) -> bool:
        if job.tuple.dst_port != 443 and job.payload_length < 50:
            return False

        sni = SNIExtractor.extract(payload)
        if not sni:
            return False

        app = sni_to_app_type(sni, default_app=AppType.HTTPS)
        self._conn_tracker.classify_connection(conn, app, sni)
        with self._lock:
            self._sni_extractions += 1
            if app not in (AppType.UNKNOWN, AppType.HTTPS):
                self._classification_hits += 1
        return True

    def _try_extract_http_host(self, job: PacketJob, payload: bytes, conn: Connection) -> bool:
        if job.tuple.dst_port != 80:
            return False

        host = HTTPHostExtractor.extract(payload)
        if not host:
            return False

        app = sni_to_app_type(host, default_app=AppType.HTTP)
        self._conn_tracker.classify_connection(conn, app, host)
        with self._lock:
            if app not in (AppType.UNKNOWN, AppType.HTTP):
                self._classification_hits += 1
        return True

    def _check_rules(self, job: PacketJob, conn: Connection) -> PacketAction:
        if self._rule_manager is None:
            return PacketAction.FORWARD

        reason = self._rule_manager.should_block(
            job.tuple.src_ip,
            job.tuple.dst_port,
            conn.app_type,
            conn.sni,
        )
        if reason is not None:
            labels = {
                BlockReasonType.IP: "IP",
                BlockReasonType.APP: "App",
                BlockReasonType.DOMAIN: "Domain",
                BlockReasonType.PORT: "Port",
            }
            print(f"[FP{self.fp_id}] BLOCKED packet: {labels[reason.type]} {reason.detail}")
            self._conn_tracker.block_connection(conn)
            return PacketAction.DROP

        return PacketAction.FORWARD

    @staticmethod
    def _update_tcp_state(conn: Connection, tcp_flags: int) -> None:
        if tcp_flags & TCPFlags.SYN:
            if tcp_flags & TCPFlags.ACK:
                conn.syn_ack_seen = True
            else:
                conn.syn_seen = True

        if conn.syn_seen and conn.syn_ack_seen and (tcp_flags & TCPFlags.ACK):
            if conn.state == ConnectionState.NEW:
                conn.state = ConnectionState.ESTABLISHED

        if tcp_flags & TCPFlags.FIN:
            conn.fin_seen = True

        if tcp_flags & TCPFlags.RST:
            conn.state = ConnectionState.CLOSED

        if conn.fin_seen and (tcp_flags & TCPFlags.ACK):
            conn.state = ConnectionState.CLOSED

    def get_stats(self) -> FPStats:
        with self._lock:
            return FPStats(
                packets_processed=self._packets_processed,
                packets_forwarded=self._packets_forwarded,
                packets_dropped=self._packets_dropped,
                connections_tracked=self._conn_tracker.get_active_count(),
                sni_extractions=self._sni_extractions,
                classification_hits=self._classification_hits,
            )


class FPManager:
    """Creates and manages FastPathProcessor threads."""

    def __init__(
        self,
        num_fps: int,
        rule_manager: Optional[RuleManager],
        output_callback: Optional[PacketOutputCallback],
        queue_size: int = 10000,
    ) -> None:
        self._fps = [
            FastPathProcessor(i, rule_manager, output_callback, queue_size=queue_size)
            for i in range(num_fps)
        ]
        print(f"[FPManager] Created {num_fps} fast path processors")

    @property
    def num_fps(self) -> int:
        return len(self._fps)

    def start_all(self) -> None:
        for fp in self._fps:
            fp.start()

    def stop_all(self) -> None:
        for fp in self._fps:
            fp.stop()

    def get_fp(self, fp_id: int) -> FastPathProcessor:
        return self._fps[fp_id]

    def get_fp_queue(self, fp_id: int) -> ThreadSafeQueue[PacketJob]:
        return self._fps[fp_id].input_queue

    def get_queue_ptrs(self) -> list[ThreadSafeQueue[PacketJob]]:
        return [fp.input_queue for fp in self._fps]

    def get_aggregated_stats(self) -> AggregatedFPStats:
        processed = forwarded = dropped = conns = 0
        for fp in self._fps:
            st = fp.get_stats()
            processed += st.packets_processed
            forwarded += st.packets_forwarded
            dropped += st.packets_dropped
            conns += st.connections_tracked
        return AggregatedFPStats(
            total_processed=processed,
            total_forwarded=forwarded,
            total_dropped=dropped,
            total_connections=conns,
        )

    def generate_classification_report(self) -> str:
        app_counts: Counter[AppType] = Counter()
        total_classified = 0
        total_unknown = 0

        for fp in self._fps:
            for conn in fp.connection_tracker.get_all_connections():
                app_counts[conn.app_type] += 1
                if conn.app_type == AppType.UNKNOWN:
                    total_unknown += 1
                else:
                    total_classified += 1

        total = total_classified + total_unknown
        classified_pct = (100.0 * total_classified / total) if total > 0 else 0.0
        unknown_pct = (100.0 * total_unknown / total) if total > 0 else 0.0

        lines = [
            "",
            "╔══════════════════════════════════════════════════════════════╗",
            "║                 APPLICATION CLASSIFICATION REPORT            ║",
            "╠══════════════════════════════════════════════════════════════╣",
            f"║ Total Connections:    {total:10d}                             ║",
            f"║ Classified:           {total_classified:10d} ({classified_pct:5.1f}%)                    ║",
            f"║ Unidentified:         {total_unknown:10d} ({unknown_pct:5.1f}%)                    ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║                    APPLICATION DISTRIBUTION                  ║",
            "╠══════════════════════════════════════════════════════════════╣",
        ]

        for app, count in app_counts.most_common():
            pct = (100.0 * count / total) if total > 0 else 0.0
            bar = "#" * int(pct / 5)
            lines.append(
                f"║ {app_type_to_string(app):<15}{count:8d} {pct:5.1f}% {bar:<20}          ║"
            )

        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines) + "\n"
