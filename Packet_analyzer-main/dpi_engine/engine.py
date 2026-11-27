"""Main DPI Engine orchestrator connecting Reader -> LB -> FP -> Output Writer."""

from __future__ import annotations

import sys
import threading
from dataclasses import dataclass
from typing import Optional

from .connection_tracker import GlobalConnectionTable
from .fast_path import FPManager
from .load_balancer import LBManager
from .packet_parser import PacketParser, ParsedPacket
from .pcap_reader import PcapGlobalHeader, PcapReader, PcapWriter, RawPacket
from .rule_manager import RuleManager
from .thread_safe_queue import ThreadSafeQueue
from .types import (
    AppType,
    DPIStats,
    FiveTuple,
    PacketAction,
    PacketJob,
    string_to_app_type,
)


class DPIEngine:
    """Multi-threaded Deep Packet Inspection orchestrator."""

    @dataclass(slots=True)
    class Config:
        num_load_balancers: int = 2
        fps_per_lb: int = 2
        queue_size: int = 10000
        rules_file: str = ""
        verbose: bool = False

    def __init__(self, config: Optional[Config] = None) -> None:
        self.config = config or DPIEngine.Config()
        self._output_queue: ThreadSafeQueue[PacketJob] = ThreadSafeQueue(
            max_size=self.config.queue_size
        )
        self._rule_manager: Optional[RuleManager] = None
        self._global_conn_table: Optional[GlobalConnectionTable] = None
        self._fp_manager: Optional[FPManager] = None
        self._lb_manager: Optional[LBManager] = None
        self._stats = DPIStats()

        self._output_writer = PcapWriter()
        self._output_lock = threading.Lock()
        self._output_thread: Optional[threading.Thread] = None
        self._reader_thread: Optional[threading.Thread] = None

        self._running = False
        self._output_running = False
        self._processing_complete = False

        total_fps = self.config.num_load_balancers * self.config.fps_per_lb
        print("")
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║                    DPI ENGINE v1.0 (Python)                  ║")
        print("║               Deep Packet Inspection System                  ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print("║ Configuration:                                               ║")
        print(f"║   Load Balancers:    {self.config.num_load_balancers:3d}                                     ║")
        print(f"║   FPs per LB:        {self.config.fps_per_lb:3d}                                     ║")
        print(f"║   Total FP threads:  {total_fps:3d}                                     ║")
        print("╚══════════════════════════════════════════════════════════════╝")

    def initialize(self) -> bool:
        """Create RuleManager, FPManager, LBManager, and GlobalConnectionTable."""
        self._rule_manager = RuleManager()
        if self.config.rules_file:
            self._rule_manager.load_rules(self.config.rules_file)

        total_fps = self.config.num_load_balancers * self.config.fps_per_lb
        self._fp_manager = FPManager(
            total_fps,
            self._rule_manager,
            self._handle_output,
            queue_size=self.config.queue_size,
        )
        self._lb_manager = LBManager(
            self.config.num_load_balancers,
            self.config.fps_per_lb,
            self._fp_manager.get_queue_ptrs(),
            queue_size=self.config.queue_size,
        )

        self._global_conn_table = GlobalConnectionTable(total_fps)
        for i in range(total_fps):
            self._global_conn_table.register_tracker(
                i, self._fp_manager.get_fp(i).connection_tracker
            )

        print("[DPIEngine] Initialized successfully")
        return True

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._output_running = True
        self._processing_complete = False

        self._output_thread = threading.Thread(
            target=self._output_thread_func, name="OutputWriter", daemon=True
        )
        self._output_thread.start()
        if self._fp_manager:
            self._fp_manager.start_all()
        if self._lb_manager:
            self._lb_manager.start_all()
        print("[DPIEngine] All threads started")

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False

        if self._lb_manager:
            self._lb_manager.stop_all()
        if self._fp_manager:
            self._fp_manager.stop_all()

        # Stop output thread only after all FP workers have drained into output_queue
        self._output_running = False
        self._output_queue.shutdown()
        if self._output_thread is not None and self._output_thread.is_alive():
            self._output_thread.join()

        print("[DPIEngine] All threads stopped")

    def wait_for_completion(self) -> None:
        if self._reader_thread is not None and self._reader_thread.is_alive():
            self._reader_thread.join()
        self._processing_complete = True

    def process_file(self, input_file: str, output_file: str) -> bool:
        """Process an input PCAP file and write forwarded packets to output_file."""
        print(f"\n[DPIEngine] Processing: {input_file}")
        print(f"[DPIEngine] Output to:  {output_file}\n")

        if self._rule_manager is None:
            if not self.initialize():
                return False

        # Validate input PCAP upfront so output header is ready before workers start
        reader = PcapReader()
        if not reader.open(input_file):
            print("[Reader] Error: Cannot open input file", file=sys.stderr)
            return False

        assert reader.global_header is not None
        if not self._write_output_header(output_file, reader.global_header, reader.endian):
            reader.close()
            print("[DPIEngine] Error: Cannot open output file", file=sys.stderr)
            return False

        self.start()

        self._reader_thread = threading.Thread(
            target=self._reader_thread_func,
            args=(reader,),
            name="Reader",
            daemon=True,
        )
        self._reader_thread.start()

        self.wait_for_completion()
        self.stop()
        self._output_writer.close()

        print(self.generate_report())
        if self._fp_manager:
            print(self._fp_manager.generate_classification_report())

        return True

    def _write_output_header(
        self, output_file: str, header: PcapGlobalHeader, endian: str
    ) -> bool:
        with self._output_lock:
            return self._output_writer.open(output_file, header, endian=endian)

    def _reader_thread_func(self, reader: PcapReader) -> None:
        assert self._lb_manager is not None
        packet_id = 0
        print("[Reader] Starting packet processing...")

        for raw in reader:
            parsed = PacketParser.parse(raw)
            if parsed is None:
                continue
            if not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
                continue

            job = self._create_packet_job(raw, parsed, packet_id)
            packet_id += 1

            self._stats.record_packet(len(raw.data), parsed.has_tcp, parsed.has_udp)
            lb = self._lb_manager.get_lb_for_packet(job.tuple)
            lb.input_queue.push(job)

        print(f"[Reader] Finished reading {packet_id} packets")
        reader.close()

    @staticmethod
    def _create_packet_job(
        raw: RawPacket, parsed: ParsedPacket, packet_id: int
    ) -> PacketJob:
        five_tuple = FiveTuple(
            src_ip=parsed.src_ip_int,
            dst_ip=parsed.dest_ip_int,
            src_port=parsed.src_port,
            dst_port=parsed.dest_port,
            protocol=parsed.protocol,
        )
        return PacketJob(
            packet_id=packet_id,
            tuple=five_tuple,
            data=raw.data,
            ts_sec=raw.header.ts_sec,
            ts_usec=raw.header.ts_usec,
            eth_offset=0,
            ip_offset=parsed.ip_offset,
            transport_offset=parsed.transport_offset,
            payload_offset=parsed.payload_offset,
            payload_length=parsed.payload_length,
            tcp_flags=parsed.tcp_flags,
        )

    def _output_thread_func(self) -> None:
        while self._output_running or not self._output_queue.empty():
            job = self._output_queue.pop_with_timeout(0.05)
            if job is not None:
                with self._output_lock:
                    self._output_writer.write_packet(job.data, job.ts_sec, job.ts_usec)

    def _handle_output(self, job: PacketJob, action: PacketAction) -> None:
        if action == PacketAction.DROP:
            self._stats.record_dropped()
            return
        self._stats.record_forwarded()
        self._output_queue.push(job)

    # ========== Rule Management API ==========

    def block_ip(self, ip: str) -> None:
        if self._rule_manager:
            self._rule_manager.block_ip(ip)

    def unblock_ip(self, ip: str) -> None:
        if self._rule_manager:
            self._rule_manager.unblock_ip(ip)

    def block_app(self, app: AppType | str) -> None:
        if not self._rule_manager:
            return
        if isinstance(app, str):
            parsed_app = string_to_app_type(app)
            if parsed_app is None:
                print(f"[DPIEngine] Unknown app: {app}", file=sys.stderr)
                return
            self._rule_manager.block_app(parsed_app)
        else:
            self._rule_manager.block_app(app)

    def unblock_app(self, app: AppType | str) -> None:
        if not self._rule_manager:
            return
        if isinstance(app, str):
            parsed_app = string_to_app_type(app)
            if parsed_app is not None:
                self._rule_manager.unblock_app(parsed_app)
        else:
            self._rule_manager.unblock_app(app)

    def block_domain(self, domain: str) -> None:
        if self._rule_manager:
            self._rule_manager.block_domain(domain)

    def unblock_domain(self, domain: str) -> None:
        if self._rule_manager:
            self._rule_manager.unblock_domain(domain)

    def block_port(self, port: int) -> None:
        if self._rule_manager:
            self._rule_manager.block_port(port)

    def load_rules(self, filename: str) -> bool:
        return self._rule_manager.load_rules(filename) if self._rule_manager else False

    def save_rules(self, filename: str) -> bool:
        return self._rule_manager.save_rules(filename) if self._rule_manager else False

    # ========== Reporting & Accessors ==========

    def generate_report(self) -> str:
        snap = self._stats.snapshot()
        total = snap["total_packets"]
        dropped = snap["dropped_packets"]

        lines = [
            "",
            "╔══════════════════════════════════════════════════════════════╗",
            "║                    DPI ENGINE STATISTICS                     ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║ PACKET STATISTICS                                            ║",
            f"║   Total Packets:      {total:12d}                           ║",
            f"║   Total Bytes:        {snap['total_bytes']:12d}                           ║",
            f"║   TCP Packets:        {snap['tcp_packets']:12d}                           ║",
            f"║   UDP Packets:        {snap['udp_packets']:12d}                           ║",
            "╠══════════════════════════════════════════════════════════════╣",
            "║ FILTERING STATISTICS                                         ║",
            f"║   Forwarded:          {snap['forwarded_packets']:12d}                           ║",
            f"║   Dropped/Blocked:    {dropped:12d}                           ║",
        ]

        if total > 0:
            drop_rate = 100.0 * dropped / total
            lines.append(
                f"║   Drop Rate:          {drop_rate:11.2f}%                           ║"
            )

        if self._lb_manager:
            lb_stats = self._lb_manager.get_aggregated_stats()
            lines.extend(
                [
                    "╠══════════════════════════════════════════════════════════════╣",
                    "║ LOAD BALANCER STATISTICS                                     ║",
                    f"║   LB Received:        {lb_stats.total_received:12d}                           ║",
                    f"║   LB Dispatched:      {lb_stats.total_dispatched:12d}                           ║",
                ]
            )

        if self._fp_manager:
            fp_stats = self._fp_manager.get_aggregated_stats()
            lines.extend(
                [
                    "╠══════════════════════════════════════════════════════════════╣",
                    "║ FAST PATH STATISTICS                                         ║",
                    f"║   FP Processed:       {fp_stats.total_processed:12d}                           ║",
                    f"║   FP Forwarded:       {fp_stats.total_forwarded:12d}                           ║",
                    f"║   FP Dropped:         {fp_stats.total_dropped:12d}                           ║",
                    f"║   Active Connections: {fp_stats.total_connections:12d}                           ║",
                ]
            )

        if self._rule_manager:
            r_stats = self._rule_manager.get_stats()
            lines.extend(
                [
                    "╠══════════════════════════════════════════════════════════════╣",
                    "║ BLOCKING RULES                                               ║",
                    f"║   Blocked IPs:        {r_stats.blocked_ips:12d}                           ║",
                    f"║   Blocked Apps:       {r_stats.blocked_apps:12d}                           ║",
                    f"║   Blocked Domains:    {r_stats.blocked_domains:12d}                           ║",
                    f"║   Blocked Ports:      {r_stats.blocked_ports:12d}                           ║",
                ]
            )

        lines.append("╚══════════════════════════════════════════════════════════════╝")
        return "\n".join(lines) + "\n"

    def generate_classification_report(self) -> str:
        return self._fp_manager.generate_classification_report() if self._fp_manager else ""

    def get_stats(self) -> DPIStats:
        return self._stats

    @property
    def rule_manager(self) -> Optional[RuleManager]:
        return self._rule_manager

    @property
    def is_running(self) -> bool:
        return self._running

    def print_status(self) -> None:
        snap = self._stats.snapshot()
        print("\n--- Live Status ---")
        print(
            f"Packets: {snap['total_packets']} "
            f"| Forwarded: {snap['forwarded_packets']} "
            f"| Dropped: {snap['dropped_packets']}"
        )
        if self._fp_manager:
            fp_stats = self._fp_manager.get_aggregated_stats()
            print(f"Connections: {fp_stats.total_connections}")
