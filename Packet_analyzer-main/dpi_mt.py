#!/usr/bin/env python3
"""DPI Engine v2.0 (Multi-threaded) - High-throughput PCAP DPI filter & reporter."""

from __future__ import annotations

import argparse
import sys
import threading
from collections import Counter
from dataclasses import dataclass

from dpi_engine import (
    AppType,
    FiveTuple,
    HTTPHostExtractor,
    PacketAction,
    PacketJob,
    PacketParser,
    PcapReader,
    PcapWriter,
    RuleManager,
    SNIExtractor,
    ThreadSafeQueue,
    app_type_to_string,
    sni_to_app_type,
    string_to_app_type,
)


@dataclass(slots=True)
class FlowEntry:
    tuple: FiveTuple
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets: int = 0
    bytes: int = 0
    blocked: bool = False
    classified: bool = False


class StatsCollector:
    """Thread-safe packet, byte, and per-app counters."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes = 0
        self.forwarded = 0
        self.dropped = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.app_counts: Counter[AppType] = Counter()
        self.detected_snis: dict[str, AppType] = {}

    def record_input(self, byte_len: int, is_tcp: bool, is_udp: bool) -> None:
        with self._lock:
            self.total_packets += 1
            self.total_bytes += byte_len
            if is_tcp:
                self.tcp_packets += 1
            elif is_udp:
                self.udp_packets += 1

    def record_decision(self, app: AppType, sni: str, blocked: bool) -> None:
        with self._lock:
            self.app_counts[app] += 1
            if sni:
                self.detected_snis[sni] = app
            if blocked:
                self.dropped += 1
            else:
                self.forwarded += 1


class FastPathWorker:
    """Per-shard DPI worker thread."""

    def __init__(
        self,
        worker_id: int,
        rules: RuleManager,
        stats: StatsCollector,
        output_queue: ThreadSafeQueue[PacketJob],
    ) -> None:
        self.worker_id = worker_id
        self._rules = rules
        self._stats = stats
        self._output_queue = output_queue
        self.input_queue: ThreadSafeQueue[PacketJob] = ThreadSafeQueue(max_size=10000)
        self._flows: dict[FiveTuple, FlowEntry] = {}
        self.processed = 0
        self._running = False
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(
            target=self._run, name=f"MT-FP-{self.worker_id}", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        self.input_queue.shutdown()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join()

    def _run(self) -> None:
        while self._running or not self.input_queue.empty():
            pkt = self.input_queue.pop_with_timeout(0.05)
            if pkt is None:
                continue

            self.processed += 1
            flow = self._flows.get(pkt.tuple)
            if flow is None:
                flow = FlowEntry(tuple=pkt.tuple)
                self._flows[pkt.tuple] = flow
            flow.packets += 1
            flow.bytes += len(pkt.data)

            if not flow.classified:
                self._classify_flow(pkt, flow)

            if not flow.blocked:
                reason = self._rules.should_block(
                    pkt.tuple.src_ip, pkt.tuple.dst_port, flow.app_type, flow.sni
                )
                flow.blocked = reason is not None

            self._stats.record_decision(flow.app_type, flow.sni, flow.blocked)
            if not flow.blocked:
                self._output_queue.push(pkt)

    @staticmethod
    def _classify_flow(pkt: PacketJob, flow: FlowEntry) -> None:
        payload = pkt.payload
        if pkt.tuple.dst_port == 443 and pkt.payload_length > 5:
            sni = SNIExtractor.extract(payload)
            if sni:
                flow.sni = sni
                flow.app_type = sni_to_app_type(sni, default_app=AppType.HTTPS)
                flow.classified = True
                return

        if pkt.tuple.dst_port == 80 and pkt.payload_length > 10:
            host = HTTPHostExtractor.extract(payload)
            if host:
                flow.sni = host
                flow.app_type = sni_to_app_type(host, default_app=AppType.HTTP)
                flow.classified = True
                return

        if pkt.tuple.dst_port == 53 or pkt.tuple.src_port == 53:
            flow.app_type = AppType.DNS
            flow.classified = True
            return

        if pkt.tuple.dst_port == 443:
            flow.app_type = AppType.HTTPS
        elif pkt.tuple.dst_port == 80:
            flow.app_type = AppType.HTTP


class LoadBalancerWorker:
    """Per-LB thread routing flows consistently to its pool of FastPath workers."""

    def __init__(self, worker_id: int, fps: list[FastPathWorker]) -> None:
        self.worker_id = worker_id
        self._fps = fps
        self.input_queue: ThreadSafeQueue[PacketJob] = ThreadSafeQueue(max_size=10000)
        self.dispatched = 0
        self._running = False
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(
            target=self._run, name=f"MT-LB-{self.worker_id}", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        self.input_queue.shutdown()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join()

    def _run(self) -> None:
        num_fps = len(self._fps)
        while self._running or not self.input_queue.empty():
            pkt = self.input_queue.pop_with_timeout(0.05)
            if pkt is None:
                continue
            h = pkt.tuple.deterministic_hash()
            fp_idx = ((h >> 16) ^ h) % num_fps
            self._fps[fp_idx].input_queue.push(pkt)
            self.dispatched += 1


class MultiThreadedDPI:
    """DPI Engine v2.0 coordinator."""

    def __init__(self, num_lbs: int = 2, fps_per_lb: int = 2) -> None:
        self.num_lbs = max(1, num_lbs)
        self.fps_per_lb = max(1, fps_per_lb)
        total_fps = self.num_lbs * self.fps_per_lb

        self._rules = RuleManager(quiet=True)
        self._stats = StatsCollector()
        self._output_queue: ThreadSafeQueue[PacketJob] = ThreadSafeQueue(max_size=10000)

        print("")
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║              DPI ENGINE v2.0 (Multi-threaded Python)         ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(
            f"║ Load Balancers: {self.num_lbs:2d}    FPs per LB: {self.fps_per_lb:2d}    "
            f"Total FPs: {total_fps:2d}          ║"
        )
        print("╚══════════════════════════════════════════════════════════════╝\n")

        self._fps = [
            FastPathWorker(i, self._rules, self._stats, self._output_queue)
            for i in range(total_fps)
        ]
        self._lbs = [
            LoadBalancerWorker(
                lb, self._fps[lb * self.fps_per_lb : (lb + 1) * self.fps_per_lb]
            )
            for lb in range(self.num_lbs)
        ]

    def block_ip(self, ip: str) -> None:
        self._rules.block_ip(ip)
        print(f"[Rules] Blocked IP: {ip}")

    def block_app(self, app_name: str) -> None:
        app = string_to_app_type(app_name)
        if app is None:
            print(f"[Rules] Unknown app: {app_name}", file=sys.stderr)
            return
        self._rules.block_app(app)
        print(f"[Rules] Blocked app: {app_name}")

    def block_domain(self, domain: str) -> None:
        self._rules.block_domain(domain)
        print(f"[Rules] Blocked domain: {domain}")

    def block_port(self, port: int) -> None:
        self._rules.block_port(port)
        print(f"[Rules] Blocked port: {port}")

    def process(self, input_file: str, output_file: str) -> bool:
        reader = PcapReader()
        if not reader.open(input_file):
            return False
        assert reader.global_header is not None

        writer = PcapWriter()
        if not writer.open(output_file, reader.global_header, endian=reader.endian):
            reader.close()
            return False

        for fp in self._fps:
            fp.start()
        for lb in self._lbs:
            lb.start()

        output_running = True

        def output_worker() -> None:
            while output_running or not self._output_queue.empty():
                pkt = self._output_queue.pop_with_timeout(0.05)
                if pkt is not None:
                    writer.write_packet(pkt.data, pkt.ts_sec, pkt.ts_usec)

        output_thread = threading.Thread(target=output_worker, name="MT-Output", daemon=True)
        output_thread.start()

        print("[Reader] Processing packets...")
        pkt_id = 0
        for raw in reader:
            parsed = PacketParser.parse(raw)
            if parsed is None or not parsed.has_ip or (not parsed.has_tcp and not parsed.has_udp):
                continue

            five_tuple = FiveTuple(
                src_ip=parsed.src_ip_int,
                dst_ip=parsed.dest_ip_int,
                src_port=parsed.src_port,
                dst_port=parsed.dest_port,
                protocol=parsed.protocol,
            )
            job = PacketJob(
                packet_id=pkt_id,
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
            pkt_id += 1

            self._stats.record_input(len(raw.data), parsed.has_tcp, parsed.has_udp)
            lb_idx = five_tuple.deterministic_hash() % len(self._lbs)
            self._lbs[lb_idx].input_queue.push(job)

        print(f"[Reader] Done reading {pkt_id} packets")
        reader.close()

        for lb in self._lbs:
            lb.stop()
        for fp in self._fps:
            fp.stop()

        output_running = False
        self._output_queue.shutdown()
        output_thread.join()
        writer.close()

        self._print_report()
        return True

    def _print_report(self) -> None:
        st = self._stats
        print("")
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║                      PROCESSING REPORT                       ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║ Total Packets:      {st.total_packets:12d}                             ║")
        print(f"║ Total Bytes:        {st.total_bytes:12d}                             ║")
        print(f"║ TCP Packets:        {st.tcp_packets:12d}                             ║")
        print(f"║ UDP Packets:        {st.udp_packets:12d}                             ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print(f"║ Forwarded:          {st.forwarded:12d}                             ║")
        print(f"║ Dropped:            {st.dropped:12d}                             ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print("║ THREAD STATISTICS                                            ║")
        for lb in self._lbs:
            print(f"║   LB{lb.worker_id} dispatched:   {lb.dispatched:12d}                             ║")
        for fp in self._fps:
            print(f"║   FP{fp.worker_id} processed:    {fp.processed:12d}                             ║")
        print("╠══════════════════════════════════════════════════════════════╣")
        print("║                   APPLICATION BREAKDOWN                      ║")
        print("╠══════════════════════════════════════════════════════════════╣")

        total = st.total_packets
        for app, count in st.app_counts.most_common():
            pct = (100.0 * count / total) if total > 0 else 0.0
            bar = "#" * int(pct / 5)
            print(f"║ {app_type_to_string(app):<15}{count:8d} {pct:5.1f}% {bar:<20}          ║")

        print("╚══════════════════════════════════════════════════════════════╝")

        if st.detected_snis:
            print("\n[Detected Domains/SNIs]")
            for sni, app in sorted(st.detected_snis.items()):
                print(f"  - {sni} -> {app_type_to_string(app)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DPI Engine v2.0 - Multi-threaded Deep Packet Inspection (Python)",
    )
    parser.add_argument("input_pcap", help="Input PCAP file")
    parser.add_argument("output_pcap", help="Output PCAP file (filtered traffic)")
    parser.add_argument("--block-ip", action="append", default=[], help="Block source IP")
    parser.add_argument("--block-app", action="append", default=[], help="Block application (YouTube, Facebook, etc.)")
    parser.add_argument("--block-domain", action="append", default=[], help="Block domain (substring/wildcard match)")
    parser.add_argument("--block-port", action="append", type=int, default=[], help="Block destination port")
    parser.add_argument("--lbs", type=int, default=2, help="Number of load balancer threads (default: 2)")
    parser.add_argument("--fps", type=int, default=2, help="FP threads per LB (default: 2)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    engine = MultiThreadedDPI(num_lbs=args.lbs, fps_per_lb=args.fps)

    for ip in args.block_ip:
        engine.block_ip(ip)
    for app in args.block_app:
        engine.block_app(app)
    for dom in args.block_domain:
        engine.block_domain(dom)
    for port in args.block_port:
        engine.block_port(port)

    if not engine.process(args.input_pcap, args.output_pcap):
        return 1

    print(f"\nOutput written to: {args.output_pcap}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
