#!/usr/bin/env python3
"""Single-threaded DPI Engine - parses, classifies, filters, and reports on PCAP traffic."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from dataclasses import dataclass

from dpi_engine import (
    AppType,
    FiveTuple,
    HTTPHostExtractor,
    PacketParser,
    PcapReader,
    PcapWriter,
    RuleManager,
    SNIExtractor,
    app_type_to_string,
    sni_to_app_type,
    string_to_app_type,
)


@dataclass(slots=True)
class Flow:
    tuple: FiveTuple
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets: int = 0
    bytes: int = 0
    blocked: bool = False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DPI Engine (Single-Threaded Python) - Deep Packet Inspection System",
    )
    parser.add_argument("input_pcap", help="Input PCAP file")
    parser.add_argument("output_pcap", help="Output PCAP file (filtered traffic)")
    parser.add_argument("--block-ip", action="append", default=[], help="Block traffic from source IP")
    parser.add_argument("--block-app", action="append", default=[], help="Block application (YouTube, Facebook, etc.)")
    parser.add_argument("--block-domain", action="append", default=[], help="Block domain (substring/wildcard match)")
    parser.add_argument("--block-port", action="append", type=int, default=[], help="Block destination port")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    rules = RuleManager(quiet=True)

    for ip in args.block_ip:
        rules.block_ip(ip)
        print(f"[Rules] Blocked IP: {ip}")
    for app_name in args.block_app:
        app = string_to_app_type(app_name)
        if app is None:
            print(f"[Rules] Unknown app: {app_name}", file=sys.stderr)
        else:
            rules.block_app(app)
            print(f"[Rules] Blocked app: {app_name}")
    for dom in args.block_domain:
        rules.block_domain(dom)
        print(f"[Rules] Blocked domain: {dom}")
    for port in args.block_port:
        rules.block_port(port)
        print(f"[Rules] Blocked port: {port}")

    print("")
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                 DPI ENGINE v1.0 (Single-threaded)            ║")
    print("╚══════════════════════════════════════════════════════════════╝\n")

    reader = PcapReader()
    if not reader.open(args.input_pcap):
        return 1
    assert reader.global_header is not None

    writer = PcapWriter()
    if not writer.open(args.output_pcap, reader.global_header, endian=reader.endian):
        reader.close()
        return 1

    flows: dict[FiveTuple, Flow] = {}
    total_packets = 0
    forwarded = 0
    dropped = 0
    app_stats: Counter[AppType] = Counter()

    print("[DPI] Processing packets...")

    for raw in reader:
        total_packets += 1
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

        flow = flows.get(five_tuple)
        if flow is None:
            flow = Flow(tuple=five_tuple)
            flows[five_tuple] = flow
        flow.packets += 1
        flow.bytes += len(raw.data)

        if (
            flow.app_type in (AppType.UNKNOWN, AppType.HTTPS)
            and not flow.sni
            and parsed.has_tcp
            and parsed.dest_port == 443
            and parsed.payload_length > 5
        ):
            sni = SNIExtractor.extract(parsed.payload_data)
            if sni:
                flow.sni = sni
                flow.app_type = sni_to_app_type(sni, default_app=AppType.HTTPS)

        if (
            flow.app_type in (AppType.UNKNOWN, AppType.HTTP)
            and not flow.sni
            and parsed.has_tcp
            and parsed.dest_port == 80
            and parsed.payload_length > 0
        ):
            host = HTTPHostExtractor.extract(parsed.payload_data)
            if host:
                flow.sni = host
                flow.app_type = sni_to_app_type(host, default_app=AppType.HTTP)

        if flow.app_type == AppType.UNKNOWN and (parsed.dest_port == 53 or parsed.src_port == 53):
            flow.app_type = AppType.DNS

        if flow.app_type == AppType.UNKNOWN:
            if parsed.dest_port == 443:
                flow.app_type = AppType.HTTPS
            elif parsed.dest_port == 80:
                flow.app_type = AppType.HTTP

        if not flow.blocked:
            reason = rules.should_block(
                five_tuple.src_ip, five_tuple.dst_port, flow.app_type, flow.sni
            )
            if reason is not None:
                flow.blocked = True
                sni_suffix = f": {flow.sni}" if flow.sni else ""
                print(
                    f"[BLOCKED] {parsed.src_ip} -> {parsed.dest_ip} "
                    f"({app_type_to_string(flow.app_type)}{sni_suffix})"
                )

        app_stats[flow.app_type] += 1

        if flow.blocked:
            dropped += 1
        else:
            forwarded += 1
            writer.write_packet(raw.data, raw.header.ts_sec, raw.header.ts_usec)

    reader.close()
    writer.close()

    print("")
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║                      PROCESSING REPORT                       ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print(f"║ Total Packets:      {total_packets:10d}                               ║")
    print(f"║ Forwarded:          {forwarded:10d}                               ║")
    print(f"║ Dropped:            {dropped:10d}                               ║")
    print(f"║ Active Flows:       {len(flows):10d}                               ║")
    print("╠══════════════════════════════════════════════════════════════╣")
    print("║                    APPLICATION BREAKDOWN                     ║")
    print("╠══════════════════════════════════════════════════════════════╣")

    for app, count in app_stats.most_common():
        pct = (100.0 * count / total_packets) if total_packets > 0 else 0.0
        bar = "#" * int(pct / 5)
        print(f"║ {app_type_to_string(app):<15}{count:8d} {pct:5.1f}% {bar:<20}          ║")

    print("╚══════════════════════════════════════════════════════════════╝")

    unique_snis = {f.sni: f.app_type for f in flows.values() if f.sni}
    if unique_snis:
        print("\n[Detected Applications/Domains]")
        for sni, app in unique_snis.items():
            print(f"  - {sni} -> {app_type_to_string(app)}")

    print(f"\nOutput written to: {args.output_pcap}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
