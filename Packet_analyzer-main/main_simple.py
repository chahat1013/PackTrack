#!/usr/bin/env python3
"""Simple single-threaded SNI scanner for PCAP files."""

from __future__ import annotations

import sys

from dpi_engine import PacketParser, PcapReader, SNIExtractor


def main(argv: list[str] | None = None) -> int:
    args = sys.argv if argv is None else argv
    if len(args) < 2:
        print(f"Usage: python {args[0]} <pcap_file>", file=sys.stderr)
        return 1

    reader = PcapReader()
    if not reader.open(args[1]):
        return 1

    count = 0
    tls_count = 0
    print("Processing packets...")

    for raw in reader:
        count += 1
        parsed = PacketParser.parse(raw)
        if parsed is None or not parsed.has_ip:
            continue

        line = f"Packet {count}: {parsed.src_ip}:{parsed.src_port} -> {parsed.dest_ip}:{parsed.dest_port}"
        if parsed.has_tcp and parsed.dest_port == 443 and parsed.payload_length > 0:
            sni = SNIExtractor.extract(parsed.payload_data)
            if sni:
                line += f" [SNI: {sni}]"
                tls_count += 1
        print(line)

    print(f"\nTotal packets: {count}")
    print(f"SNI extracted: {tls_count}")
    reader.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
