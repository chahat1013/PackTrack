#!/usr/bin/env python3
"""Packet Analyzer v1.0 - Inspects Ethernet, IPv4, TCP/UDP headers and payloads in a PCAP."""

from __future__ import annotations

import datetime
import sys

from dpi_engine import EtherType, PacketParser, ParsedPacket, PcapReader


def print_packet_summary(pkt: ParsedPacket, packet_num: int) -> None:
    dt = datetime.datetime.fromtimestamp(pkt.timestamp_sec)
    print(f"\n========== Packet #{packet_num} ==========")
    print(f"Time: {dt:%Y-%m-%d %H:%M:%S}.{pkt.timestamp_usec:06d}")

    # Ethernet layer
    print("\n[Ethernet]")
    print(f"  Source MAC:      {pkt.src_mac}")
    print(f"  Destination MAC: {pkt.dest_mac}")
    ether_label = ""
    if pkt.ether_type == EtherType.IPv4:
        ether_label = " (IPv4)"
    elif pkt.ether_type == EtherType.IPv6:
        ether_label = " (IPv6)"
    elif pkt.ether_type == EtherType.ARP:
        ether_label = " (ARP)"
    print(f"  EtherType:       0x{pkt.ether_type:04x}{ether_label}")

    # IP layer
    if pkt.has_ip:
        print(f"\n[IPv{pkt.ip_version}]")
        print(f"  Source IP:      {pkt.src_ip}")
        print(f"  Destination IP: {pkt.dest_ip}")
        print(f"  Protocol:       {PacketParser.protocol_to_string(pkt.protocol)}")
        print(f"  TTL:            {pkt.ttl}")

    # TCP layer
    if pkt.has_tcp:
        print("\n[TCP]")
        print(f"  Source Port:      {pkt.src_port}")
        print(f"  Destination Port: {pkt.dest_port}")
        print(f"  Sequence Number:  {pkt.seq_number}")
        print(f"  Ack Number:       {pkt.ack_number}")
        print(f"  Flags:            {PacketParser.tcp_flags_to_string(pkt.tcp_flags)}")

    # UDP layer
    if pkt.has_udp:
        print("\n[UDP]")
        print(f"  Source Port:      {pkt.src_port}")
        print(f"  Destination Port: {pkt.dest_port}")

    # Payload info
    if pkt.payload_length > 0:
        print("\n[Payload]")
        print(f"  Length: {pkt.payload_length} bytes")
        preview = " ".join(f"{b:02x}" for b in pkt.payload_data[:32])
        ellipsis = " ..." if pkt.payload_length > 32 else ""
        print(f"  Preview: {preview}{ellipsis}")


def print_usage(program_name: str) -> None:
    print(f"Usage: python {program_name} <pcap_file> [max_packets]")
    print("\nArguments:")
    print("  pcap_file   - Path to a .pcap file captured by Wireshark")
    print("  max_packets - (Optional) Maximum number of packets to display")
    print("\nExample:")
    print(f"  python {program_name} test_dpi.pcap")
    print(f"  python {program_name} test_dpi.pcap 10")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv if argv is None else argv
    print("====================================")
    print("     Packet Analyzer v1.0 (Python)")
    print("====================================\n")

    if len(args) < 2:
        print_usage(args[0])
        return 1

    filename = args[1]
    max_packets = int(args[2]) if len(args) >= 3 else -1

    reader = PcapReader()
    if not reader.open(filename):
        return 1

    print("\n--- Reading packets ---")
    packet_count = 0
    parse_errors = 0

    for raw in reader:
        packet_count += 1
        parsed = PacketParser.parse(raw)
        if parsed is not None:
            print_packet_summary(parsed, packet_count)
        else:
            print(f"Warning: Failed to parse packet #{packet_count}", file=sys.stderr)
            parse_errors += 1

        if max_packets > 0 and packet_count >= max_packets:
            print(f"\n(Stopped after {max_packets} packets)")
            break

    print("\n====================================")
    print("Summary:")
    print(f"  Total packets read:  {packet_count}")
    print(f"  Parse errors:        {parse_errors}")
    print("====================================")

    reader.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
