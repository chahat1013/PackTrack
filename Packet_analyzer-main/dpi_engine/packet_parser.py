"""Network protocol parser for Ethernet, IPv4, TCP, and UDP layers."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from .pcap_reader import RawPacket


class TCPFlags:
    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20


class Protocol:
    ICMP = 1
    TCP = 6
    UDP = 17


class EtherType:
    IPv4 = 0x0800
    IPv6 = 0x86DD
    ARP = 0x0806


@dataclass(slots=True)
class ParsedPacket:
    """Human-readable representation of parsed packet layers."""

    timestamp_sec: int = 0
    timestamp_usec: int = 0

    # Ethernet layer
    src_mac: str = ""
    dest_mac: str = ""
    ether_type: int = 0

    # IP layer
    has_ip: bool = False
    ip_version: int = 0
    src_ip: str = ""
    dest_ip: str = ""
    src_ip_int: int = 0
    dest_ip_int: int = 0
    protocol: int = 0
    ttl: int = 0
    ip_offset: int = 14
    transport_offset: int = 0

    # Transport layer
    has_tcp: bool = False
    has_udp: bool = False
    src_port: int = 0
    dest_port: int = 0

    # TCP-specific
    tcp_flags: int = 0
    seq_number: int = 0
    ack_number: int = 0

    # Payload
    payload_offset: int = 0
    payload_length: int = 0
    payload_data: bytes = b""


class PacketParser:
    """Parses raw Ethernet frames into structured protocol fields."""

    ETH_HEADER_LEN = 14
    MIN_IP_HEADER_LEN = 20
    MIN_TCP_HEADER_LEN = 20
    UDP_HEADER_LEN = 8

    @classmethod
    def parse(cls, raw: RawPacket) -> Optional[ParsedPacket]:
        """Parse a RawPacket into a ParsedPacket, or return None on malformed header."""
        data = raw.data
        length = len(data)
        parsed = ParsedPacket(
            timestamp_sec=raw.header.ts_sec,
            timestamp_usec=raw.header.ts_usec,
        )

        offset = cls._parse_ethernet(data, length, parsed)
        if offset is None:
            return None

        if parsed.ether_type == EtherType.IPv4:
            parsed.ip_offset = offset
            offset = cls._parse_ipv4(data, length, parsed, offset)
            if offset is None:
                return None

            parsed.transport_offset = offset
            if parsed.protocol == Protocol.TCP:
                offset = cls._parse_tcp(data, length, parsed, offset)
                if offset is None:
                    return None
            elif parsed.protocol == Protocol.UDP:
                offset = cls._parse_udp(data, length, parsed, offset)
                if offset is None:
                    return None

        parsed.payload_offset = offset
        if offset < length:
            parsed.payload_length = length - offset
            parsed.payload_data = data[offset:]
        else:
            parsed.payload_length = 0
            parsed.payload_data = b""

        return parsed

    @classmethod
    def _parse_ethernet(cls, data: bytes, length: int, parsed: ParsedPacket) -> Optional[int]:
        if length < cls.ETH_HEADER_LEN:
            return None
        parsed.dest_mac = cls.mac_to_string(data[0:6])
        parsed.src_mac = cls.mac_to_string(data[6:12])
        parsed.ether_type = struct.unpack("!H", data[12:14])[0]
        return cls.ETH_HEADER_LEN

    @classmethod
    def _parse_ipv4(
        cls, data: bytes, length: int, parsed: ParsedPacket, offset: int
    ) -> Optional[int]:
        if length < offset + cls.MIN_IP_HEADER_LEN:
            return None

        version_ihl = data[offset]
        parsed.ip_version = (version_ihl >> 4) & 0x0F
        ihl = version_ihl & 0x0F
        if parsed.ip_version != 4:
            return None

        ip_header_len = ihl * 4
        if ip_header_len < cls.MIN_IP_HEADER_LEN or length < offset + ip_header_len:
            return None

        parsed.ttl = data[offset + 8]
        parsed.protocol = data[offset + 9]

        src_bytes = data[offset + 12 : offset + 16]
        dst_bytes = data[offset + 16 : offset + 20]
        parsed.src_ip_int = struct.unpack("<I", src_bytes)[0]
        parsed.dest_ip_int = struct.unpack("<I", dst_bytes)[0]
        parsed.src_ip = ".".join(str(b) for b in src_bytes)
        parsed.dest_ip = ".".join(str(b) for b in dst_bytes)
        parsed.has_ip = True
        return offset + ip_header_len

    @classmethod
    def _parse_tcp(
        cls, data: bytes, length: int, parsed: ParsedPacket, offset: int
    ) -> Optional[int]:
        if length < offset + cls.MIN_TCP_HEADER_LEN:
            return None

        src_port, dst_port, seq_num, ack_num, data_off_byte, flags = struct.unpack(
            "!HHIIBB", data[offset : offset + 14]
        )
        data_offset = (data_off_byte >> 4) & 0x0F
        tcp_header_len = data_offset * 4
        if tcp_header_len < cls.MIN_TCP_HEADER_LEN or length < offset + tcp_header_len:
            return None

        parsed.src_port = src_port
        parsed.dest_port = dst_port
        parsed.seq_number = seq_num
        parsed.ack_number = ack_num
        parsed.tcp_flags = flags
        parsed.has_tcp = True
        return offset + tcp_header_len

    @classmethod
    def _parse_udp(
        cls, data: bytes, length: int, parsed: ParsedPacket, offset: int
    ) -> Optional[int]:
        if length < offset + cls.UDP_HEADER_LEN:
            return None

        src_port, dst_port = struct.unpack("!HH", data[offset : offset + 4])
        parsed.src_port = src_port
        parsed.dest_port = dst_port
        parsed.has_udp = True
        return offset + cls.UDP_HEADER_LEN

    @staticmethod
    def mac_to_string(mac: bytes) -> str:
        return ":".join(f"{b:02x}" for b in mac[:6])

    @staticmethod
    def ip_to_string(ip: int) -> str:
        return (
            f"{(ip >> 0) & 0xFF}."
            f"{(ip >> 8) & 0xFF}."
            f"{(ip >> 16) & 0xFF}."
            f"{(ip >> 24) & 0xFF}"
        )

    @staticmethod
    def protocol_to_string(protocol: int) -> str:
        if protocol == Protocol.ICMP:
            return "ICMP"
        if protocol == Protocol.TCP:
            return "TCP"
        if protocol == Protocol.UDP:
            return "UDP"
        return f"Unknown({protocol})"

    @staticmethod
    def tcp_flags_to_string(flags: int) -> str:
        parts = []
        if flags & TCPFlags.SYN:
            parts.append("SYN")
        if flags & TCPFlags.ACK:
            parts.append("ACK")
        if flags & TCPFlags.FIN:
            parts.append("FIN")
        if flags & TCPFlags.RST:
            parts.append("RST")
        if flags & TCPFlags.PSH:
            parts.append("PSH")
        if flags & TCPFlags.URG:
            parts.append("URG")
        return " ".join(parts) if parts else "none"
