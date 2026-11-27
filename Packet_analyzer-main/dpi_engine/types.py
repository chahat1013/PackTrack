"""Core data structures, enums, and helpers for the DPI Engine."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Optional


def parse_ip(ip_str: str) -> int:
    """Convert an IPv4 dotted-quad string to a little-endian uint32 integer."""
    parts = ip_str.strip().split(".")
    if len(parts) != 4:
        raise ValueError(f"Invalid IPv4 address: {ip_str!r}")
    result = 0
    for shift, part in enumerate(parts):
        octet = int(part)
        if not 0 <= octet <= 255:
            raise ValueError(f"Invalid IPv4 octet {octet} in {ip_str!r}")
        result |= octet << (shift * 8)
    return result


def ip_to_string(ip: int) -> str:
    """Convert a little-endian uint32 IPv4 integer to dotted-quad string."""
    return (
        f"{(ip >> 0) & 0xFF}."
        f"{(ip >> 8) & 0xFF}."
        f"{(ip >> 16) & 0xFF}."
        f"{(ip >> 24) & 0xFF}"
    )


@dataclass(frozen=True, slots=True)
class FiveTuple:
    """Uniquely identifies a network connection / flow."""

    src_ip: int
    dst_ip: int
    src_port: int
    dst_port: int
    protocol: int  # TCP=6, UDP=17

    def reverse(self) -> FiveTuple:
        """Return the reverse 5-tuple for bidirectional flow matching."""
        return FiveTuple(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            protocol=self.protocol,
        )

    def deterministic_hash(self) -> int:
        """Compute a deterministic hash across all 5-tuple fields for load balancing."""
        mask = 0xFFFFFFFFFFFFFFFF
        h = 0
        for val in (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol):
            mixed = (val * 0x9E3779B97F4A7C15) & mask
            h ^= (mixed + 0x9E3779B9 + ((h << 6) & mask) + (h >> 2)) & mask
        return h

    def to_string(self) -> str:
        proto_name = "TCP" if self.protocol == 6 else "UDP" if self.protocol == 17 else "?"
        return (
            f"{ip_to_string(self.src_ip)}:{self.src_port}"
            f" -> "
            f"{ip_to_string(self.dst_ip)}:{self.dst_port}"
            f" ({proto_name})"
        )

    def __str__(self) -> str:
        return self.to_string()


class AppType(IntEnum):
    """Application classification categories."""

    UNKNOWN = 0
    HTTP = 1
    HTTPS = 2
    DNS = 3
    TLS = 4
    QUIC = 5
    # Specific applications (detected via SNI / HTTP Host)
    GOOGLE = 6
    FACEBOOK = 7
    YOUTUBE = 8
    TWITTER = 9
    INSTAGRAM = 10
    NETFLIX = 11
    AMAZON = 12
    MICROSOFT = 13
    APPLE = 14
    WHATSAPP = 15
    TELEGRAM = 16
    TIKTOK = 17
    SPOTIFY = 18
    ZOOM = 19
    DISCORD = 20
    GITHUB = 21
    CLOUDFLARE = 22


_APP_TYPE_NAMES: dict[AppType, str] = {
    AppType.UNKNOWN: "Unknown",
    AppType.HTTP: "HTTP",
    AppType.HTTPS: "HTTPS",
    AppType.DNS: "DNS",
    AppType.TLS: "TLS",
    AppType.QUIC: "QUIC",
    AppType.GOOGLE: "Google",
    AppType.FACEBOOK: "Facebook",
    AppType.YOUTUBE: "YouTube",
    AppType.TWITTER: "Twitter/X",
    AppType.INSTAGRAM: "Instagram",
    AppType.NETFLIX: "Netflix",
    AppType.AMAZON: "Amazon",
    AppType.MICROSOFT: "Microsoft",
    AppType.APPLE: "Apple",
    AppType.WHATSAPP: "WhatsApp",
    AppType.TELEGRAM: "Telegram",
    AppType.TIKTOK: "TikTok",
    AppType.SPOTIFY: "Spotify",
    AppType.ZOOM: "Zoom",
    AppType.DISCORD: "Discord",
    AppType.GITHUB: "GitHub",
    AppType.CLOUDFLARE: "Cloudflare",
}

_NAME_TO_APP_TYPE: dict[str, AppType] = {
    name.lower(): app for app, name in _APP_TYPE_NAMES.items()
}
_NAME_TO_APP_TYPE["twitter"] = AppType.TWITTER
_NAME_TO_APP_TYPE["x"] = AppType.TWITTER

_SNI_PATTERNS: list[tuple[tuple[str, ...], tuple[str, ...], AppType]] = [
    # (substring_keywords, exact_or_suffix_domains, AppType)
    (("youtube", "ytimg", "youtu.be", "yt3.ggpht"), (), AppType.YOUTUBE),
    (("google", "gstatic", "googleapis", "ggpht", "gvt1"), (), AppType.GOOGLE),
    (("facebook", "fbcdn", "fbsbx"), ("fb.com", "meta.com"), AppType.FACEBOOK),
    (("instagram", "cdninstagram"), (), AppType.INSTAGRAM),
    (("whatsapp",), ("wa.me",), AppType.WHATSAPP),
    (("twitter", "twimg"), ("x.com", "t.co"), AppType.TWITTER),
    (("netflix", "nflxvideo", "nflximg"), (), AppType.NETFLIX),
    (("amazon", "amazonaws", "cloudfront", "aws"), (), AppType.AMAZON),
    (("microsoft", "office", "azure", "outlook", "bing"), ("msn.com", "live.com"), AppType.MICROSOFT),
    (("apple", "icloud", "mzstatic", "itunes"), (), AppType.APPLE),
    (("telegram",), ("t.me",), AppType.TELEGRAM),
    (("tiktok", "tiktokcdn", "musical.ly", "bytedance"), (), AppType.TIKTOK),
    (("spotify",), ("scdn.co",), AppType.SPOTIFY),
    (("zoom",), (), AppType.ZOOM),
    (("discord", "discordapp"), (), AppType.DISCORD),
    (("github", "githubusercontent"), (), AppType.GITHUB),
    (("cloudflare", "cf-"), (), AppType.CLOUDFLARE),
]


def app_type_to_string(app_type: AppType) -> str:
    """Return human-readable name for an AppType."""
    return _APP_TYPE_NAMES.get(app_type, "Unknown")


def string_to_app_type(name: str) -> Optional[AppType]:
    """Parse an application name (case-insensitive) into AppType, or None if unknown."""
    return _NAME_TO_APP_TYPE.get(name.strip().lower())


def sni_to_app_type(sni: str, default_app: AppType = AppType.HTTPS) -> AppType:
    """Map an SNI or HTTP Host string to an AppType."""
    if not sni:
        return AppType.UNKNOWN
    lower_sni = sni.lower().strip()
    for keywords, domains, app_type in _SNI_PATTERNS:
        if any(kw in lower_sni for kw in keywords):
            return app_type
        if any(lower_sni == dom or lower_sni.endswith("." + dom) for dom in domains):
            return app_type
    return default_app


class ConnectionState(Enum):
    """Lifecycle state of a tracked connection."""

    NEW = "NEW"
    ESTABLISHED = "ESTABLISHED"
    CLASSIFIED = "CLASSIFIED"
    BLOCKED = "BLOCKED"
    CLOSED = "CLOSED"


class PacketAction(Enum):
    """Action to take on a packet."""

    FORWARD = "FORWARD"
    DROP = "DROP"
    INSPECT = "INSPECT"
    LOG_ONLY = "LOG_ONLY"


@dataclass(slots=True)
class Connection:
    """Tracked per-flow state."""

    tuple: FiveTuple
    state: ConnectionState = ConnectionState.NEW
    app_type: AppType = AppType.UNKNOWN
    sni: str = ""
    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    action: PacketAction = PacketAction.FORWARD
    syn_seen: bool = False
    syn_ack_seen: bool = False
    fin_seen: bool = False


@dataclass(slots=True)
class PacketJob:
    """Self-contained packet job passed between reader, LB, FP, and output threads."""

    packet_id: int
    tuple: FiveTuple
    data: bytes
    ts_sec: int = 0
    ts_usec: int = 0
    eth_offset: int = 0
    ip_offset: int = 0
    transport_offset: int = 0
    payload_offset: int = 0
    payload_length: int = 0
    tcp_flags: int = 0

    @property
    def payload(self) -> bytes:
        """Return the application-layer payload slice."""
        if self.payload_length <= 0 or self.payload_offset >= len(self.data):
            return b""
        return self.data[self.payload_offset : self.payload_offset + self.payload_length]


class DPIStats:
    """Thread-safe aggregate packet and filtering statistics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.forwarded_packets: int = 0
        self.dropped_packets: int = 0
        self.tcp_packets: int = 0
        self.udp_packets: int = 0
        self.other_packets: int = 0
        self.active_connections: int = 0

    def record_packet(self, byte_count: int, is_tcp: bool, is_udp: bool) -> None:
        with self._lock:
            self.total_packets += 1
            self.total_bytes += byte_count
            if is_tcp:
                self.tcp_packets += 1
            elif is_udp:
                self.udp_packets += 1
            else:
                self.other_packets += 1

    def record_forwarded(self) -> None:
        with self._lock:
            self.forwarded_packets += 1

    def record_dropped(self) -> None:
        with self._lock:
            self.dropped_packets += 1

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "forwarded_packets": self.forwarded_packets,
                "dropped_packets": self.dropped_packets,
                "tcp_packets": self.tcp_packets,
                "udp_packets": self.udp_packets,
                "other_packets": self.other_packets,
                "active_connections": self.active_connections,
            }
