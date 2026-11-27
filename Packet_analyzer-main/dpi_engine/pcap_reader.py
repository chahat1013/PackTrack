"""PCAP file reading and writing utilities."""

from __future__ import annotations

import struct
import sys
from dataclasses import dataclass
from typing import BinaryIO, Iterator, Optional

PCAP_MAGIC_NATIVE = 0xA1B2C3D4
PCAP_MAGIC_SWAPPED = 0xD4C3B2A1
PCAP_MAGIC_NS_NATIVE = 0xA1B23C4D
PCAP_MAGIC_NS_SWAPPED = 0x4D3CB2A1

GLOBAL_HEADER_SIZE = 24
PACKET_HEADER_SIZE = 16


@dataclass(slots=True)
class PcapGlobalHeader:
    """PCAP global header (24 bytes)."""

    magic_number: int = PCAP_MAGIC_NATIVE
    version_major: int = 2
    version_minor: int = 4
    thiszone: int = 0
    sigfigs: int = 0
    snaplen: int = 65535
    network: int = 1  # 1 = Ethernet

    def pack(self, endian: str = "<") -> bytes:
        return struct.pack(
            f"{endian}IHHiIII",
            self.magic_number,
            self.version_major,
            self.version_minor,
            self.thiszone,
            self.sigfigs,
            self.snaplen,
            self.network,
        )


@dataclass(slots=True)
class PcapPacketHeader:
    """PCAP per-packet header (16 bytes)."""

    ts_sec: int
    ts_usec: int
    incl_len: int
    orig_len: int

    def pack(self, endian: str = "<") -> bytes:
        return struct.pack(
            f"{endian}IIII",
            self.ts_sec,
            self.ts_usec,
            self.incl_len,
            self.orig_len,
        )


@dataclass(slots=True)
class RawPacket:
    """Single captured packet with its PCAP header and raw frame bytes."""

    header: PcapPacketHeader
    data: bytes


class PcapReader:
    """Reads packets sequentially from a standard .pcap file."""

    def __init__(self) -> None:
        self._file: Optional[BinaryIO] = None
        self.global_header: Optional[PcapGlobalHeader] = None
        self.needs_byte_swap: bool = False
        self._endian: str = "<"

    def __enter__(self) -> PcapReader:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def open(self, filename: str, quiet: bool = False) -> bool:
        """Open a PCAP file and validate its global header."""
        self.close()
        try:
            self._file = open(filename, "rb")
        except OSError as exc:
            print(f"Error: Could not open file: {filename} ({exc})", file=sys.stderr)
            return False

        raw_hdr = self._file.read(GLOBAL_HEADER_SIZE)
        if len(raw_hdr) < GLOBAL_HEADER_SIZE:
            print("Error: Could not read PCAP global header", file=sys.stderr)
            self.close()
            return False

        magic_le = struct.unpack("<I", raw_hdr[:4])[0]
        if magic_le in (PCAP_MAGIC_NATIVE, PCAP_MAGIC_NS_NATIVE):
            self._endian = "<"
            self.needs_byte_swap = False
        elif magic_le in (PCAP_MAGIC_SWAPPED, PCAP_MAGIC_NS_SWAPPED):
            self._endian = ">"
            self.needs_byte_swap = True
        else:
            print(f"Error: Invalid PCAP magic number: 0x{magic_le:08x}", file=sys.stderr)
            self.close()
            return False

        magic, ver_maj, ver_min, thiszone, sigfigs, snaplen, network = struct.unpack(
            f"{self._endian}IHHiIII", raw_hdr
        )
        self.global_header = PcapGlobalHeader(
            magic_number=magic,
            version_major=ver_maj,
            version_minor=ver_min,
            thiszone=thiszone,
            sigfigs=sigfigs,
            snaplen=snaplen,
            network=network,
        )

        if not quiet:
            link_desc = " (Ethernet)" if network == 1 else ""
            print(f"Opened PCAP file: {filename}")
            print(f"  Version: {ver_maj}.{ver_min}")
            print(f"  Snaplen: {snaplen} bytes")
            print(f"  Link type: {network}{link_desc}")

        return True

    def close(self) -> None:
        """Close the open PCAP file if any."""
        if self._file is not None:
            self._file.close()
            self._file = None
        self.needs_byte_swap = False

    @property
    def is_open(self) -> bool:
        return self._file is not None and not self._file.closed

    @property
    def endian(self) -> str:
        return self._endian

    def read_next_packet(self) -> Optional[RawPacket]:
        """Read the next packet from the file, or return None on EOF."""
        if self._file is None or self.global_header is None:
            return None

        raw_pkt_hdr = self._file.read(PACKET_HEADER_SIZE)
        if len(raw_pkt_hdr) < PACKET_HEADER_SIZE:
            return None

        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
            f"{self._endian}IIII", raw_pkt_hdr
        )

        if incl_len > self.global_header.snaplen or incl_len > 65535:
            print(f"Error: Invalid packet length: {incl_len}", file=sys.stderr)
            return None

        data = self._file.read(incl_len)
        if len(data) < incl_len:
            print("Error: Could not read packet data", file=sys.stderr)
            return None

        return RawPacket(
            header=PcapPacketHeader(
                ts_sec=ts_sec,
                ts_usec=ts_usec,
                incl_len=incl_len,
                orig_len=orig_len,
            ),
            data=data,
        )

    def __iter__(self) -> Iterator[RawPacket]:
        while (pkt := self.read_next_packet()) is not None:
            yield pkt


class PcapWriter:
    """Writes filtered packets to an output .pcap file."""

    def __init__(self) -> None:
        self._file: Optional[BinaryIO] = None
        self._endian: str = "<"

    def __enter__(self) -> PcapWriter:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def open(self, filename: str, global_header: PcapGlobalHeader, endian: str = "<") -> bool:
        """Open output PCAP file and write the global header."""
        self.close()
        self._endian = endian
        try:
            self._file = open(filename, "wb")
            self._file.write(global_header.pack(endian))
            return True
        except OSError as exc:
            print(f"Error: Cannot open output file {filename}: {exc}", file=sys.stderr)
            self.close()
            return False

    def write_packet(self, data: bytes, ts_sec: int, ts_usec: int) -> None:
        """Write a single packet record to the output PCAP file."""
        if self._file is None:
            return
        pkt_hdr = PcapPacketHeader(
            ts_sec=ts_sec,
            ts_usec=ts_usec,
            incl_len=len(data),
            orig_len=len(data),
        )
        self._file.write(pkt_hdr.pack(self._endian))
        self._file.write(data)

    def close(self) -> None:
        """Close the output file."""
        if self._file is not None:
            self._file.close()
            self._file = None
