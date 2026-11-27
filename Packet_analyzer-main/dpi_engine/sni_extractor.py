"""Application-layer extractors for TLS SNI, QUIC, HTTP Host, and DNS queries."""

from __future__ import annotations

import struct
from typing import Optional


class SNIExtractor:
    """Parses TLS Client Hello payloads to extract Server Name Indication (SNI)."""

    CONTENT_TYPE_HANDSHAKE = 0x16
    HANDSHAKE_CLIENT_HELLO = 0x01
    EXTENSION_SNI = 0x0000
    SNI_TYPE_HOSTNAME = 0x00

    @staticmethod
    def _read_uint16_be(data: bytes, offset: int) -> int:
        return struct.unpack_from("!H", data, offset)[0]

    @classmethod
    def is_tls_client_hello(cls, payload: bytes) -> bool:
        """Return True if payload starts with a TLS Handshake Client Hello record."""
        length = len(payload)
        if length < 9:
            return False

        if payload[0] != cls.CONTENT_TYPE_HANDSHAKE:
            return False

        version = cls._read_uint16_be(payload, 1)
        if version < 0x0300 or version > 0x0304:
            return False

        record_length = cls._read_uint16_be(payload, 3)
        if record_length > length - 5:
            return False

        if payload[5] != cls.HANDSHAKE_CLIENT_HELLO:
            return False

        return True

    @classmethod
    def _locate_extensions_bounds(cls, payload: bytes) -> Optional[tuple[int, int]]:
        """Locate (start, end) byte offsets of the Client Hello extensions block."""
        if not cls.is_tls_client_hello(payload):
            return None

        length = len(payload)
        # Skip TLS record header (5) + handshake header (4) + client version (2) + random (32)
        offset = 5 + 4 + 2 + 32

        if offset >= length:
            return None
        session_id_length = payload[offset]
        offset += 1 + session_id_length

        if offset + 2 > length:
            return None
        cipher_suites_length = cls._read_uint16_be(payload, offset)
        offset += 2 + cipher_suites_length

        if offset >= length:
            return None
        compression_methods_length = payload[offset]
        offset += 1 + compression_methods_length

        if offset + 2 > length:
            return None
        extensions_length = cls._read_uint16_be(payload, offset)
        offset += 2

        extensions_end = min(offset + extensions_length, length)
        return offset, extensions_end

    @classmethod
    def extract(cls, payload: bytes) -> Optional[str]:
        """Extract hostname from TLS Client Hello SNI extension, or return None."""
        bounds = cls._locate_extensions_bounds(payload)
        if bounds is None:
            return None

        offset, extensions_end = bounds
        while offset + 4 <= extensions_end:
            ext_type = cls._read_uint16_be(payload, offset)
            ext_len = cls._read_uint16_be(payload, offset + 2)
            offset += 4

            if offset + ext_len > extensions_end:
                break

            if ext_type == cls.EXTENSION_SNI:
                if ext_len < 5:
                    break
                sni_list_length = cls._read_uint16_be(payload, offset)
                if sni_list_length < 3:
                    break
                sni_type = payload[offset + 2]
                sni_length = cls._read_uint16_be(payload, offset + 3)
                if sni_type != cls.SNI_TYPE_HOSTNAME or sni_length > ext_len - 5:
                    break
                return payload[offset + 5 : offset + 5 + sni_length].decode(
                    "ascii", errors="replace"
                )

            offset += ext_len

        return None

    @classmethod
    def extract_extensions(cls, payload: bytes) -> list[tuple[int, bytes]]:
        """Extract all TLS extensions as (extension_type, raw_data) tuples."""
        bounds = cls._locate_extensions_bounds(payload)
        if bounds is None:
            return []

        offset, extensions_end = bounds
        extensions: list[tuple[int, bytes]] = []
        while offset + 4 <= extensions_end:
            ext_type = cls._read_uint16_be(payload, offset)
            ext_len = cls._read_uint16_be(payload, offset + 2)
            offset += 4
            if offset + ext_len > extensions_end:
                break
            extensions.append((ext_type, payload[offset : offset + ext_len]))
            offset += ext_len
        return extensions


class QUICSNIExtractor:
    """Simplified SNI extractor for QUIC Initial packets."""

    @staticmethod
    def is_quic_initial(payload: bytes) -> bool:
        if len(payload) < 5:
            return False
        return (payload[0] & 0x80) != 0

    @classmethod
    def extract(cls, payload: bytes) -> Optional[str]:
        if not cls.is_quic_initial(payload):
            return None
        length = len(payload)
        for i in range(5, max(5, length - 50)):
            if payload[i] == SNIExtractor.HANDSHAKE_CLIENT_HELLO:
                result = SNIExtractor.extract(payload[i - 5 :])
                if result:
                    return result
        return None


class HTTPHostExtractor:
    """Extracts the Host header from unencrypted HTTP requests."""

    HTTP_METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI")

    @classmethod
    def is_http_request(cls, payload: bytes) -> bool:
        if len(payload) < 4:
            return False
        prefix = payload[:4]
        return any(prefix == method for method in cls.HTTP_METHODS)

    @classmethod
    def extract(cls, payload: bytes) -> Optional[str]:
        if not cls.is_http_request(payload):
            return None

        text = payload.decode("latin-1", errors="ignore")
        for line in text.split("\n"):
            line_clean = line.rstrip("\r")
            if line_clean.lower().startswith("host:"):
                host = line_clean[5:].strip()
                if not host:
                    return None
                if ":" in host:
                    host = host.split(":", 1)[0]
                return host or None
        return None


class DNSExtractor:
    """Extracts queried domain names from DNS request payloads."""

    @staticmethod
    def is_dns_query(payload: bytes) -> bool:
        if len(payload) < 12:
            return False
        flags = payload[2]
        if flags & 0x80:
            return False
        qdcount = struct.unpack_from("!H", payload, 4)[0]
        return qdcount > 0

    @classmethod
    def extract_query(cls, payload: bytes) -> Optional[str]:
        if not cls.is_dns_query(payload):
            return None

        offset = 12
        length = len(payload)
        labels: list[str] = []

        while offset < length:
            label_len = payload[offset]
            if label_len == 0 or label_len > 63:
                break
            offset += 1
            if offset + label_len > length:
                break
            labels.append(payload[offset : offset + label_len].decode("ascii", errors="replace"))
            offset += label_len

        return ".".join(labels) if labels else None
