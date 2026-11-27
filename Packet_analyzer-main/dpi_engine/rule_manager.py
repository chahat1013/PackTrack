"""Thread-safe blocking rule manager for IP, application, domain, and port rules."""

from __future__ import annotations

import fnmatch
import threading
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from .types import AppType, app_type_to_string, ip_to_string, parse_ip, string_to_app_type


class BlockReasonType(Enum):
    IP = "IP"
    APP = "APP"
    DOMAIN = "DOMAIN"
    PORT = "PORT"


@dataclass(slots=True)
class BlockReason:
    """Reason why a packet or connection was blocked."""

    type: BlockReasonType
    detail: str


@dataclass(slots=True)
class RuleStats:
    """Counts of active blocking rules."""

    blocked_ips: int
    blocked_apps: int
    blocked_domains: int
    blocked_ports: int


class RuleManager:
    """Manages thread-safe blocking rules across IPs, apps, domains, and ports."""

    def __init__(self, quiet: bool = False) -> None:
        self._quiet = quiet
        self._ip_lock = threading.RLock()
        self._blocked_ips: set[int] = set()

        self._app_lock = threading.RLock()
        self._blocked_apps: set[AppType] = set()

        self._domain_lock = threading.RLock()
        self._blocked_domains: set[str] = set()
        self._domain_patterns: list[str] = []

        self._port_lock = threading.RLock()
        self._blocked_ports: set[int] = set()

    def _log(self, msg: str) -> None:
        if not self._quiet:
            print(msg)

    # ========== IP Blocking ==========

    def block_ip(self, ip: int | str) -> None:
        ip_int = parse_ip(ip) if isinstance(ip, str) else ip
        with self._ip_lock:
            self._blocked_ips.add(ip_int)
        self._log(f"[RuleManager] Blocked IP: {ip_to_string(ip_int)}")

    def unblock_ip(self, ip: int | str) -> None:
        ip_int = parse_ip(ip) if isinstance(ip, str) else ip
        with self._ip_lock:
            self._blocked_ips.discard(ip_int)
        self._log(f"[RuleManager] Unblocked IP: {ip_to_string(ip_int)}")

    def is_ip_blocked(self, ip: int) -> bool:
        with self._ip_lock:
            return ip in self._blocked_ips

    def get_blocked_ips(self) -> list[str]:
        with self._ip_lock:
            return [ip_to_string(ip) for ip in self._blocked_ips]

    # ========== Application Blocking ==========

    def block_app(self, app: AppType) -> None:
        with self._app_lock:
            self._blocked_apps.add(app)
        self._log(f"[RuleManager] Blocked app: {app_type_to_string(app)}")

    def unblock_app(self, app: AppType) -> None:
        with self._app_lock:
            self._blocked_apps.discard(app)
        self._log(f"[RuleManager] Unblocked app: {app_type_to_string(app)}")

    def is_app_blocked(self, app: AppType) -> bool:
        with self._app_lock:
            return app in self._blocked_apps

    def get_blocked_apps(self) -> list[AppType]:
        with self._app_lock:
            return list(self._blocked_apps)

    # ========== Domain Blocking ==========

    def block_domain(self, domain: str) -> None:
        normalized = domain.strip().lower()
        if not normalized:
            return
        with self._domain_lock:
            if "*" in normalized:
                if normalized not in self._domain_patterns:
                    self._domain_patterns.append(normalized)
            else:
                self._blocked_domains.add(normalized)
        self._log(f"[RuleManager] Blocked domain: {domain}")

    def unblock_domain(self, domain: str) -> None:
        normalized = domain.strip().lower()
        with self._domain_lock:
            if "*" in normalized:
                if normalized in self._domain_patterns:
                    self._domain_patterns.remove(normalized)
            else:
                self._blocked_domains.discard(normalized)
        self._log(f"[RuleManager] Unblocked domain: {domain}")

    @staticmethod
    def _domain_matches_pattern(domain: str, pattern: str) -> bool:
        if pattern.startswith("*."):
            bare = pattern[2:]
            suffix = pattern[1:]
            if domain == bare or domain.endswith(suffix):
                return True
        return fnmatch.fnmatch(domain, pattern)

    def is_domain_blocked(self, domain: str) -> bool:
        if not domain:
            return False
        lower_domain = domain.lower()
        with self._domain_lock:
            if lower_domain in self._blocked_domains:
                return True
            for blocked in self._blocked_domains:
                if "." not in blocked:
                    if blocked in lower_domain:
                        return True
                elif lower_domain.endswith("." + blocked):
                    return True
            for pattern in self._domain_patterns:
                if self._domain_matches_pattern(lower_domain, pattern):
                    return True
        return False

    def get_blocked_domains(self) -> list[str]:
        with self._domain_lock:
            return list(self._blocked_domains) + list(self._domain_patterns)

    # ========== Port Blocking ==========

    def block_port(self, port: int) -> None:
        with self._port_lock:
            self._blocked_ports.add(port)
        self._log(f"[RuleManager] Blocked port: {port}")

    def unblock_port(self, port: int) -> None:
        with self._port_lock:
            self._blocked_ports.discard(port)

    def is_port_blocked(self, port: int) -> bool:
        with self._port_lock:
            return port in self._blocked_ports

    # ========== Combined Check ==========

    def should_block(
        self,
        src_ip: int,
        dst_port: int,
        app: AppType,
        domain: str,
    ) -> Optional[BlockReason]:
        """Evaluate IP, port, app, and domain rules; return BlockReason or None."""
        if self.is_ip_blocked(src_ip):
            return BlockReason(BlockReasonType.IP, ip_to_string(src_ip))

        if self.is_port_blocked(dst_port):
            return BlockReason(BlockReasonType.PORT, str(dst_port))

        if self.is_app_blocked(app):
            return BlockReason(BlockReasonType.APP, app_type_to_string(app))

        if domain and self.is_domain_blocked(domain):
            return BlockReason(BlockReasonType.DOMAIN, domain)

        return None

    # ========== Persistence ==========

    def save_rules(self, filename: str) -> bool:
        """Persist current blocking rules to an INI-like text file."""
        try:
            with open(filename, "w", encoding="utf-8") as f:
                f.write("[BLOCKED_IPS]\n")
                for ip in self.get_blocked_ips():
                    f.write(f"{ip}\n")

                f.write("\n[BLOCKED_APPS]\n")
                for app in self.get_blocked_apps():
                    f.write(f"{app_type_to_string(app)}\n")

                f.write("\n[BLOCKED_DOMAINS]\n")
                for domain in self.get_blocked_domains():
                    f.write(f"{domain}\n")

                f.write("\n[BLOCKED_PORTS]\n")
                with self._port_lock:
                    for port in sorted(self._blocked_ports):
                        f.write(f"{port}\n")
        except OSError:
            return False

        self._log(f"[RuleManager] Rules saved to: {filename}")
        return True

    def load_rules(self, filename: str) -> bool:
        """Load blocking rules from a saved rule file."""
        try:
            with open(filename, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except OSError:
            return False

        current_section = ""
        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                current_section = line
                continue

            if current_section == "[BLOCKED_IPS]":
                self.block_ip(line)
            elif current_section == "[BLOCKED_APPS]":
                app = string_to_app_type(line)
                if app is not None:
                    self.block_app(app)
            elif current_section == "[BLOCKED_DOMAINS]":
                self.block_domain(line)
            elif current_section == "[BLOCKED_PORTS]":
                self.block_port(int(line))

        self._log(f"[RuleManager] Rules loaded from: {filename}")
        return True

    def clear_all(self) -> None:
        with self._ip_lock:
            self._blocked_ips.clear()
        with self._app_lock:
            self._blocked_apps.clear()
        with self._domain_lock:
            self._blocked_domains.clear()
            self._domain_patterns.clear()
        with self._port_lock:
            self._blocked_ports.clear()
        self._log("[RuleManager] All rules cleared")

    def get_stats(self) -> RuleStats:
        with self._ip_lock:
            ips = len(self._blocked_ips)
        with self._app_lock:
            apps = len(self._blocked_apps)
        with self._domain_lock:
            domains = len(self._blocked_domains) + len(self._domain_patterns)
        with self._port_lock:
            ports = len(self._blocked_ports)
        return RuleStats(
            blocked_ips=ips,
            blocked_apps=apps,
            blocked_domains=domains,
            blocked_ports=ports,
        )
