"""Unit and integration tests for the Python DPI Engine."""

from __future__ import annotations

import os
import tempfile
import unittest

from dpi_engine import (
    AppType,
    DPIEngine,
    DNSExtractor,
    FiveTuple,
    HTTPHostExtractor,
    PacketParser,
    PcapReader,
    RuleManager,
    SNIExtractor,
    ip_to_string,
    parse_ip,
    sni_to_app_type,
)
from generate_test_pcap import (
    create_dns_query,
    create_http_request,
    create_tls_client_hello,
)


class TestTypesAndSNIMapping(unittest.TestCase):
    def test_ip_round_trip(self) -> None:
        ip_int = parse_ip("192.168.1.100")
        self.assertEqual(ip_to_string(ip_int), "192.168.1.100")

    def test_sni_mapping_no_false_positives(self) -> None:
        self.assertEqual(sni_to_app_type("www.youtube.com"), AppType.YOUTUBE)
        self.assertEqual(sni_to_app_type("www.netflix.com"), AppType.NETFLIX)
        self.assertEqual(sni_to_app_type("www.microsoft.com"), AppType.MICROSOFT)
        self.assertEqual(sni_to_app_type("x.com"), AppType.TWITTER)
        self.assertEqual(sni_to_app_type("api.x.com"), AppType.TWITTER)
        self.assertEqual(sni_to_app_type("t.co"), AppType.TWITTER)
        self.assertEqual(sni_to_app_type("example.com"), AppType.HTTPS)
        self.assertEqual(sni_to_app_type("example.com", default_app=AppType.HTTP), AppType.HTTP)

    def test_five_tuple_reverse_and_hash(self) -> None:
        t = FiveTuple(parse_ip("10.0.0.1"), parse_ip("10.0.0.2"), 12345, 443, 6)
        rev = t.reverse()
        self.assertEqual(rev.src_ip, t.dst_ip)
        self.assertEqual(rev.dst_ip, t.src_ip)
        self.assertEqual(rev.src_port, 443)
        self.assertEqual(rev.dst_port, 12345)
        self.assertEqual(t.deterministic_hash(), t.deterministic_hash())


class TestExtractors(unittest.TestCase):
    def test_tls_sni_extraction(self) -> None:
        payload = create_tls_client_hello("www.youtube.com")
        self.assertTrue(SNIExtractor.is_tls_client_hello(payload))
        self.assertEqual(SNIExtractor.extract(payload), "www.youtube.com")
        exts = SNIExtractor.extract_extensions(payload)
        self.assertTrue(any(ext_type == 0x0000 for ext_type, _ in exts))

    def test_http_host_extraction(self) -> None:
        payload = create_http_request("httpbin.org", "/get")
        self.assertTrue(HTTPHostExtractor.is_http_request(payload))
        self.assertEqual(HTTPHostExtractor.extract(payload), "httpbin.org")

    def test_dns_query_extraction(self) -> None:
        payload = create_dns_query("api.twitter.com")
        self.assertTrue(DNSExtractor.is_dns_query(payload))
        self.assertEqual(DNSExtractor.extract_query(payload), "api.twitter.com")


class TestRuleManager(unittest.TestCase):
    def test_rules_and_persistence(self) -> None:
        rm = RuleManager(quiet=True)
        rm.block_ip("192.168.1.50")
        rm.block_app(AppType.YOUTUBE)
        rm.block_domain("*.facebook.com")
        rm.block_port(23)

        self.assertIsNotNone(rm.should_block(parse_ip("192.168.1.50"), 443, AppType.HTTPS, ""))
        self.assertIsNotNone(rm.should_block(parse_ip("192.168.1.100"), 443, AppType.YOUTUBE, "www.youtube.com"))
        self.assertIsNotNone(rm.should_block(parse_ip("192.168.1.100"), 443, AppType.FACEBOOK, "www.facebook.com"))
        self.assertIsNotNone(rm.should_block(parse_ip("192.168.1.100"), 443, AppType.FACEBOOK, "facebook.com"))
        self.assertIsNotNone(rm.should_block(parse_ip("192.168.1.100"), 23, AppType.UNKNOWN, ""))
        self.assertIsNone(rm.should_block(parse_ip("192.168.1.100"), 443, AppType.GITHUB, "github.com"))

        with tempfile.NamedTemporaryFile(delete=False, suffix=".rules") as tmp:
            rules_path = tmp.name
        try:
            self.assertTrue(rm.save_rules(rules_path))
            rm2 = RuleManager(quiet=True)
            self.assertTrue(rm2.load_rules(rules_path))
            self.assertTrue(rm2.is_ip_blocked(parse_ip("192.168.1.50")))
            self.assertTrue(rm2.is_app_blocked(AppType.YOUTUBE))
            self.assertTrue(rm2.is_domain_blocked("m.facebook.com"))
            self.assertTrue(rm2.is_port_blocked(23))
        finally:
            if os.path.exists(rules_path):
                os.remove(rules_path)


class TestEndToEndPCAP(unittest.TestCase):
    def test_dpi_engine_filters_test_pcap(self) -> None:
        pcap_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "test_dpi.pcap")
        if not os.path.exists(pcap_path):
            self.skipTest("test_dpi.pcap not found")

        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
            out_path = tmp.name

        try:
            cfg = DPIEngine.Config(num_load_balancers=2, fps_per_lb=2)
            engine = DPIEngine(cfg)
            self.assertTrue(engine.initialize())
            engine.block_ip("192.168.1.50")
            engine.block_app("YouTube")
            engine.block_domain("*.facebook.com")
            self.assertTrue(engine.process_file(pcap_path, out_path))

            snap = engine.get_stats().snapshot()
            self.assertEqual(snap["total_packets"], 77)
            self.assertEqual(snap["dropped_packets"], 8)
            self.assertEqual(snap["forwarded_packets"], 69)

            reader = PcapReader()
            self.assertTrue(reader.open(out_path, quiet=True))
            out_packets = list(reader)
            reader.close()
            self.assertEqual(len(out_packets), 69)
            self.assertIsNotNone(PacketParser.parse(out_packets[0]))
        finally:
            if os.path.exists(out_path):
                os.remove(out_path)


if __name__ == "__main__":
    unittest.main()
