#!/usr/bin/env python3
"""Modular multi-threaded DPI Engine CLI (equivalent of src/main_dpi.cpp)."""

from __future__ import annotations

import argparse
import sys

from dpi_engine import DPIEngine


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DPI Engine v1.0 (Python) - Multi-threaded Deep Packet Inspection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Supported Apps for Blocking:\n"
            "  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,\n"
            "  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub\n\n"
            "Examples:\n"
            "  python main_dpi.py test_dpi.pcap output.pcap\n"
            "  python main_dpi.py test_dpi.pcap output.pcap --block-app YouTube\n"
            "  python main_dpi.py test_dpi.pcap output.pcap --block-ip 192.168.1.50 --block-domain *.tiktok.com\n"
            "  python main_dpi.py test_dpi.pcap output.pcap --rules blocking_rules.txt"
        ),
    )
    parser.add_argument("input_pcap", help="Input PCAP file (captured user traffic)")
    parser.add_argument("output_pcap", help="Output PCAP file (filtered traffic)")
    parser.add_argument("--block-ip", action="append", default=[], help="Block packets from source IP")
    parser.add_argument("--block-app", action="append", default=[], help="Block application (e.g., YouTube, Facebook)")
    parser.add_argument("--block-domain", action="append", default=[], help="Block domain (supports wildcards: *.facebook.com)")
    parser.add_argument("--block-port", action="append", type=int, default=[], help="Block destination port")
    parser.add_argument("--rules", default="", help="Load blocking rules from file")
    parser.add_argument("--lbs", type=int, default=2, help="Number of load balancer threads (default: 2)")
    parser.add_argument("--fps", type=int, default=2, help="FP threads per LB (default: 2)")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose output")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    config = DPIEngine.Config(
        num_load_balancers=max(1, args.lbs),
        fps_per_lb=max(1, args.fps),
        rules_file=args.rules,
        verbose=args.verbose,
    )

    engine = DPIEngine(config)
    if not engine.initialize():
        print("Failed to initialize DPI engine", file=sys.stderr)
        return 1

    for ip in args.block_ip:
        engine.block_ip(ip)
    for app in args.block_app:
        engine.block_app(app)
    for domain in args.block_domain:
        engine.block_domain(domain)
    for port in args.block_port:
        engine.block_port(port)

    if not engine.process_file(args.input_pcap, args.output_pcap):
        print("Failed to process file", file=sys.stderr)
        return 1

    print("\nProcessing complete!")
    print(f"Output written to: {args.output_pcap}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
