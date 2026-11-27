# DPI Engine - Deep Packet Inspection System (Python)

This document explains **everything** about this project — from basic networking concepts to the complete Python code architecture. After reading this, you should understand exactly how packets flow through the system and how to run, test, and extend it.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Multi-threaded Version)](#6-the-journey-of-a-packet-multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Setup and Running](#10-setup-and-running)
11. [Understanding the Output](#11-understanding-the-output)
12. [Extending the Project](#12-extending-the-project)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP and port), DPI looks *inside* the packet payload.

### Real-World Uses:
- **ISPs**: Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises**: Block social media or risky domains on office networks
- **Parental Controls**: Block inappropriate websites
- **Security**: Detect malware or intrusion attempts

### What Our DPI Engine Does:
```
User Traffic (PCAP) → [DPI Engine (Python)] → Filtered Traffic (PCAP)
                              ↓
                       - Identifies apps (YouTube, Facebook, Netflix, etc.)
                       - Blocks by IP, App, Domain (wildcards supported), or Port
                       - Generates per-thread & application reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple layers:

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS, QUIC         │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** — headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IPv4 Header (20+ bytes)                                      │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP / UDP Header (20+ / 8 bytes)                         │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI, HTTP Host, DNS Query│ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | `192.168.1.100` | Who is sending |
| Destination IP | `142.250.185.110` | Where it's going |
| Source Port | `58867` | Sender's ephemeral port |
| Destination Port | `443` | Service being accessed (`443` = HTTPS) |
| Protocol | `TCP (6)` | `TCP (6)` or `UDP (17)` |

**Why is this important?**
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we block all subsequent packets of that flow
- This is how we track stateful conversations across threads

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a TLS **Client Hello** message
2. This message includes the domain name in **plaintext** (before encryption starts)
3. The server uses this to know which TLS certificate to present

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension (0x0000):
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI**: Even though HTTPS traffic is encrypted, the destination domain is visible in the initial TLS Client Hello packet!

---

## 3. Project Overview

### What This Project Does

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ Wireshark   │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │ (Python)    │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse     │     │ (filtered)  │
└─────────────┘     │ - Classify  │     └─────────────┘
                    │ - Block     │
                    │ - Report    │
                    └─────────────┘
```

### Available CLI Tools

| Script | Mode | Use Case |
|--------|------|----------|
| `main.py` | Packet Dumper | Inspect Ethernet, IPv4, TCP/UDP headers & payload hex preview |
| `main_simple.py` | Simple SNI Scanner | Quickly list packets and extracted TLS SNIs |
| `main_working.py` | Single-threaded DPI | Learning, small captures, straightforward flow filtering |
| `main_dpi.py` | Modular Multi-threaded DPI v1.0 | Full `DPIEngine` with `--rules` file support, wildcards, port blocking |
| `dpi_mt.py` | Multi-threaded DPI v2.0 | High-throughput LB/FP pipeline with per-thread dispatch statistics |

**Zero external dependencies:** The entire codebase uses only the Python 3.10+ standard library (`struct`, `threading`, `dataclasses`, `argparse`, `collections`, `enum`, `fnmatch`).

---

## 4. File Structure

```
Packet_analyzer-main/
├── dpi_engine/                 # Core Python DPI package
│   ├── __init__.py             # Public package exports
│   ├── types.py                # FiveTuple, AppType, Connection, PacketJob, DPIStats, SNI mapping
│   ├── pcap_reader.py          # PcapReader & PcapWriter (supports little/big-endian & ns PCAPs)
│   ├── packet_parser.py        # Ethernet, IPv4, TCP, UDP protocol parser
│   ├── sni_extractor.py        # TLS SNI, QUIC SNI, HTTP Host, DNS query extractors
│   ├── rule_manager.py         # Thread-safe IP, App, Domain (wildcards), Port rules + save/load
│   ├── connection_tracker.py   # Per-FastPath flow table & GlobalConnectionTable
│   ├── thread_safe_queue.py    # Bounded producer-consumer queue with clean shutdown
│   ├── load_balancer.py        # LoadBalancer threads & LBManager (consistent 5-tuple hashing)
│   ├── fast_path.py            # FastPathProcessor threads & FPManager
│   └── engine.py               # DPIEngine orchestrator (Reader → LB → FP → Output Writer)
│
├── main.py                     # Packet Analyzer v1.0 (detailed header/payload dumper)
├── main_simple.py              # Simple TLS SNI scanner
├── main_working.py             # Single-threaded DPI engine & PCAP filter
├── main_dpi.py                 # Modular multi-threaded DPI engine v1.0 CLI
├── dpi_mt.py                   # Multi-threaded DPI engine v2.0 CLI
├── generate_test_pcap.py       # Synthetic PCAP generator (TLS, HTTP, DNS, blocked IP)
├── tests/
│   └── test_dpi.py             # Unit & end-to-end integration tests
├── requirements.txt            # Dependency note (stdlib only)
├── test_dpi.pcap               # Sample capture with 77 packets across 16+ apps
├── output.pcap                 # Sample filtered output capture
├── WINDOWS_SETUP.md            # Windows setup & usage guide
└── README.md                   # This file!
```

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `main_working.py`:

### Step 1: Read PCAP File

```python
from dpi_engine import PcapReader

reader = PcapReader()
reader.open("test_dpi.pcap")
```

**What happens:**
1. Opens the `.pcap` file in binary mode (`"rb"`)
2. Reads the 24-byte global header (magic number, version, snaplen, link type)
3. Automatically detects endianness (`0xa1b2c3d4` vs `0xd4c3b2a1`)

**PCAP File Format:**
```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, captured length, original length
│ Packet Data (variable)     │  ← Actual raw Ethernet frame bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
└────────────────────────────┘
```

### Step 2: Read Each Packet

```python
for raw in reader:
    # raw.data contains the packet bytes
    # raw.header contains ts_sec, ts_usec, incl_len, orig_len
```

### Step 3: Parse Protocol Headers

```python
from dpi_engine import PacketParser

parsed = PacketParser.parse(raw)
```

**What happens (in `dpi_engine/packet_parser.py`):**
- `[0..13]` Ethernet Header → `src_mac`, `dest_mac`, `ether_type` (`0x0800` = IPv4)
- `[14..33]` IPv4 Header → `src_ip`, `dest_ip`, `protocol` (`6` = TCP, `17` = UDP), `ttl`
- `[34..53]` TCP Header (or `[34..41]` UDP Header) → `src_port`, `dest_port`, `tcp_flags`, `seq_number`, `ack_number`
- `[54+]` Payload → `parsed.payload_data`

### Step 4: Create Five-Tuple and Look Up Flow

```python
from dpi_engine import FiveTuple

five_tuple = FiveTuple(
    src_ip=parsed.src_ip_int,
    dst_ip=parsed.dest_ip_int,
    src_port=parsed.src_port,
    dst_port=parsed.dest_port,
    protocol=parsed.protocol,
)
flow = flows.get(five_tuple)
```

All packets sharing the same 5-tuple share the same `Flow` record in the `flows` dictionary.

### Step 5: Extract SNI / Host / DNS (Deep Packet Inspection)

```python
from dpi_engine import SNIExtractor, sni_to_app_type

if parsed.has_tcp and parsed.dest_port == 443 and parsed.payload_length > 5:
    sni = SNIExtractor.extract(parsed.payload_data)
    if sni:
        flow.sni = sni                    # e.g., "www.youtube.com"
        flow.app_type = sni_to_app_type(sni)  # AppType.YOUTUBE
```

### Step 6: Check Blocking Rules

```python
reason = rules.should_block(
    five_tuple.src_ip, five_tuple.dst_port, flow.app_type, flow.sni
)
if reason is not None:
    flow.blocked = True
```

### Step 7: Forward or Drop

```python
if flow.blocked:
    dropped += 1
else:
    forwarded += 1
    writer.write_packet(raw.data, raw.header.ts_sec, raw.header.ts_usec)
```

### Step 8: Generate Report

After processing all packets, `main_working.py` prints total/forwarded/dropped counts, an ASCII bar-chart breakdown by application, and all detected domains/SNIs.

---

## 6. The Journey of a Packet (Multi-threaded Version)

Both `main_dpi.py` (`dpi_engine/engine.py`) and `dpi_mt.py` implement a multi-stage producer-consumer pipeline using Python's `threading` and `ThreadSafeQueue`:

### Architecture Overview

```
                    ┌─────────────────┐
                    │  Reader Thread  │
                    │  (reads PCAP)   │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              │    deterministic_hash % 2   │
              ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │  LB0 Thread     │           │  LB1 Thread     │
    │  (Load Balancer)│           │  (Load Balancer)│
    └────────┬────────┘           └────────┬────────┘
             │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      │mixed_hash%2 │               │mixed_hash%2 │
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(Fast Path)│ │(Fast Path)│   │(Fast Path)│ │(Fast Path)│
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      │            │              │            │
      └────────────┴──────────────┴────────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │   Output Queue        │
              └───────────┬───────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │  Output Writer Thread │
              │  (writes to PCAP)     │
              └───────────────────────┘
```

### Why This Design?

1. **Load Balancers (LBs):** Distribute packet jobs across FastPath pools
2. **Fast Paths (FPs):** Each FP owns its own `ConnectionTracker` (no lock contention on flow tables!) and performs DPI + rule matching
3. **Consistent Hashing:** `FiveTuple.deterministic_hash()` guarantees every packet of a given 5-tuple always routes to the exact same LB and exact same FP thread
4. **Clean Draining Shutdown:** Queues drain all remaining in-flight packets before worker threads exit (`LB → FP → Output Writer`), ensuring zero packet loss

---

## 7. Deep Dive: Each Component

### `dpi_engine/pcap_reader.py`
- `PcapGlobalHeader`, `PcapPacketHeader`, `RawPacket`
- `PcapReader`: Validates PCAP magic numbers (`0xa1b2c3d4`, `0xd4c3b2a1`, nanosecond variants), auto-selects little-endian (`<`) or big-endian (`>`), and yields `RawPacket` objects via iteration
- `PcapWriter`: Writes a valid 24-byte global header and 16-byte packet headers + raw frame bytes

### `dpi_engine/packet_parser.py`
- `PacketParser.parse(raw)` decodes:
  - Ethernet (14 bytes: MACs, EtherType)
  - IPv4 (20+ bytes using `IHL * 4`: version, TTL, protocol, source/dest IP)
  - TCP (20+ bytes using `data_offset * 4`: ports, seq/ack numbers, flags)
  - UDP (8 bytes: ports)
  - Payload offset, length, and slice

### `dpi_engine/sni_extractor.py`
- `SNIExtractor`: Parses TLS Handshake (`0x16`) → Client Hello (`0x01`) → Extensions → SNI (`0x0000`) to extract hostname; also provides `extract_extensions()`
- `HTTPHostExtractor`: Parses HTTP requests (`GET`, `POST`, `PUT`, `HEAD`, `DELETE`, `PATCH`, `OPTIONS`) and extracts the `Host:` header (stripping optional `:port`)
- `DNSExtractor`: Extracts queried domain labels from DNS requests (`QR == 0`, `QDCOUNT > 0`)
- `QUICSNIExtractor`: Scans QUIC Initial long-header packets for embedded Client Hello SNI

### `dpi_engine/types.py`
- `FiveTuple`: Frozen hashable dataclass with `reverse()` and `deterministic_hash()`
- `AppType`: `UNKNOWN`, `HTTP`, `HTTPS`, `DNS`, `TLS`, `QUIC`, `GOOGLE`, `FACEBOOK`, `YOUTUBE`, `TWITTER`, `INSTAGRAM`, `NETFLIX`, `AMAZON`, `MICROSOFT`, `APPLE`, `WHATSAPP`, `TELEGRAM`, `TIKTOK`, `SPOTIFY`, `ZOOM`, `DISCORD`, `GITHUB`, `CLOUDFLARE`
- `sni_to_app_type()`: Maps domains/SNIs to `AppType` with domain-boundary matching for short domains (`x.com`, `t.co`, `fb.com`, `wa.me`, `t.me`, etc.) so domains like `www.netflix.com` or `www.microsoft.com` are never misclassified

### `dpi_engine/rule_manager.py`
- Thread-safe (`threading.RLock`) management of:
  - Source IP rules (`block_ip`, `unblock_ip`)
  - Application rules (`block_app`, `unblock_app`)
  - Domain rules (`block_domain` — supports exact domains, subdomains, keywords, and wildcards like `*.facebook.com`)
  - Destination port rules (`block_port`, `unblock_port`)
  - Persistent rule files (`save_rules`, `load_rules`)

### `dpi_engine/thread_safe_queue.py`
- Bounded `ThreadSafeQueue[T]` built on `collections.deque` + `threading.Condition` (`_not_empty`, `_not_full`) with graceful `shutdown()` and full queue draining

---

## 8. How SNI Extraction Works

```
Byte 0:      Content Type = 0x16 (Handshake)
Bytes 1-2:   TLS Version (0x0300 .. 0x0304)
Bytes 3-4:   Record Length
Byte 5:      Handshake Type = 0x01 (Client Hello)
Bytes 6-8:   Handshake Length
Bytes 9-10:  Client Version
Bytes 11-42: Random (32 bytes)
Byte 43:     Session ID Length (N) → skip 1 + N bytes
Next 2:      Cipher Suites Length (C) → skip 2 + C bytes
Next 1:      Compression Methods Length (M) → skip 1 + M bytes
Next 2:      Extensions Length (E)
Loop over extensions:
  - Extension Type (2 bytes)
  - Extension Length (2 bytes)
  - If Type == 0x0000 (SNI):
      - SNI List Length (2 bytes)
      - SNI Type = 0x00 (hostname, 1 byte)
      - SNI Length (2 bytes)
      - SNI Hostname (UTF-8/ASCII bytes) ← Extracted!
```

---

## 9. How Blocking Works

### Rule Evaluation Order

```
Packet arrives
      │
      ▼
┌─────────────────────────────────┐
│ Is source IP blocked?           │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Is destination port blocked?    │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Is detected AppType blocked?    │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Does SNI/Host match domain rule?│──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
            FORWARD
```

Once a flow is marked `BLOCKED`, all subsequent packets on that 5-tuple are immediately dropped without re-inspecting payloads.

---

## 10. Setup and Running

### Prerequisites

- **Python 3.10+** (tested on Python 3.14)
- No compilation, no C++ compiler, and no third-party `pip` packages required!

### Creating Test Data

```bash
python generate_test_pcap.py
# Creates test_dpi.pcap with 77 sample packets (TLS, HTTP, DNS, blocked IP)
```

### Running the Tools

**1. Packet Inspector (`main.py`)**
```bash
python main.py test_dpi.pcap 5
```

**2. Quick SNI Scanner (`main_simple.py`)**
```bash
python main_simple.py test_dpi.pcap
```

**3. Single-threaded DPI Engine (`main_working.py`)**
```bash
python main_working.py test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50 --block-domain facebook
```

**4. Modular Multi-threaded DPI Engine v1.0 (`main_dpi.py`)**
```bash
python main_dpi.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-ip 192.168.1.50 \
    --block-domain *.facebook.com \
    --lbs 2 --fps 2
```

You can also load rules from a file:
```bash
python main_dpi.py test_dpi.pcap output.pcap --rules blocking_rules.txt
```

**5. Multi-threaded DPI Engine v2.0 (`dpi_mt.py`)**
```bash
python dpi_mt.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook \
    --lbs 2 --fps 2
```

### Running the Test Suite

```bash
python -m unittest discover -s tests -v
```

---

## 11. Understanding the Output

### Sample Output (`dpi_mt.py`)

```
╔══════════════════════════════════════════════════════════════╗
║              DPI ENGINE v2.0 (Multi-threaded Python)         ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4        ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked IP: 192.168.1.50
[Rules] Blocked app: YouTube
[Rules] Blocked app: TikTok
[Rules] Blocked domain: facebook
Opened PCAP file: test_dpi.pcap
  Version: 2.4
  Snaplen: 65535 bytes
  Link type: 1 (Ethernet)
[Reader] Processing packets...
[Reader] Done reading 77 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                       ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                             ║
║ Total Bytes:                5738                             ║
║ TCP Packets:                  73                             ║
║ UDP Packets:                   4                             ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    69                             ║
║ Dropped:                       8                             ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                            ║
║   LB0 dispatched:             40                             ║
║   LB1 dispatched:             37                             ║
║   FP0 processed:              29                             ║
║   FP1 processed:              11                             ║
║   FP2 processed:              16                             ║
║   FP3 processed:              21                             ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                      ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                37  48.1% #########                     ║
║ Unknown              16  20.8% ####                          ║
║ HTTP                  4   5.2% #                             ║
║ DNS                   4   5.2% #                             ║
║ Google                1   1.3%                               ║
║ YouTube               1   1.3%                               ║
║ Facebook              1   1.3%                               ║
║ Netflix               1   1.3%                               ║
║ Microsoft             1   1.3%                               ║
║ ...                                                          ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - discord.com -> Discord
  - example.com -> HTTP
  - github.com -> GitHub
  - httpbin.org -> HTTP
  - open.spotify.com -> Spotify
  - twitter.com -> Twitter/X
  - web.telegram.org -> Telegram
  - www.amazon.com -> Amazon
  - www.apple.com -> Apple
  - www.cloudflare.com -> Cloudflare
  - www.facebook.com -> Facebook
  - www.google.com -> Google
  - www.instagram.com -> Instagram
  - www.microsoft.com -> Microsoft
  - www.netflix.com -> Netflix
  - www.tiktok.com -> TikTok
  - www.youtube.com -> YouTube
  - zoom.us -> Zoom
```

### What Each Section Means

| Section | Meaning |
|---------|---------|
| Configuration | Number of Load Balancer and FastPath threads |
| Rules | Active IP, App, Domain, and Port blocking rules |
| Total Packets / Bytes | Packets read from the input `.pcap` file |
| Forwarded | Packets written to the filtered output `.pcap` |
| Dropped | Packets blocked (excluded from output `.pcap`) |
| Thread Statistics | Packet distribution across LB and FP worker threads |
| Application Breakdown | Traffic classification distribution across flows/packets |
| Detected Domains/SNIs | Hostnames extracted from TLS Client Hello / HTTP / DNS |

---

## 12. Extending the Project

1. **Add More App Signatures** in `dpi_engine/types.py`:
   - Add a new `AppType` enum member, display name in `_APP_TYPE_NAMES`, and pattern tuple in `_SNI_PATTERNS`
2. **Add Bandwidth Throttling**:
   - Extend `PacketAction` (e.g., `THROTTLE`) and apply rate-limiting inside `FastPathProcessor`
3. **Add IPv6 Support**:
   - Extend `PacketParser._parse_ipv6()` when `ether_type == EtherType.IPv6` (`0x86DD`)
4. **Live Packet Capture**:
   - Integrate `scapy` or `pyshark` as an input source feeding `PacketJob` objects into `LBManager`

Happy inspecting! 🚀
