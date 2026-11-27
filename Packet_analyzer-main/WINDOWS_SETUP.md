# Windows Setup Guide (Python)

This guide will help you run and test the Python DPI Engine on Windows with zero external packages.

---

## Step 1: Install Python

1. Download **Python 3.10+** (3.12 or 3.14 recommended) from https://www.python.org/downloads/windows/
2. Run the installer and make sure **"Add python.exe to PATH"** is checked.
3. Verify installation in PowerShell or Command Prompt:

```powershell
python --version
```

---

## Step 2: Open the Project

Open PowerShell, Command Prompt, or VS Code Terminal and navigate to the project directory:

```powershell
cd D:\Packet_analyzer-main\Packet_analyzer-main
```

No `pip install`, Visual Studio, or C++ compiler is needed — only Python's standard library is used.

---

## Step 3: Generate Sample PCAP Data (Optional)

A sample `test_dpi.pcap` is already included. To regenerate it anytime:

```powershell
python generate_test_pcap.py
```

---

## Step 4: Run the DPI Engine

### Basic Packet Inspector
```powershell
python main.py test_dpi.pcap 5
```

### Quick SNI Scanner
```powershell
python main_simple.py test_dpi.pcap
```

### Single-Threaded DPI Engine
```powershell
python main_working.py test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50 --block-domain facebook
```

### Multi-Threaded DPI Engine (v1.0 & v2.0)
```powershell
# Modular engine with rule file & wildcard domain support
python main_dpi.py test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50 --block-domain *.facebook.com --lbs 2 --fps 2

# Multi-threaded engine with thread dispatch breakdown
python dpi_mt.py test_dpi.pcap output.pcap --block-app YouTube --block-app TikTok --block-ip 192.168.1.50 --block-domain facebook
```

---

## Step 5: Run Automated Tests

```powershell
python -m unittest discover -s tests -v
```

---

## Getting Real Wireshark Captures

1. Download Wireshark from https://www.wireshark.org/download.html
2. Capture traffic on your Wi-Fi or Ethernet interface
3. Stop capture and select **File → Save As** → **Wireshark/tcpdump/... - pcap**
4. Save as `my_capture.pcap` in the project folder
5. Run the DPI Engine on it:

```powershell
python main_dpi.py my_capture.pcap filtered.pcap --block-app YouTube
```

---

## Troubleshooting

- **`python` is not recognized**: Re-run the Python installer and check **Add python.exe to PATH**, or disable the Windows Store `python.exe` alias in *Settings → Apps → Advanced app settings → App execution aliases*.
- **Permission denied on `output.pcap`**: Close Wireshark or any tool holding `output.pcap` open, or pass a different output filename.
