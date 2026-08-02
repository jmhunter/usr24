# USR TCP232-T24 UDP Configuration Utility

---

## Overview

`usr24.py` is a Python 3 utility and protocol specification implementation for discovering, reading, configuring, and cloning **USR TCP232-T24** serial-to-Ethernet modules over UDP (port 1500).

It provides both a **full-screen interactive curses TUI** for graphical network administration and a **scriptable command-line interface (CLI)** supporting JSON data pipelines, batch operations, and raw packet frame inspection.

![USR TCP232-T24 TUI Interface](screenshot.png)

> [!Note]
> **Disclaimer**: This utility was written (with liberal use of AI) to help me use the USR TCP232-T24 modules I had from my Linux desktop rather than needing to break out a Windows machine.
> It works for me, but I'm not making any claims that it will behave correctly or work for your particular modules or on your machine. If you do have issues, of course feel free to submit a pull request with any fixes you might make!

---

## Architecture & Package Layout

The project is structured as a modular Python package (`usr_t24`) with clean separation of data models, binary protocol codecs, socket network transport, TUI components, and CLI parsing:

```text
usr_t24/
├── __init__.py                 # Package exports (DeviceConfig, WorkMode, SerialFraming, discover_usr)
├── models.py                   # Dataclasses & IntEnums (DeviceConfig, WorkMode, Parity, SerialFraming)
├── protocol.py                 # Binary packet codecs using Python struct module
├── network.py                  # UDP transport & socket context manager
├── cli.py                      # Command-line interface parser & output formatters
└── tui/
    ├── __init__.py             # TUI package entry point
    ├── app.py                  # Main Curses application loop
    ├── components.py           # BaseModal dialog component & curses color initializers
    └── modals.py               # Edit input, option picker, password, framing & raw debug modals

usr24.py                        # Backward-compatible CLI entry point script
PROTOCOL.md                     # Complete byte-level UDP protocol specification
tests/
├── test_cli.py                 # CLI argument parser & JSON pipeline tests
├── test_models.py              # Data model & dictionary serialization tests
├── test_network.py             # Network helper & target resolver tests
├── test_protocol.py            # Protocol parser & round-trip tests
└── test_protocol_edge_cases.py # Malformed packet & edge-case fallback tests
```

---

## Features

- **Interactive Full-Screen TUI**:
  - Live LAN discovery and multi-device listing.
  - Form-based parameter editing with interactive modal dialogs.
  - Dedicated framing modal for Parity, Data Bits, and Stop Bits adjustments.
  - Raw 35-byte UDP packet frame inspector with real-time byte offset breakdown.
  - Configurable write authorization password (default `110415`).

- **Command-Line Interface (CLI)**:
  - Quick LAN network scanning (`--scan`).
  - Configuration readout and JSON export (`--read`).
  - Direct parameter writing by target IP or MAC address (`--write`).
  - Flexible JSON batch import and Unix pipeline piping (`--json`).

- **Zero External Dependencies for CLI**: 
  - Non-interactive commands (`--scan`, `--read`, `--write`, `--json`) run with standard Python libraries (`socket`, `struct`, `ipaddress`, `argparse`, `json`, `dataclasses`).
  - Interactive TUI mode uses Python's standard `curses` library (or `windows-curses` on Windows).

---

## Requirements

- Python 3.7 or higher.
- Network interface connected to the same LAN / L2 broadcast domain as the USR-TCP232-T24 module(s).
- Standard terminal environment supporting `curses` (only required when running interactive TUI mode).

---

### Firewall Configuration (UFW / Linux Firewall)

If **UFW** (Uncomplicated Firewall) is enabled on your system (common on Ubuntu/Debian), incoming UDP discovery responses on port `1500` will be blocked by default. 

To allow USR discovery responses through UFW, add an allow rule for **UDP port 1500**:

#### 1. Allow on Any Interface:
```bash
sudo ufw allow 1500/udp
```

#### 2. Allow on a Specific Network Interface (e.g. `eth0` or `enp1s0`):
```bash
sudo ufw allow in on enp1s0 proto udp to any port 1500
```

#### 3. Allow from a Specific Subnet (e.g. `192.168.1.0/24`):
```bash
sudo ufw allow from 192.168.1.0/24 to any port 1500 proto udp
```

---


## Quick Start

### 1. Interactive TUI Mode

Launch the interactive graphical terminal user interface:

```bash
./usr24.py
```

*Optionally specify local host IP or network interface name (e.g. eth0, wlan0):*

```bash
./usr24.py 192.168.1.100
./usr24.py eth0
./usr24.py --interface eth0
```

> [!Tip]
> **Network Interface Selection**: You can specify a network interface directly (e.g., `-i eth0` or `./usr24.py eth0`) even if that interface does not have an IPv4 address assigned. On Linux, the utility uses `SO_BINDTODEVICE` to bind sockets directly to the specified interface for UDP broadcast and discovery.

#### TUI Keyboard Shortcuts

| Key / Command | Action |
| :--- | :--- |
| `S` | Scan LAN for USR TCP232-T24 modules |
| `Tab` / `Arrows` | Switch active pane (Device List $\leftrightarrow$ Form Fields) |
| `Up` / `Down` (`k` / `j`) | Navigate devices or form fields |
| `Enter` / `E` | Edit highlighted parameter |
| `D` | Open Debug Inspector (View raw packet bytes & offset map) |
| `P` | Set custom Write Authorization Password |
| `W` | Transmit configuration write packet to target module |
| `Q` | Exit application |

---

### 2. Command-Line Interface (CLI) Usage

#### Scan LAN for Modules
```bash
./usr24.py -s
# or specify host IP / interface
./usr24.py --scan 192.168.1.100
./usr24.py --scan -i eth0
```


#### Read & Dump Device Configuration
Read and display a formatted configuration summary from a target IP or MAC address:

```bash
./usr24.py --read 192.168.1.200
./usr24.py --read D8:B0:4C:11:22:33
```

Export configuration as JSON:

```bash
./usr24.py --read 192.168.1.200 --json
```

#### Program / Write Parameters
Update specific parameters on a device by target IP or MAC:

```bash
# Change IP and Subnet
./usr24.py --write 192.168.1.200 --ip 192.168.1.201 --subnet 255.255.255.0

# Change Baud Rate and Serial Framing
./usr24.py --write D8:B0:4C:11:22:33 --baud 115200 --serial EVEN/8/1

# Change Operating Mode and Remote Destination
./usr24.py --write 192.168.1.200 --mode "TCP Client" --dest-ip 192.168.1.250 --dest-port 8234
```

#### JSON File & Pipeline Operations

**Import from JSON file:**
```bash
./usr24.py --write D8:B0:4C:11:22:33 --json config.json
```

**Clone configuration between modules via pipeline:**
```bash
./usr24.py --read 192.168.1.200 --json | ./usr24.py --write D8:B0:4C:11:22:33 --json --ip 192.168.1.201
```

---

## Testing Guide

### 1. Automated Unit Tests

The repository includes a comprehensive unit test suite covering protocol binary packing/unpacking, bitmask codecs, dataclasses, CLI options, and network resolvers without requiring physical hardware.

#### Run All Unit Tests
```bash
python3 -m unittest discover -s tests
```

#### Run Specific Test Modules
```bash
# Protocol parser & round-trip tests
python3 -m unittest tests/test_protocol.py

# Malformed packets & edge-case fallbacks
python3 -m unittest tests/test_protocol_edge_cases.py

# Data models & dictionary serialization
python3 -m unittest tests/test_models.py

# CLI argument parser & JSON pipelines
python3 -m unittest tests/test_cli.py

# Network helpers & target resolution
python3 -m unittest tests/test_network.py
```

#### Run with `pytest` (Optional)
```bash
pytest tests/ -v
```

---

### 2. Manual & Live Hardware Testing

When testing against live USR TCP232-T24 modules on a network:

#### Non-Destructive Network Scan
Verify UDP broadcast discovery without modifying device state:
```bash
./usr24.py -s
# or specify host LAN IP if multihomed:
./usr24.py -s 192.168.1.100
```

#### Read & Dump Module State
Query a specific module by IP or MAC address and verify payload decoding:
```bash
./usr24.py --read 192.168.1.200
./usr24.py --read D8:B0:4C:11:22:33 --json
```

#### Test Interactive TUI
Launch the full-screen terminal interface to test window resizing, navigation, and modal dialogs:
```bash
./usr24.py
```

---

## Protocol Specification

For full binary packet frame structure, byte offsets, and bitmask logic, refer to [PROTOCOL.md](PROTOCOL.md).

---

## License & Disclaimer

- **Reverse Engineering**: This project is an independent clean-room implementation developed entirely via protocol analysis of network traffic. No confidential, proprietary, or vendor-supplied documentation/software from USR was used in its creation.
- **Copyright**: Copyright (c) 2026 Jonathan Hunter. All rights reserved.
