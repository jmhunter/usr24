# USR TCP232-T24 UDP Configuration Utility & Protocol Specification

Written by Jonathan Hunter (2026)  
Copyright (c) Jonathan Hunter 2026. All rights reserved.

---

## Overview

`usr24.py` is a standalone Python 3 utility and protocol specification implementation for discovering, reading, configuring, and cloning **USR TCP232-T24** (Firmware v5.3) serial-to-Ethernet modules over UDP (port 1500).

It provides both a **full-screen interactive curses TUI** for graphical network administration and a **scriptable command-line interface (CLI)** supporting JSON data pipelines, batch operations, and raw packet frame inspection.

> [!IMPORTANT]
> **Reverse Engineering Disclaimer**: This utility and protocol specification were independently reverse-engineered solely through black-box network packet analysis with the use of AI. No confidential information, source code, proprietary documentation, SDKs, or non-public technical specifications were requested or received from USR (Jinan USR IOT Technology Co., Ltd.). Therefore, this may not be a 100% accurate tool and no responsibility can be accepted for its use.

![USR TCP232-T24 TUI Interface](screenshot.png)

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

- **Complete Protocol Specification**:
  - Exact binary layout for 35-byte Discovery Response frames.
  - Exact binary layout for 40-byte Write Command frames.
  - Bitmask decoding for serial framing parameters and 24-bit baud rate fields.

- **Zero External Dependencies**: Built entirely using standard Python 3 standard libraries (`curses`, `socket`, `ipaddress`, `argparse`, `json`).

---

## Requirements

- Python 3.6 or higher.
- Standard terminal environment supporting curses (Linux, macOS, or WSL).
- Network interface connected to the same LAN / subnet as the USR-TCP232-T24 module(s).

---

## Quick Start

### 1. Interactive TUI Mode

Launch the interactive graphical terminal user interface:

```bash
./usr24.py
```

*Optionally specify local host IP if multihomed:*

```bash
./usr24.py 192.168.1.100
```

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
# or
./usr24.py --scan 192.168.1.100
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

## CLI Options Reference

```text
usage: usr24.py [-h] [-s] [-r [TARGET]] [-w [TARGET]] [--json [FILE]]
                [--mac MAC] [--ip IP] [--subnet SUBNET] [--gateway GATEWAY]
                [--local-port LOCAL_PORT] [--mode MODE] [--dest-ip DEST_IP]
                [--dest-port DEST_PORT] [--baud BAUD] [--serial SERIAL]
                [--password PASSWORD]
                [host_ip]

Options:
  host_ip                Local host LAN IP address (autodetected if omitted)

Actions:
  -s, --scan             Scan LAN for USR modules and print results
  -r, --read [TARGET]    Read & dump configuration of target IP or MAC address
  -w, --write [TARGET]   Execute write operation to target IP or MAC address

Input/Output Options:
  --json [FILE]          JSON output for --read, or JSON file/stdin ('-') for --write

Parameter Overrides:
  --mac MAC              Target module MAC address (e.g. D8:B0:4C:11:22:33)
  --ip IP                Set Module IP Address (e.g. 192.168.1.200)
  --subnet SUBNET        Set Subnet Mask (e.g. 255.255.255.0)
  --gateway GATEWAY      Set Default Gateway IP (e.g. 192.168.1.1)
  --local-port PORT      Set Module Local Port (e.g. 8899)
  --mode MODE            Set Work Mode ('TCP Server', 'TCP Client', 'UDP Server', 'UDP Client')
  --dest-ip DEST_IP      Set Destination IP (e.g. 192.168.1.250)
  --dest-port DEST_PORT  Set Destination Port (e.g. 8234)
  --baud BAUD            Set Serial Baud Rate (e.g. 9600, 115200, 790000)
  --serial SERIAL        Set Serial Format Framing (e.g. NONE/8/1, ODD/7/2)
  --password PASSWORD    USR Write Password (default: 110415)
```

---

## Protocol Specification

### 1. Discovery Packet (UDP Port 1500)

**Broadcast Request Payload (40 Bytes):**
```hex
FF 01 01 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

**Discovery Response Packet (35 Bytes):**

| Byte Offset | Field Name | Size | Description & Bitmask Logic |
| :--- | :--- | :--- | :--- |
| `00 .. 05` | MAC Address | 6 B | Big-endian MAC Address (`D8:B0:4C:11:22:33`) |
| `06` | Module Version | 1 B | High nibble = Major, Low nibble = Minor (`0x53` $\rightarrow$ v5.3) |
| `07 .. 10` | Destination IP | 4 B | Little-endian IPv4 Bytes (`FA.01.A8.C0` $\rightarrow$ `192.168.1.250`) |
| `11 .. 12` | Destination Port | 2 B | Little-endian 16-bit Int (`data[11] \| (data[12] << 8)`) |
| `13 .. 16` | Module IP | 4 B | Little-endian IPv4 Bytes (`C8.01.A8.C0` $\rightarrow$ `192.168.1.200`) |
| `17 .. 18` | Module Local Port| 2 B | Little-endian 16-bit Int (`data[17] \| (data[18] << 8)`) |
| `19 .. 22` | Gateway IP | 4 B | Little-endian IPv4 Bytes (`01.01.A8.C0` $\rightarrow$ `192.168.1.1`) |
| `23` | Work Mode | 1 B | `3` = TCP Server (`0x03`), `1` = TCP Client (`0x01`), `2` = UDP Server (`0x02`), `0` = UDP Client (`0x00`) |
| `24 .. 26` | Baud Rate | 3 B | 24-bit Little-endian Int (`data[24] \| (data[25]<<8) \| (data[26]<<16)`) |
| `27` | Serial Framing | 1 B | Bitmask (`Bits[1..0]`: Data Bits - 5, `Bit[2]`: Stop Bits, `Bits[5..3]`: Parity) |
| `28` | Flags / Reserved | 1 B | Mode extension byte (`0x00`) |
| `29 .. 30` | Header Checksum | 2 B | Magic / Protocol Checksum (`0x01 0x84`) |
| `31 .. 34` | Subnet Mask | 4 B | Little-endian IPv4 Bytes (`00.00.80.FF` $\rightarrow$ `255.128.0.0`) |

---

### 2. Parameter Write Command Packet (40 Bytes over UDP Port 1500)

| Byte Offset | Field Name | Size | Value / Source |
| :--- | :--- | :--- | :--- |
| `00 .. 05` | Target MAC Addr | 6 B | Target Device MAC Address |
| `06 .. 11` | Security Password| 6 B | ASCII Security Password (default `"110415"` $\rightarrow$ `0x31 0x31 0x30 0x34 0x31 0x35`) |
| `12 .. 39` | Parameter Payload| 28 B | Discovery response `data[7..34]` (omitting Version byte `6`) |

---

### Serial Framing Bitmask Details (Byte 27)

- **Data Bits** (`Bits 1..0`):
  - `0x00`: 5 Data Bits
  - `0x01`: 6 Data Bits
  - `0x02`: 7 Data Bits
  - `0x03`: 8 Data Bits
- **Stop Bits** (`Bit 2`):
  - `0`: 1 Stop Bit
  - `1`: 2 Stop Bits
- **Parity** (`Bits 5..3`):
  - `0`: NONE (`0x00`)
  - `1`: ODD (`0x01`)
  - `3`: EVEN (`0x03`)
  - `5`: MARK (`0x05`)
  - `7`: SPACE (`0x07`)

---

## License & Disclaimer

- **Reverse Engineering**: This project is an independent clean-room implementation developed entirely via protocol analysis of network traffic. No confidential, proprietary, or vendor-supplied documentation/software from USR was used in its creation.
- **Copyright**: Copyright (c) 2026 Jonathan Hunter. All rights reserved.

