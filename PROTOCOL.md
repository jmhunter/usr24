# USR TCP232-T24 Protocol Specification (Firmware v5.3)

Written by Jonathan Hunter (2026)  
Copyright (c) Jonathan Hunter 2026. All rights reserved.

> [!IMPORTANT]
> **Reverse Engineering Disclaimer**: This protocol specification was independently reverse-engineered solely through black-box network packet analysis with the use of AI. No confidential information, source code, proprietary documentation, SDKs, or non-public technical specifications were requested or received from USR (Jinan USR IOT Technology Co., Ltd.). Therefore, this document may not be 100% accurate and no responsibility can be accepted for its use.

---

## Overview

Communication with the USR TCP232-T24 serial-to-Ethernet module takes place over **UDP Port 1500** using binary frames.

- **Discovery Request**: 40-byte UDP broadcast packet sent to port 1500.
- **Discovery Response**: 35-byte binary frame returned by active modules.
- **Parameter Write**: 40-byte binary frame sent to write configuration parameters to a target module.

---

## 1. Discovery Request Packet (40 Bytes)

To discover USR modules on the LAN, transmit the following 40-byte payload over UDP broadcast (`255.255.255.255:1500` or local subnet broadcast):

```hex
FF 01 01 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

---

## 2. Discovery Response Packet Structure (35 Bytes)

Modules respond over UDP port 1500 with a 35-byte binary payload containing current hardware and network settings:

| Byte Offset | Field Name | Size | Encoding & Description |
| :--- | :--- | :--- | :--- |
| `00 .. 05` | MAC Address | 6 B | Big-endian MAC Address (e.g., `D8:B0:4C:11:22:33`) |
| `06` | Module Version | 1 B | High nibble = Major, Low nibble = Minor (`0x53` $\rightarrow$ v5.3) |
| `07 .. 10` | Destination IP | 4 B | Little-endian IPv4 Bytes (`FA.01.A8.C0` $\rightarrow$ `192.168.1.250`) |
| `11 .. 12` | Destination Port | 2 B | Little-endian 16-bit Int (`data[11] \| (data[12] << 8)`) |
| `13 .. 16` | Module IP | 4 B | Little-endian IPv4 Bytes (`C8.01.A8.C0` $\rightarrow$ `192.168.1.200`) |
| `17 .. 18` | Module Local Port| 2 B | Little-endian 16-bit Int (`data[17] \| (data[18] << 8)`) |
| `19 .. 22` | Gateway IP | 4 B | Little-endian IPv4 Bytes (`01.01.A8.C0` $\rightarrow$ `192.168.1.1`) |
| `23` | Work Mode | 1 B | `3` = TCP Server (`0x03`), `1` = TCP Client (`0x01`), `2` = UDP Server (`0x02`), `0` = UDP Client (`0x00`) |
| `24 .. 26` | Baud Rate | 3 B | 24-bit Little-endian Int (`data[24] \| (data[25]<<8) \| (data[26]<<16)`) |
| `27` | Serial Framing | 1 B | Bitmask: `Bits[1..0]` (Data Bits - 5), `Bit[2]` (Stop Bits), `Bits[5..3]` (Parity) |
| `28` | Mode Extension | 1 B | Reserved / Flags (`0x00`) |
| `29 .. 30` | Header Checksum | 2 B | Magic Checksum bytes (`0x01 0x84`) |
| `31 .. 34` | Subnet Mask | 4 B | Little-endian IPv4 Bytes (`00.00.80.FF` $\rightarrow$ `255.128.0.0`) |

---

## 3. Write Parameter Command Packet Structure (40 Bytes)

To reconfigure parameters on a target module, construct and transmit a 40-byte UDP packet to UDP port 1500:

| Byte Offset | Field Name | Size | Value / Source |
| :--- | :--- | :--- | :--- |
| `00 .. 05` | Target MAC Addr | 6 B | Target Device MAC Address |
| `06 .. 11` | Security Password| 6 B | ASCII Security Password (default `"110415"` $\rightarrow$ `0x31 0x31 0x30 0x34 0x31 0x35`) |
| `12 .. 39` | Parameter Payload| 28 B | Discovery response bytes `data[7..34]` (omitting Version byte `6`) |

---

## 4. Serial Framing Bitmask Specification (Byte 27)

Byte 27 encodes UART serial parity, data bits, and stop bits into a single bitmask:

```text
Bit Layout: [ 7 | 6 | 5 4 3 | 2 | 1 0 ]
                      |       |   +-- Data Bits - 5 (2 bits)
                      |       +------ Stop Bits (1 bit)
                      +-------------- Parity (3 bits)
```

### Bitmask Field Definitions

- **Data Bits** (`Bits 1..0`):
  - `0x00` (0): 5 Data Bits
  - `0x01` (1): 6 Data Bits
  - `0x02` (2): 7 Data Bits
  - `0x03` (3): 8 Data Bits

- **Stop Bits** (`Bit 2`):
  - `0`: 1 Stop Bit
  - `1`: 2 Stop Bits

- **Parity** (`Bits 5..3`):
  - `0` (`0x00`): NONE
  - `1` (`0x01`): ODD
  - `3` (`0x03`): EVEN
  - `5` (`0x05`): MARK
  - `7` (`0x07`): SPACE
