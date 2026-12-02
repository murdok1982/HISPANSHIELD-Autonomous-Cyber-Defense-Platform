# OT / ICS Security — HISPANSHIELD

- **Mode:** passive by default. No autonomous write/control capability.
- **Status:** passive inventory and detection exist; protocol-specific active
  integration claims remain `PASSIVE_ONLY` or `ROADMAP`.

## 1. Hard prohibitions

HISPANSHIELD does not implement, and must not implement without a separate
authorised project and isolated laboratory:

- PLC control or logic download.
- Controller restart or mode change.
- Arbitrary industrial register writes.
- Firmware changes or updates.
- Interference with physical processes or safety instrumented systems.
- Interception, jamming or neutralisation of OT/ICS devices.

## 2. What the platform does

| Capability | Status |
| :--- | :--- |
| Passive asset inventory (IoT/OT models, zones, Purdue levels) | VERIFIED |
| IEC 62443 zone/conduit modelling with `required_sl` validation | VERIFIED |
| Passive telemetry ingestion and anomaly/detection hooks | PARTIAL |
| Firmware inventory fields | IMPLEMENTED (inventory) |
| Firmware-to-CVE mapping | ROADMAP |
| Protocol fingerprinting matrix (Modbus, DNP3, OPC UA, BACnet, S7, EtherNet/IP, IEC 60870-5-104, IEC 61850, MQTT) | PASSIVE_ONLY / ROADMAP per protocol |
| Active protocol commands | UNSUPPORTED BY DESIGN |

## 3. Protocol claims policy

A protocol is only declared `SUPPORTED` when a parser/fingerprinter exists and
a test exercises real sample traffic. Parsing fragments or documentation alone
is not support. Until then the matrix must show `EXPERIMENTAL`,
`PASSIVE_ONLY` or `UNSUPPORTED`.

## 4. Deployment guidance

- Place sensors on SPAN/TAP ports, never inline for control traffic.
- No routing or firewall changes are performed by the platform.
- Any future write capability requires: functional safety analysis, formal
  authorisation, vendor coordination, isolated lab validation and a new ADR.
