<div align="center">

<img src="./assets/netmon-banner.svg" width="100%" alt="NetMon — Agentless Network Discovery, Inventory & Operations Platform" />

<br />

[![CI](https://github.com/AtakanTas-io/NetMon/actions/workflows/ci.yml/badge.svg)](https://github.com/AtakanTas-io/NetMon/actions/workflows/ci.yml)
[![Lint](https://github.com/AtakanTas-io/NetMon/actions/workflows/lint.yml/badge.svg)](https://github.com/AtakanTas-io/NetMon/actions/workflows/lint.yml)
[![Security](https://github.com/AtakanTas-io/NetMon/actions/workflows/security.yml/badge.svg)](https://github.com/AtakanTas-io/NetMon/actions/workflows/security.yml)
[![Docs](https://github.com/AtakanTas-io/NetMon/actions/workflows/docs.yml/badge.svg)](https://atakantas-io.github.io/NetMon/)
![Python](https://img.shields.io/badge/Python-3.11--3.13-0B1120?style=flat&logo=python&logoColor=00F5FF&labelColor=060A14)
![License](https://img.shields.io/badge/License-MIT-0B1120?style=flat&labelColor=060A14&color=00FF9D)

**English** · [Türkçe (README.tr.md)](./README.tr.md) · [Documentation Site](https://atakantas-io.github.io/NetMon/)

</div>

---

## Overview

**NetMon** is a local-first, agentless network discovery, inventory, diagnostics, and security operations platform built with **Python, FastAPI, SQLite, and vanilla ES Modules** (runnable both as a Web UI and as a standalone **PyWebView** desktop application).

It is designed around **inspectability and honest telemetry** — NetMon never fabricates unmeasured data and explicitly distinguishes `measured`, `discovered`, `configured`, and `unavailable` states across the interface.

---

## Key Capabilities

- **Multi-Protocol Agentless Discovery:** Nmap, ARP, ICMP, mDNS, SSDP, and SNMP discovery with MAC-deduplicated device inventory
- **Deep Inventory & Switch Mapping:** Authenticated Windows inventory via WMI / WinRM and SNMP switch-port mapping
- **IPAM & Conflict Detection:** Subnet capacity visibility, IP allocation tracking, and duplicate IP conflict alerts
- **Network Configuration Management (NCM):** SSH configuration backup, baseline tracking, line-level diff (`jsdiff`), compliance checks, and two-user change approval workflows
- **Security & Traffic Telemetry:** Rogue DHCP detection, live OS socket/process connection history, anomaly signals, CVE correlation, passive neighbor verification, security posture scoring, and Windows firewall decision history
- **Diagnostics & Operations:** Ping, DNS, traceroute, connection diagnostics, evidence-based alert rules (SMTP / Webhook), 24h/7d/30d operational snapshots, and scheduled PDF/Excel reports
- **Access Control & Multi-Site:** Role-Based Access Control (RBAC), audit logs, rate-limited/scoped API keys, distributed login lockout protection, and subnet-based multi-site management

---

## Screenshot

The active sessions view displays real operating-system sockets alongside owning process and remote endpoint telemetry (local endpoints anonymized for documentation):

![NetMon Active Network Sessions](docs/screenshots/aktif-oturumlar.png)

---

## Architecture

```mermaid
flowchart LR
    UI["Browser ES Modules"] -->|HTTP / WebSocket| API["FastAPI & APIRouter Layer"]
    DESKTOP["PyWebView Desktop Shell"] --> UI
    API --> DB[("SQLite")]
    API --> DISCOVERY["ARP / ICMP / Nmap / mDNS / SSDP"]
    API --> INVENTORY["WMI / WinRM / SSH / SNMP"]
    API --> OS["OS Counters & Live Sockets"]
    API --> OPS["Alerts / History / Reports / Multi-Site"]
    API --> SEARCH["Unified Search & Saved Queries"]
    API --> ASSURANCE["Compliance / CVE / Neighbor Verify"]
    API --> NCM["NCM Baselines & Change Approval"]
    OPS --> DELIVERY["SMTP & Admin Webhooks"]
```

---

## Why NetMon?

This table highlights honest boundaries rather than claiming parity with commercial suites:

| Dimension | NetMon | Commercial Tools (PRTG / SolarWinds / Domotz / Auvik) |
| :--- | :--- | :--- |
| **License & Hosting** | MIT licensed, runs 100% locally | Commercial licensing, cloud or dedicated appliance |
| **Discovery & Inventory** | Multi-protocol discovery bounded by reachable data | Broader vendor MIB/template catalogs |
| **WMI / WinRM / SSH / SNMP** | Built-in with user-provided credentials & local encryption | Guided discovery wizards and enterprise vaults |
| **IPAM & NCM Diff** | Local subnet IPAM, baselines, diff & approval workflow | Extended compliance packs & long-term archiving |
| **Alerting & Reports** | SMTP/Webhook alerts, 30-day snapshots, scheduled PDF/Excel | Enterprise escalation chains & on-call rotations |
| **Support Model** | Open-source code & community | Paid vendor SLA & dedicated support |

---

## Data Boundaries & Security Design

- **No Guessing:** Hardware/software inventory requires valid WMI, WinRM, SSH, or SNMP access. Local NIC counters do not imply per-device packet capture, and an open port alone is never labeled a vulnerability.
- **Credential Encryption:** Secrets (WMI/SSH/SNMP) are encrypted via **Windows DPAPI** on Windows and **Fernet (`~/.netmon/secret.key`, mode `0600`)** on Linux/macOS.
- **Initial Admin & Recovery:** First launch generates a one-time random `admin` password (`initial_admin_password.txt`) requiring immediate rotation. Lost passwords can be recovered without wiping the DB via `python backend/admin_recovery.py`.
- **Hardened Auth:** Login lockouts track both `(username, client_ip)` pairs and cross-IP distributed attempts using the direct socket address (never trusting `X-Forwarded-For`).

---

## Quick Start

### Prerequisites
- **Python 3.11–3.13**
- **WebView2** (for Windows desktop shell)
- Optional depending on enabled features: `nmap`, SNMP community, WMI/WinRM or SSH credentials

### Windows
```cmd
:: One-click launcher
scripts\windows\calistir.bat

:: Or manual run
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python backend\desktop_app.py
```

### Linux & macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python backend/server.py
```

---

## Platform Support Matrix

| Capability | Windows | Linux | macOS | Notes |
| :--- | :---: | :---: | :---: | :--- |
| FastAPI Server & Web UI | Yes | Yes | Yes | Python 3.11–3.13 |
| PyWebView Desktop Shell | Yes | Conditional | Conditional | Requires OS WebView runtime |
| ICMP, DNS, Route & Local Discovery | Yes | Yes | Yes | OS networking tools / privileges |
| Nmap Service Scan | Yes | Yes | Yes | Requires `nmap` on `PATH` |
| WMI / WinRM Inventory | Yes | No | No | Windows-only (`wmi`, `pywin32`, `pywinrm`) |
| SSH Inventory & NCM Backup | Yes | Yes | Yes | Paramiko + target SSH access |
| SNMP Discovery & Port Mapping | Yes | Yes | Yes | Target SNMP access |
| Secret Storage Encryption | DPAPI | Fernet | Fernet | Per-user DPAPI or `0600` local key |

---

## Testing & Quality Assurance

```bash
pip install -r requirements-dev.txt
python -m pytest tests -v
```

- **800+ automated test scenarios** enforcing a **70% backend line-coverage gate**
- Cross-platform CI matrix (`windows-latest` & `ubuntu-latest` × Python `3.11` & `3.13`)
- Automated **Ruff**, **Mypy**, **Bandit**, and **pip-audit** pipelines

---

## Documentation & Project Links

- [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md)
- [API Examples](docs/API_ORNEKLERI.md) · [Inventory Architecture](docs/ENVANTER_MIMARISI.md) · [Traffic & Alerts](docs/TRAFIK_ALARMLARI.md) · [GitHub Setup](docs/GITHUB_KURULUM.md)

Released under the [MIT License](LICENSE).
