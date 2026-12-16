# NetMon Documentation

**Agentless Network Discovery, Inventory, IPAM, NCM & Security Operations Platform**

NetMon is a local-first network visibility and operations platform written in Python (FastAPI + SQLite + ES Modules / PyWebView).

## Quick Navigation

- **Architecture & Scope:** [Architecture Scope](MIMARI_KAPSAM.md) · [Inventory Architecture](ENVANTER_MIMARISI.md) · [Analyst Layer](ANALIST_KATMANI.md)
- **Operations & API:** [Traffic & Alerts](TRAFIK_ALARMLARI.md) · [API Examples](API_ORNEKLERI.md)
- **Packaging & Setup:** [Packaging Guide](PAKETLEME.md) · [GitHub Setup](GITHUB_KURULUM.md)

## Active Network Sessions Preview

![NetMon Active Sessions](screenshots/aktif-oturumlar.png)

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python backend/server.py
```

> **Repository:** [github.com/AtakanTas-io/NetMon](https://github.com/AtakanTas-io/NetMon)
