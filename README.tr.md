<div align="center">

<img src="./assets/netmon-banner.svg" width="100%" alt="NetMon — Yerel Ağ Keşif, Envanter ve Operasyon Platformu" />

<br />

[![CI](https://github.com/AtakanTas-io/NetMon/actions/workflows/ci.yml/badge.svg)](https://github.com/AtakanTas-io/NetMon/actions/workflows/ci.yml)
[![Lint](https://github.com/AtakanTas-io/NetMon/actions/workflows/lint.yml/badge.svg)](https://github.com/AtakanTas-io/NetMon/actions/workflows/lint.yml)
[![Security](https://github.com/AtakanTas-io/NetMon/actions/workflows/security.yml/badge.svg)](https://github.com/AtakanTas-io/NetMon/actions/workflows/security.yml)
[![Docs](https://github.com/AtakanTas-io/NetMon/actions/workflows/docs.yml/badge.svg)](https://atakantas-io.github.io/NetMon/)
![Python](https://img.shields.io/badge/Python-3.11--3.13-0B1120?style=flat&logo=python&logoColor=00F5FF&labelColor=060A14)
![Lisans](https://img.shields.io/badge/Lisans-MIT-0B1120?style=flat&labelColor=060A14&color=00FF9D)

[English (README.md)](./README.md) · **Türkçe** · [Dokümantasyon Sitesi](https://atakantas-io.github.io/NetMon/)

</div>

---

Yerel ağdaki cihazları keşfetmek, envanterini tutmak ve temel ağ sorunlarını tek ekrandan incelemek için geliştirdiğim bir ağ yönetim uygulaması.

## Neler var?

- Nmap, ARP, mDNS, SSDP ve SNMP üzerinden cihaz keşfi
- MAC adresine göre tekilleştirilmiş cihaz envanteri
- Ping, DNS, rota ve bağlantı tanılama araçları
- WMI/WinRM ile yetkili Windows envanteri
- SNMP erişimi varsa switch port eşleştirmesi
- IPAM, IP çakışması kontrolü ve subnet doluluk görünümü
- SSH ile alınan ağ cihazı yapılandırmalarının yedeği ve farkı
- Yetkili sunucu listesine göre rogue DHCP uyarısı
- Yerel ağ arayüzü trafiği ve işletim sistemindeki aktif bağlantılar
- Kullanıcı, süreç ve hedef bazında filtrelenebilir bağlantı geçmişi ve anomali sinyalleri
- Kullanıcı rolleri, oturum kontrolü ve işlem kayıtları
- Alan filtreleri, kayıtlı sorgular ve CSV çıktısı olan birleşik envanter araması
- Yapılandırma uyumluluğu, CVE korelasyonu ve pasif komşu doğrulaması
- NCM temel çizgileri ile değişiklik isteği ve onay akışı
- Ağ kalitesi eğilimleri, güvenlik skoru ve Windows firewall karar geçmişi
- Kanıta dayalı alarm kuralları ile SMTP ve webhook bildirimi
- 24 saat, 7 gün ve 30 günlük operasyon geçmişi
- Zamanlanmış PDF/Excel raporları ve e-posta teslimi
- Subnet tabanlı çoklu site yönetimi
- Rol kapsamını aşamayan, süreli ve hız sınırlı API anahtarları
- Web arayüzü ve PyWebView masaüstü çalıştırma seçeneği

## Ekran görüntüsü

Aktif oturumlar ekranı, işletim sisteminin bildirdiği gerçek soketleri uygulama ve uzak uç bilgileriyle gösterir. Yerel uçlar dokümantasyon için anonimleştirilmiştir.

![NetMon aktif ağ oturumları](docs/screenshots/aktif-oturumlar.png)

## Mimari

```mermaid
flowchart LR
    UI[Tarayıcı ES modülleri] -->|HTTP / WebSocket| API[FastAPI ve APIRouter katmanı]
    DESKTOP[PyWebView masaüstü kabuğu] --> UI
    API --> DB[(SQLite)]
    API --> DISCOVERY[ARP / ICMP / Nmap / mDNS / SSDP]
    API --> INVENTORY[WMI / WinRM / SSH / SNMP]
    API --> OS[İşletim sistemi sayaçları ve soketleri]
    API --> OPS[Alarm / geçmiş / rapor / site]
    API --> SEARCH[Arama indeksi ve kayıtlı sorgular]
    API --> ASSURANCE[Uyumluluk / CVE / komşu doğrulama]
    API --> NCM[NCM temel çizgisi ve değişiklik onayı]
    OPS --> DELIVERY[SMTP / yönetici tanımlı webhook]
```

## Kurulum

### Windows
```cmd
scripts\windows\calistir.bat
```
veya elle:
```cmd
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python backend\desktop_app.py
```

### Linux ve macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python backend/server.py
```

## Test

```cmd
python -m pytest tests -v
```

## Notlar

- [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md)
- [docs/GITHUB_KURULUM.md](docs/GITHUB_KURULUM.md) · [docs/API_ORNEKLERI.md](docs/API_ORNEKLERI.md)

MIT lisansı ile yayımlanır.
