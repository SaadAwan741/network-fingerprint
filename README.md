# ⬡ NetFingerprint — Network Behavior Profiler

> **Academic Project** — Captures live network traffic, extracts behavioral features, generates a unique fingerprint, and classifies website behavior using rule-based logic.

---

## 📁 Project Structure

```
network-fingerprint-profiler/
├── app.py              ← Flask REST API (entry point)
├── capture.py          ← Scapy packet capture engine
├── extract.py          ← Feature extraction from .pcap
├── fingerprint.py      ← Fingerprint JSON assembly
├── classify.py         ← Rule-based behavior classifier
├── requirements.txt    ← Python dependencies
├── README.md
├── templates/
│   └── index.html      ← Frontend SPA (served by Flask)
├── static/
│   ├── style.css       ← Premium dark-mode UI
│   └── script.js       ← Chart.js + fetch() API client
└── pcap_files/         ← Auto-created; .pcap outputs stored here
```

---

## ⚙️ Requirements

- **Python 3.9+**
- **Npcap** (Windows) — required for Scapy raw socket access  
  Download: https://npcap.com/#download  
  Install with **"WinPcap API-compatible mode"** checked ✅
- **Administrator / root privileges** for Scapy sniffing

---

## 🚀 Installation

```bash
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. (Windows) Install Npcap from https://npcap.com
#    Make sure to check "WinPcap API-compatible mode" during install
```

---

## ▶️ Running the App

> ⚠️ **Must run as Administrator** (right-click terminal → "Run as administrator")

```bash
python app.py
```

Then open your browser at: **http://127.0.0.1:5001**

---

## 🔬 API Endpoints

| Method | Endpoint       | Description                        |
|--------|----------------|------------------------------------|
| GET    | `/api/ping`    | Health check                       |
| POST   | `/api/analyze` | Analyze a single URL               |
| POST   | `/api/compare` | Compare two URLs side-by-side      |

### Example — Single Analyze
```bash
curl -X POST http://127.0.0.1:5001/api/analyze \
     -H "Content-Type: application/json" \
     -d '{"url": "https://example.com"}'
```

### Example — Compare
```bash
curl -X POST http://127.0.0.1:5001/api/compare \
     -H "Content-Type: application/json" \
     -d '{"url_a": "https://example.com", "url_b": "https://github.com"}'
```

---

## 🏷 Traffic Classification Labels

| Label        | Criteria                                           |
|--------------|----------------------------------------------------|
| Streaming    | High bytes, large packets, TCP-heavy               |
| Social Media | Many small packets, many unique IPs                |
| Static       | Low packet count, minimal DNS                      |
| API-Heavy    | Small fast packets, HTTPS-dominant                 |
| Unknown      | Insufficient signal                                |

---

## 📊 Visualizations

1. **Protocol Pie Chart** — TCP / UDP / DNS / HTTPS / ICMP / ARP distribution  
2. **Packet Size Histogram** — 0–100, 101–500, 501–1000, 1001–1500, 1500+ bytes  
3. **Traffic Timeline** — bytes per second over the capture window  
4. **Overlay charts** in comparison mode

---

## ⚠️ Troubleshooting

| Problem | Solution |
|---|---|
| `0 packets captured` | Run terminal **as Administrator**; ensure Npcap is installed |
| `Scapy import error` | `pip install scapy` |
| `No module named flask_cors` | `pip install flask-cors` |
| Capture takes too long | Normal — Scapy sniffs for 10 seconds per URL |
| Port 5001 in use | Set env var: `set PORT=5002` then `python app.py` |
