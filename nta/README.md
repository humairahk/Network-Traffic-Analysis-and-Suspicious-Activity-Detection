# Network Traffic Analysis & Suspicious Activity Detection

A full-stack tool that parses Wireshark captures (`.pcap`/`.pcapng`), summarises traffic, and flags
investigation indicators: port scans, repeated SYNs, DGA-like DNS, NXDOMAIN bursts, odd outbound ports, ICMP sweeps, volume spikes.

**Stack:** Python · Flask · Scapy · Vanilla JS dashboard

## Run
```bash
pip install -r requirements.txt
cd backend && python app.py      # open http://127.0.0.1:5000
```
Click **Load demo capture**, or upload your own capture (only networks you are authorised to monitor).

## Structure
- `backend/analyzer.py` – parsing + detection rules (thresholds in dict `T`)
- `backend/app.py` – REST API (`POST /api/analyze`, `GET /api/sample`)
- `backend/generate_sample.py` – synthetic demo traffic (`python generate_sample.py` writes `samples/demo.pcap`)
- `frontend/index.html` – dashboard + Markdown report export

## Detection logic
| Indicator | Rule |
|---|---|
| Port scan | >=15 distinct ports with unanswered SYNs from one source |
| Repeated attempts | >=5 unanswered SYNs to the same host:port |
| Suspicious DNS | long high-entropy labels; >=8 NXDOMAIN; frequent TXT queries |
| Unexpected outbound | private to public SYNs on uncommon ports |

> These are indicators, not proof of malicious activity.

## Ideas to extend
GeoIP enrichment, threat-intel lookups, Docker, pytest suite, live capture via `scapy.sniff`.
