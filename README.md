# NinjaDetect

**Catch the scanners your IDS missed.**

A local web dashboard + CLI that reads IDS, firewall and web server logs to detect modern stealth reconnaissance — slow scans, jitter patterns, User-Agent rotation, Tor traffic, distributed scans, and more.

> Day 43 of 100 Cybersecurity Apps in 100 Days · by [Gonzabot](https://github.com/gonzabot)

---

## Quick start

### First time only — install

**Windows:** Double-click `setup.bat`

**Linux / Mac:**
```bash
chmod +x setup.sh && ./setup.sh
```

Setup creates a `venv/` folder and installs all dependencies. Takes about 30 seconds.

### Launch the dashboard

**Windows:** Double-click `start.bat`

**Linux / Mac:** `./start.sh`

Your browser opens automatically at `http://127.0.0.1:5000`. Press `Ctrl+C` to stop.

> All analysis runs **locally**. No data ever leaves your machine.

---

## Using the dashboard

### Sidebar — configure your analysis

1. **Drop a log file** in the upload area (drag & drop or click to browse).
2. **Format** is auto-detected. Override manually if needed.
3. **Since** filters by time: `7 days ago`, `24 hours ago`, or `2026-05-01`.
4. **Detectors** — all nine are enabled by default; uncheck any you want to skip.
5. **Tor cross-ref** — looks up source IPs against the public Tor exit relay list (cached 24 h).
6. Click **Analyze**.

### Results panel

- **Stats bar** — events processed, unique IPs, suspects, findings, severity breakdown, duration
- **Severity doughnut** — CRITICAL / HIGH / MEDIUM / LOW distribution
- **Detector firing rate** — bar chart of which detectors triggered
- **Activity timeline** — events per time window for the top 5 suspects
- **Suspect cards** — color-coded by severity, click any card for full drill-down
- **Filters** — search by IP or filter by severity level
- **Export** — save JSON, CSV, or a standalone HTML report

---

## Supported log formats

| Format | Auto-detected |
|---|---|
| Suricata `eve.json` | yes |
| Zeek `conn.log` | yes |
| iptables / nftables syslog | yes |
| nginx combined log | yes |
| Apache combined log | yes |
| PCAP | manual (requires `scapy`) |

---

## Detectors

NinjaDetect runs **9 behavioral detectors** tuned for stealth-reconnaissance evasion techniques:

| ID | Detector | What it catches |
|---|---|---|
| D1 | SlowScan | Same IP touching many ports over a long window with high inter-probe delay |
| D2 | JitterPattern | Statistical signature of randomized timing between probes |
| D3 | PortWalk | Near-sequential port enumeration |
| D4 | UARotation | Multiple distinct User-Agents from one IP in a short window |
| D5 | SourcePortAnomaly | Source ports skewed to the low ephemeral range |
| D6 | TorExit | Source IP is a known public Tor exit relay |
| D7 | EmptyHandshake | High ratio of TCP connects with no payload |
| D8 | DistributedScan | Multiple IPs in the same /24 covering complementary ports of one target |
| D9 | KnownBadASN | Source IP belongs to an ASN flagged for abuse _(planned v1.1)_ |

Scoring uses **diminishing returns** so a single weak signal won't cross the threshold alone — it takes multiple corroborating findings.

---

## CLI

```bash
# Windows
venv\Scripts\python Ninjadetect.py --input C:\logs\eve.json --export html

# Linux / Mac
./venv/bin/python Ninjadetect.py --input /var/log/suricata/eve.json --export html
```

| Flag | Description |
|---|---|
| `--input PATH` | Log file to analyze |
| `--pcap PATH` | PCAP file (requires scapy) |
| `--format FMT` | Force format: `suricata` / `zeek` / `iptables` / `nginx_combined` / `apache` / `pcap` |
| `--since SPEC` | Filter: `"7 days ago"`, `"24 hours ago"`, `"2026-05-01"` |
| `--enable D1,D2,D6` | Run only these detectors |
| `--disable D5,D9` | Skip these detectors |
| `--whitelist FILE` | YAML with trusted CIDRs |
| `--config FILE` | YAML to override default thresholds |
| `--export json/csv/html/all` | Export format |
| `--no-tor` | Skip Tor exit cross-reference |
| `--quiet` | Suppress banner |

**Exit codes:** `0` = clean, `1` = findings, `2` = error.

---

## Customizing thresholds

```yaml
# my-config.yaml
thresholds:
  slowscan_min_ports:    15    # require more ports before flagging
  slowscan_min_duration: 3600  # require 1-hour window minimum
  ua_rotation_min:       5     # more permissive about UA rotation
```

```bash
python Ninjadetect.py --input log.json --config my-config.yaml
```

---

## Performance

- Streams logs line-by-line — never loads the full file into RAM
- ~50,000 events/second on a typical laptop
- Memory stays under 500 MB even for multi-GB logs
- Tor exit list cached locally for 24 hours

---

## File layout

```
NinjaDetect/
├── Ninjadetect.py      ← Core engine (CLI)
├── NinjadetectWeb.py   ← Web dashboard (Flask)
├── start.bat / start.sh
├── setup.bat / setup.sh
├── reports/            ← Exported reports land here
└── README.md
```

---

## Troubleshooting

**"Port 5000 already in use"**
```bash
python NinjadetectWeb.py --port 8080
```

**Browser doesn't open**
Open `http://127.0.0.1:5000` manually, or pass `--no-browser` to disable auto-open.

**PCAP files don't work**
```bash
venv\Scripts\pip install scapy   # Windows
./venv/bin/pip install scapy     # Linux/Mac
```

---

## License

MIT — see [LICENSE](LICENSE).

---

Built by **Gonzabot** · [100 Cybersecurity Apps in 100 Days](https://github.com/gonzabot)
