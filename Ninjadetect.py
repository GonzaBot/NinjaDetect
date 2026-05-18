#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║       NinjaDetect v1.0 — Stealth Scanner Detection          ║
║   Post-hoc behavioral analysis of IDS / firewall / web      ║
║   logs to catch scanners your IDS missed.                   ║
║       Day 43 — 100 Cybersecurity Apps in 100 Days           ║
╚══════════════════════════════════════════════════════════════╝

What it does:
  Reads logs you ALREADY have (Suricata eve.json, Zeek conn.log,
  iptables syslog, nginx/Apache access logs, or raw PCAP) and
  applies 9 behavioral detectors specifically tuned for modern
  stealth reconnaissance (slow scans, jitter, UA rotation, Tor,
  port walks, distributed scans, etc.).

  Not an IDS. Not a SIEM. A focused log analyzer that codifies
  expert knowledge about scanner evasion techniques.

Author  : Gonzabot
License : MIT
"""

from __future__ import annotations

import os
import re
import csv
import sys
import json
import math
import time
import html as html_lib
import socket
import argparse
import datetime
import ipaddress
import statistics
import dataclasses
from pathlib import Path
from dataclasses import dataclass, field, asdict
from collections import defaultdict, Counter
from typing import Optional, Iterator, Any, Callable

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.columns import Columns
    from rich.progress import (
        Progress, SpinnerColumn, BarColumn, TextColumn,
        TimeElapsedColumn, MofNCompleteColumn,
    )
    from rich import box
except ImportError:
    print("[!] Missing dependency: rich\n    Install: pip install rich")
    sys.exit(1)

try:
    import requests
except ImportError:
    print("[!] Missing dependency: requests\n    Install: pip install requests")
    sys.exit(1)

try:
    import yaml
except ImportError:
    print("[!] Missing dependency: pyyaml\n    Install: pip install pyyaml")
    sys.exit(1)

console = Console(legacy_windows=False)

# ─────────────────────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────────────────────

VERSION       = "1.0"
TOOL_NAME     = "NinjaDetect"
HOME_DIR      = Path.home() / ".ninjadetect"
CACHE_DIR     = HOME_DIR / "cache"
CONFIG_FILE   = HOME_DIR / "config.yaml"
REPORTS_DIR   = Path(__file__).parent / "reports"

TOR_EXIT_URL  = "https://check.torproject.org/torbulkexitlist"
TOR_CACHE     = CACHE_DIR / "tor_exits.txt"
TOR_CACHE_TTL = 24 * 3600    # 24 hours

# Fallback minimal Tor list — used if network fetch fails. Not a real
# substitute, but better than no signal at all when fetching is blocked.
TOR_FALLBACK_EXITS: set[str] = {
    # Documented well-known Tor exit relays (small sample for fallback only)
    "176.10.99.200", "192.42.116.16", "199.249.230.101", "199.249.230.102",
    "199.249.230.103", "199.249.230.104", "199.249.230.105", "199.249.230.106",
    "199.249.230.107", "199.249.230.108", "199.249.230.109", "199.249.230.110",
    "199.249.230.111", "199.249.230.112", "199.249.230.113", "199.249.230.114",
    "199.249.230.115", "199.249.230.116", "199.249.230.117", "199.249.230.118",
    "199.249.230.119", "199.249.230.120", "23.129.64.1", "23.129.64.2",
    "23.129.64.3", "23.129.64.4", "23.129.64.5", "23.129.64.6", "23.129.64.7",
}

# Default thresholds — overridable via ~/.ninjadetect/config.yaml
DEFAULT_THRESHOLDS: dict[str, Any] = {
    # D1 — SlowScan
    "slowscan_min_ports":       10,
    "slowscan_min_duration":    1800,    # 30 minutes
    "slowscan_min_avg_delay":   20.0,    # seconds
    # D2 — Jitter
    "jitter_min_samples":       10,
    "jitter_cv_low":            0.25,
    "jitter_cv_high":           0.75,
    "jitter_min_mean":          5.0,
    # D3 — PortWalk
    "portwalk_min_ports":       5,
    "portwalk_min_correlation": 0.7,
    # D4 — UA rotation
    "ua_rotation_min":          3,
    "ua_rotation_window":       3600,
    # D5 — Source port anomaly
    "srcport_min_samples":      20,
    "srcport_low_ratio":        0.85,
    # D6 — Tor exit
    "tor_web_only_ports":       {80, 443},
    # D7 — Empty handshakes (Zeek/PCAP only)
    "empty_min_tcp":            10,
    "empty_min_ratio":          0.8,
    # D8 — Distributed scan
    "distributed_min_ips":      3,
    "distributed_complement":   0.7,
}

DETECTOR_WEIGHTS: dict[str, float] = {
    "D1": 1.2, "D2": 1.0, "D3": 1.0, "D4": 0.8, "D5": 0.6,
    "D6": 1.1, "D7": 1.3, "D8": 1.2, "D9": 0.7,
}

SEVERITY_BANDS: list[tuple[int, str]] = [
    (90, "CRITICAL"),
    (71, "HIGH"),
    (51, "MEDIUM"),
    (30, "LOW"),
]

SEV_COLORS = {
    "CRITICAL": "red",
    "HIGH":     "orange3",
    "MEDIUM":   "yellow",
    "LOW":      "blue",
}

SEV_HEX = {
    "CRITICAL": "#DC2626",
    "HIGH":     "#EA580C",
    "MEDIUM":   "#EAB308",
    "LOW":      "#3B82F6",
}

# ─────────────────────────────────────────────────────────────
# DATA MODELS
# ─────────────────────────────────────────────────────────────

@dataclass
class NormalizedEvent:
    """A single event from any input format, normalized."""
    timestamp:     datetime.datetime
    src_ip:        str
    src_port:      Optional[int] = None
    dest_ip:       str            = ""
    dest_port:     Optional[int]  = None
    protocol:      str            = "tcp"
    conn_state:    Optional[str]  = None       # Zeek-only: S0, SF, REJ, ...
    user_agent:    Optional[str]  = None
    http_path:     Optional[str]  = None
    http_status:   Optional[int]  = None
    payload_size:  Optional[int]  = None
    source_format: str            = "unknown"


@dataclass
class IPProfile:
    """Aggregated activity for a single source IP across a log window."""
    ip:                 str
    first_seen:         Optional[datetime.datetime] = None
    last_seen:          Optional[datetime.datetime] = None
    total_events:       int           = 0
    tcp_events:         int           = 0
    unique_dest_ips:    set[str]      = field(default_factory=set)
    unique_dest_ports:  set[int]      = field(default_factory=set)
    port_sequence:      list[int]     = field(default_factory=list)
    timestamps:         list[float]   = field(default_factory=list)
    user_agents:        set[str]      = field(default_factory=set)
    src_ports:          list[int]     = field(default_factory=list)
    empty_conns:        int           = 0
    is_tor_exit:        bool          = False
    is_whitelisted:     bool          = False
    asn:                Optional[int] = None
    asn_org:            Optional[str] = None

    @property
    def duration_seconds(self) -> float:
        if self.first_seen and self.last_seen:
            return (self.last_seen - self.first_seen).total_seconds()
        return 0.0

    @property
    def intervals(self) -> list[float]:
        """Delays between consecutive events (sorted timeline)."""
        if len(self.timestamps) < 2:
            return []
        sorted_ts = sorted(self.timestamps)
        return [sorted_ts[i+1] - sorted_ts[i] for i in range(len(sorted_ts) - 1)]


@dataclass
class Finding:
    """A single detector's hit on an IP."""
    detector_id:    str
    detector_name:  str
    ip:             str
    score:          int                   # 0-100
    confidence:     str                   # low / medium / high
    evidence:       str                   # human-readable
    technical:      dict[str, Any] = field(default_factory=dict)
    timestamp:      str = ""


@dataclass
class SuspectIP:
    """An IP that passed the scoring threshold."""
    ip:           str
    profile:      IPProfile
    findings:     list[Finding]
    total_score:  int
    severity:     str
    narrative:    str

    @property
    def first_seen_iso(self) -> str:
        return self.profile.first_seen.isoformat() if self.profile.first_seen else ""

    @property
    def last_seen_iso(self) -> str:
        return self.profile.last_seen.isoformat() if self.profile.last_seen else ""


@dataclass
class AnalysisReport:
    """Top-level result of one analysis run."""
    input_path:       str
    input_format:     str
    started_at:       str
    finished_at:      str          = ""
    duration_seconds: float        = 0.0
    events_total:     int          = 0
    events_kept:      int          = 0    # after time filter
    unique_ips:       int          = 0
    suspects:         list[SuspectIP] = field(default_factory=list)
    detector_stats:   dict[str, int] = field(default_factory=dict)
    config_used:      dict[str, Any] = field(default_factory=dict)


# ─────────────────────────────────────────────────────────────
# UTILITIES
# ─────────────────────────────────────────────────────────────

def _safe_int(v: Any) -> Optional[int]:
    try:    return int(v)
    except (TypeError, ValueError): return None


def _parse_iso8601(s: str) -> Optional[datetime.datetime]:
    """Parse a timestamp robustly. Returns None if not parseable."""
    if not s:
        return None
    try:
        # Suricata: "2026-05-13T10:32:01.123456+0000"
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        # strip microseconds if too long (some loggers have 9 digits)
        m = re.match(r"^(.+\.\d{1,6})\d*(.*)$", s)
        if m:
            s = m.group(1) + m.group(2)
        return datetime.datetime.fromisoformat(s)
    except (ValueError, TypeError):
        pass
    try:
        return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def parse_since_until(spec: Optional[str]) -> Optional[datetime.datetime]:
    """Parse '7 days ago', '2 hours ago', '2026-05-01', ISO timestamps."""
    if not spec:
        return None
    spec = spec.strip().lower()

    m = re.match(r"^(\d+)\s+(second|minute|hour|day|week)s?\s+ago$", spec)
    if m:
        n, unit = int(m.group(1)), m.group(2)
        seconds = {
            "second": 1, "minute": 60, "hour": 3600,
            "day": 86400, "week": 604800,
        }[unit] * n
        return datetime.datetime.now() - datetime.timedelta(seconds=seconds)

    # ISO date or datetime
    try:
        if len(spec) == 10:        # "YYYY-MM-DD"
            return datetime.datetime.strptime(spec, "%Y-%m-%d")
        return datetime.datetime.fromisoformat(spec)
    except ValueError:
        return None


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _ts() -> str:
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def _safe_label(s: str) -> str:
    return re.sub(r"[^\w]", "_", s)[:40]


# ─────────────────────────────────────────────────────────────
# PARSERS (streaming generators)
# ─────────────────────────────────────────────────────────────

def auto_detect_format(path: Path) -> str:
    """Sniff first 10 lines to identify format."""
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
            sample_lines = []
            for _ in range(10):
                line = f.readline()
                if not line:
                    break
                sample_lines.append(line)
    except OSError:
        return "unknown"

    sample = "".join(sample_lines)
    sample_l = sample.lower()

    # Suricata eve.json — NDJSON with event_type field
    if '"event_type"' in sample and ('"src_ip"' in sample or '"src_ip"' in sample_l):
        return "suricata"
    # Zeek conn.log — TSV with header lines starting with #
    if sample.startswith("#separator") or sample.startswith("#fields"):
        return "zeek"
    # iptables logs — keywords IN=, OUT=, SRC=, DPT=
    if "src=" in sample_l and "dpt=" in sample_l:
        return "iptables"
    # nginx/apache combined log format heuristic
    if re.search(r'\d+\.\d+\.\d+\.\d+\s+-\s+-\s+\[\d+/\w+/\d+', sample):
        return "nginx_combined"

    return "unknown"


def parse_suricata_eve(path: Path,
                      since: Optional[datetime.datetime] = None,
                      until: Optional[datetime.datetime] = None
                      ) -> Iterator[NormalizedEvent]:
    """Stream Suricata eve.json (NDJSON — one JSON object per line)."""
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            ts = _parse_iso8601(str(obj.get("timestamp", "")))
            if not ts:
                continue
            ts_naive = ts.replace(tzinfo=None) if ts.tzinfo else ts
            if since and ts_naive < since: continue
            if until and ts_naive > until: continue

            src_ip = obj.get("src_ip", "")
            if not src_ip:
                continue

            http = obj.get("http", {}) or {}
            ua = http.get("http_user_agent")

            yield NormalizedEvent(
                timestamp     = ts_naive,
                src_ip        = src_ip,
                src_port      = _safe_int(obj.get("src_port")),
                dest_ip       = obj.get("dest_ip", ""),
                dest_port     = _safe_int(obj.get("dest_port")),
                protocol      = (obj.get("proto") or "tcp").lower(),
                user_agent    = ua,
                http_path     = http.get("url"),
                http_status   = _safe_int(http.get("status")),
                source_format = "suricata",
            )


def parse_zeek_conn(conn_path: Path,
                    http_path: Optional[Path] = None,
                    since: Optional[datetime.datetime] = None,
                    until: Optional[datetime.datetime] = None
                    ) -> Iterator[NormalizedEvent]:
    """Stream Zeek conn.log; optionally enrich with http.log User-Agents."""
    ua_by_uid: dict[str, str] = {}
    if http_path and http_path.exists():
        ua_by_uid = _zeek_load_http_uas(http_path)

    fields: list[str] = []
    sep = "\t"
    with open(conn_path, "r", encoding="utf-8-sig", errors="replace") as f:
        for raw in f:
            if raw.startswith("#fields"):
                fields = raw.strip().split(sep)[1:]
                continue
            if raw.startswith("#separator"):
                # Zeek may emit "#separator \x09"
                m = re.search(r"\\x([0-9a-fA-F]{2})", raw)
                if m:
                    sep = chr(int(m.group(1), 16))
                continue
            if raw.startswith("#") or not raw.strip():
                continue
            if not fields:
                continue

            parts = raw.rstrip("\n").split(sep)
            if len(parts) != len(fields):
                continue
            row = dict(zip(fields, parts))

            try:
                ts = datetime.datetime.fromtimestamp(float(row.get("ts", "0")))
            except ValueError:
                continue

            if since and ts < since: continue
            if until and ts > until: continue

            uid = row.get("uid", "")
            yield NormalizedEvent(
                timestamp     = ts,
                src_ip        = row.get("id.orig_h", ""),
                src_port      = _safe_int(row.get("id.orig_p")),
                dest_ip       = row.get("id.resp_h", ""),
                dest_port     = _safe_int(row.get("id.resp_p")),
                protocol      = (row.get("proto") or "tcp").lower(),
                conn_state    = row.get("conn_state"),
                user_agent    = ua_by_uid.get(uid),
                payload_size  = _safe_int(row.get("orig_bytes")),
                source_format = "zeek",
            )


def _zeek_load_http_uas(http_path: Path) -> dict[str, str]:
    """Build a {uid → user_agent} map from Zeek http.log."""
    fields: list[str] = []
    sep = "\t"
    result: dict[str, str] = {}
    try:
        with open(http_path, "r", encoding="utf-8-sig", errors="replace") as f:
            for line in f:
                if line.startswith("#fields"):
                    fields = line.strip().split(sep)[1:]
                    continue
                if line.startswith("#separator"):
                    m = re.search(r"\\x([0-9a-fA-F]{2})", line)
                    if m:
                        sep = chr(int(m.group(1), 16))
                    continue
                if line.startswith("#") or not line.strip():
                    continue
                if not fields:
                    continue
                parts = line.rstrip("\n").split(sep)
                if len(parts) != len(fields):
                    continue
                row = dict(zip(fields, parts))
                uid = row.get("uid", "")
                ua = row.get("user_agent", "")
                if uid and ua and ua != "-":
                    result[uid] = ua
    except OSError:
        pass
    return result


# iptables/nftables syslog parsing
IPTABLES_RE = re.compile(
    r"(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*?"
    r"SRC=(?P<src>\d+\.\d+\.\d+\.\d+)\s+"
    r"DST=(?P<dst>\d+\.\d+\.\d+\.\d+)"
    r".*?PROTO=(?P<proto>\w+)"
    r"(?:.*?SPT=(?P<spt>\d+))?"
    r"(?:.*?DPT=(?P<dpt>\d+))?"
)


def parse_iptables_syslog(path: Path,
                          since: Optional[datetime.datetime] = None,
                          until: Optional[datetime.datetime] = None
                          ) -> Iterator[NormalizedEvent]:
    """Parse iptables/nftables drop logs from syslog."""
    current_year = datetime.datetime.now().year
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            m = IPTABLES_RE.search(line)
            if not m:
                continue
            try:
                # "May 13 10:32:01" — syslog format without year
                ts = datetime.datetime.strptime(
                    f"{current_year} {m.group('ts')}", "%Y %b %d %H:%M:%S"
                )
            except ValueError:
                continue
            if since and ts < since: continue
            if until and ts > until: continue

            yield NormalizedEvent(
                timestamp     = ts,
                src_ip        = m.group("src"),
                src_port      = _safe_int(m.group("spt")),
                dest_ip       = m.group("dst"),
                dest_port     = _safe_int(m.group("dpt")),
                protocol      = m.group("proto").lower(),
                source_format = "iptables",
            )


# nginx / Apache combined log format
ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+'
    r'\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+'
    r'(?P<status>\d+)\s+\S+\s+'
    r'"[^"]*"\s+'
    r'"(?P<ua>[^"]*)"'
)


def parse_access_log(path: Path,
                     since: Optional[datetime.datetime] = None,
                     until: Optional[datetime.datetime] = None,
                     source: str = "nginx_combined"
                     ) -> Iterator[NormalizedEvent]:
    """Parse nginx/Apache combined log format."""
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            m = ACCESS_LOG_RE.search(line)
            if not m:
                continue
            try:
                # "13/May/2026:10:32:01 +0000"
                ts = datetime.datetime.strptime(
                    m.group("ts").split()[0], "%d/%b/%Y:%H:%M:%S"
                )
            except ValueError:
                continue
            if since and ts < since: continue
            if until and ts > until: continue

            yield NormalizedEvent(
                timestamp     = ts,
                src_ip        = m.group("ip"),
                dest_port     = 80 if source == "nginx_combined" else 443,
                protocol      = "tcp",
                user_agent    = m.group("ua") if m.group("ua") != "-" else None,
                http_path     = m.group("path"),
                http_status   = _safe_int(m.group("status")),
                source_format = source,
            )


def parse_pcap(path: Path,
               since: Optional[datetime.datetime] = None,
               until: Optional[datetime.datetime] = None
               ) -> Iterator[NormalizedEvent]:
    """Stream PCAP using scapy (lazy import)."""
    try:
        from scapy.all import PcapReader, TCP, UDP, IP   # type: ignore
    except ImportError:
        console.print(
            "[red][!] scapy not installed. Install with: "
            "pip install scapy[/red]"
        )
        return

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            if IP not in pkt:
                continue
            ip_layer = pkt[IP]
            try:
                ts = datetime.datetime.fromtimestamp(float(pkt.time))
            except Exception:
                continue
            if since and ts < since: continue
            if until and ts > until: continue

            proto = "tcp" if TCP in pkt else ("udp" if UDP in pkt else "ip")
            sport = pkt[TCP].sport if TCP in pkt else (
                pkt[UDP].sport if UDP in pkt else None
            )
            dport = pkt[TCP].dport if TCP in pkt else (
                pkt[UDP].dport if UDP in pkt else None
            )
            payload_len = (
                len(bytes(pkt[TCP].payload)) if TCP in pkt else 0
            )
            # Mark SYN-only or empty conns for EmptyHandshakeDetector
            conn_state = None
            if TCP in pkt:
                flags = int(pkt[TCP].flags)
                if flags == 0x02:                # SYN only
                    conn_state = "S0"
                elif flags & 0x04:               # RST
                    conn_state = "REJ"

            yield NormalizedEvent(
                timestamp     = ts,
                src_ip        = ip_layer.src,
                src_port      = sport,
                dest_ip       = ip_layer.dst,
                dest_port     = dport,
                protocol      = proto,
                conn_state    = conn_state,
                payload_size  = payload_len,
                source_format = "pcap",
            )


PARSER_DISPATCH: dict[str, Callable] = {
    "suricata":       parse_suricata_eve,
    "zeek":           parse_zeek_conn,
    "iptables":       parse_iptables_syslog,
    "nginx_combined": lambda p, **kw: parse_access_log(p, source="nginx_combined", **kw),
    "apache":         lambda p, **kw: parse_access_log(p, source="apache", **kw),
    "pcap":           parse_pcap,
}


# ─────────────────────────────────────────────────────────────
# AGGREGATION
# ─────────────────────────────────────────────────────────────

def aggregate_events(
    events: Iterator[NormalizedEvent],
    progress_cb: Optional[Callable[[int], None]] = None,
) -> tuple[dict[str, IPProfile], int]:
    """Group events by src_ip into IPProfiles. Streaming, no full RAM."""
    profiles: dict[str, IPProfile] = {}
    count = 0
    for ev in events:
        count += 1
        if progress_cb and count % 10000 == 0:
            progress_cb(count)

        ip = ev.src_ip
        if not ip:
            continue
        prof = profiles.get(ip)
        if prof is None:
            prof = IPProfile(ip=ip, first_seen=ev.timestamp, last_seen=ev.timestamp)
            profiles[ip] = prof

        prof.total_events += 1
        if ev.protocol == "tcp":
            prof.tcp_events += 1
        if prof.first_seen is None or ev.timestamp < prof.first_seen:
            prof.first_seen = ev.timestamp
        if prof.last_seen is None or ev.timestamp > prof.last_seen:
            prof.last_seen = ev.timestamp
        if ev.dest_ip:
            prof.unique_dest_ips.add(ev.dest_ip)
        if ev.dest_port:
            prof.unique_dest_ports.add(ev.dest_port)
            prof.port_sequence.append(ev.dest_port)
        prof.timestamps.append(ev.timestamp.timestamp())
        if ev.user_agent:
            prof.user_agents.add(ev.user_agent)
        if ev.src_port:
            prof.src_ports.append(ev.src_port)
        # Empty handshake counting (Zeek/PCAP only)
        if ev.conn_state in {"S0", "REJ", "RSTOS0"}:
            prof.empty_conns += 1
        elif ev.payload_size == 0 and ev.protocol == "tcp":
            prof.empty_conns += 1

    return profiles, count


# ─────────────────────────────────────────────────────────────
# ENRICHMENT
# ─────────────────────────────────────────────────────────────

def fetch_tor_exits(force_refresh: bool = False) -> set[str]:
    """Get current Tor exit nodes; cache 24h."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    if not force_refresh and TOR_CACHE.exists():
        age = time.time() - TOR_CACHE.stat().st_mtime
        if age < TOR_CACHE_TTL:
            try:
                return {
                    line.strip() for line in TOR_CACHE.read_text().splitlines()
                    if line.strip() and not line.startswith("#")
                }
            except OSError:
                pass

    try:
        r = requests.get(TOR_EXIT_URL, timeout=15)
        if r.status_code == 200:
            exits = {
                line.strip() for line in r.text.splitlines()
                if line.strip() and not line.startswith("#")
            }
            try:
                TOR_CACHE.write_text("\n".join(sorted(exits)))
            except OSError:
                pass
            return exits
    except Exception:
        pass

    return TOR_FALLBACK_EXITS


def load_whitelist(path: Optional[Path]) -> list[ipaddress.IPv4Network]:
    """Load CIDR whitelist from YAML file."""
    if not path or not path.exists():
        return []
    try:
        data = yaml.safe_load(path.read_text())
        cidrs = data.get("whitelist", []) if isinstance(data, dict) else data
        if not isinstance(cidrs, list):
            return []
        nets = []
        for cidr in cidrs:
            try:
                nets.append(ipaddress.ip_network(str(cidr), strict=False))
            except ValueError:
                pass
        return nets
    except (OSError, yaml.YAMLError):
        return []


def is_whitelisted(ip: str, whitelist: list) -> bool:
    if not whitelist:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip)
        return any(ip_obj in net for net in whitelist)
    except ValueError:
        return False


def enrich_profiles(profiles: dict[str, IPProfile],
                    tor_exits: set[str],
                    whitelist: list) -> None:
    """Attach enrichment data to each profile."""
    for ip, prof in profiles.items():
        prof.is_tor_exit = ip in tor_exits
        prof.is_whitelisted = is_whitelisted(ip, whitelist)


# ─────────────────────────────────────────────────────────────
# DETECTORS — D1 through D9
# ─────────────────────────────────────────────────────────────

class Detector:
    """Base class for behavioral detectors."""
    detector_id:   str = "Dx"
    detector_name: str = "AbstractDetector"
    weight:        float = 1.0

    def __init__(self, thresholds: dict[str, Any]):
        self.t = thresholds

    def analyze(self, profile: IPProfile) -> Optional[Finding]:
        raise NotImplementedError


class SlowScanDetector(Detector):
    """D1 — same IP touching many ports, slowly, over a long window."""
    detector_id   = "D1"
    detector_name = "SlowScanDetector"
    weight        = 1.2

    def analyze(self, profile: IPProfile) -> Optional[Finding]:
        n_ports  = len(profile.unique_dest_ports)
        duration = profile.duration_seconds
        intervals = profile.intervals
        avg_delay = statistics.mean(intervals) if intervals else 0

        if not (n_ports >= self.t["slowscan_min_ports"]
                and duration >= self.t["slowscan_min_duration"]
                and avg_delay >= self.t["slowscan_min_avg_delay"]):
            return None

        base = min(60, n_ports * 2)
        if duration >= 7200: base += 20
        if n_ports  >= 25:   base += 10
        score = min(95, base)

        return Finding(
            detector_id   = self.detector_id,
            detector_name = self.detector_name,
            ip            = profile.ip,
            score         = score,
            confidence    = "high" if duration >= 7200 else "medium",
            evidence      = (
                f"{n_ports} unique ports across "
                f"{duration/60:.1f} min "
                f"(avg delay {avg_delay:.1f}s between probes)"
            ),
            technical     = {
                "unique_ports":   n_ports,
                "duration_sec":   round(duration, 1),
                "avg_delay_sec":  round(avg_delay, 2),
            },
        )


class JitterPatternDetector(Detector):
    """D2 — coefficient of variation matches stealth-scanner jitter."""
    detector_id   = "D2"
    detector_name = "JitterPatternDetector"
    weight        = 1.0

    def analyze(self, profile: IPProfile) -> Optional[Finding]:
        intervals = profile.intervals
        if len(intervals) < self.t["jitter_min_samples"]:
            return None
        mean = statistics.mean(intervals)
        if mean < self.t["jitter_min_mean"]:
            return None
        try:
            stdev = statistics.stdev(intervals)
        except statistics.StatisticsError:
            return None
        if mean == 0:
            return None
        cv = stdev / mean

        if not (self.t["jitter_cv_low"] <= cv <= self.t["jitter_cv_high"]):
            return None

        base = 50
        # Bonus: quasi-uniform distribution within the jitter range
        if self._is_quasi_uniform(intervals, mean, stdev):
            base += 20

        return Finding(
            detector_id   = self.detector_id,
            detector_name = self.detector_name,
            ip            = profile.ip,
            score         = min(85, base),
            confidence    = "medium",
            evidence      = (
                f"Jitter pattern detected: CV={cv:.2f} "
                f"(mean={mean:.1f}s, stdev={stdev:.1f}s, "
                f"n={len(intervals)} samples)"
            ),
            technical     = {
                "cv":     round(cv, 3),
                "mean":   round(mean, 2),
                "stdev":  round(stdev, 2),
                "samples": len(intervals),
            },
        )

    @staticmethod
    def _is_quasi_uniform(intervals: list[float],
                          mean: float, stdev: float) -> bool:
        """Heuristic: bucketize, check that buckets are roughly even."""
        if len(intervals) < 20:
            return False
        lo = max(0.0, mean - 2 * stdev)
        hi = mean + 2 * stdev
        if hi - lo <= 0:
            return False
        buckets = [0] * 5
        width = (hi - lo) / 5
        for v in intervals:
            if v < lo or v >= hi:
                continue
            idx = min(4, int((v - lo) / width))
            buckets[idx] += 1
        total = sum(buckets)
        if total < 10:
            return False
        expected = total / 5
        # If max bucket is not way larger than min → roughly uniform
        max_b, min_b = max(buckets), min(buckets)
        return max_b <= expected * 2 and min_b >= expected * 0.3


class PortWalkDetector(Detector):
    """D3 — ports touched in near-sequential order."""
    detector_id   = "D3"
    detector_name = "PortWalkDetector"
    weight        = 1.0

    def analyze(self, profile: IPProfile) -> Optional[Finding]:
        ports = profile.port_sequence
        if len(ports) < self.t["portwalk_min_ports"]:
            return None

        # Correlation between order-of-occurrence and sorted rank
        unique_sorted = sorted(set(ports))
        rank = {p: i for i, p in enumerate(unique_sorted)}
        seq = [rank[p] for p in ports]
        ideal = list(range(len(seq)))
        corr = self._correlation(seq, ideal)

        if corr < self.t["portwalk_min_correlation"]:
            return None

        score = int(50 + corr * 40)
        return Finding(
            detector_id   = self.detector_id,
            detector_name = self.detector_name,
            ip            = profile.ip,
            score         = min(95, score),
            confidence    = "high" if corr >= 0.9 else "medium",
            evidence      = (
                f"Ports scanned in near-sequential order "
                f"(correlation={corr:.2f}, n={len(ports)} probes)"
            ),
            technical     = {"correlation": round(corr, 3),
                             "n_ports": len(ports)},
        )

    @staticmethod
    def _correlation(a: list[int], b: list[int]) -> float:
        """Pearson correlation. Returns 0 if undefined."""
        n = len(a)
        if n < 2:
            return 0.0
        mean_a = sum(a) / n
        mean_b = sum(b) / n
        cov = sum((a[i] - mean_a) * (b[i] - mean_b) for i in range(n))
        var_a = sum((a[i] - mean_a) ** 2 for i in range(n))
        var_b = sum((b[i] - mean_b) ** 2 for i in range(n))
        denom = math.sqrt(var_a * var_b)
        if denom == 0:
            return 0.0
        return cov / denom


class UARotationDetector(Detector):
    """D4 — same IP using many different User-Agents in a short window."""
    detector_id   = "D4"
    detector_name = "UARotationDetector"
    weight        = 0.8

    def analyze(self, profile: IPProfile) -> Optional[Finding]:
        n_uas = len(profile.user_agents)
        if n_uas < self.t["ua_rotation_min"]:
            return None
        if profile.duration_seconds > self.t["ua_rotation_window"]:
            return None
        # NAT mitigation: if IP is private (RFC1918), much higher tolerance
        if is_private_ip(profile.ip) and n_uas < 5:
            return None

        score = min(80, 20 + n_uas * 10)
        return Finding(
            detector_id   = self.detector_id,
            detector_name = self.detector_name,
            ip            = profile.ip,
            score         = score,
            confidence    = "medium",
            evidence      = (
                f"{n_uas} distinct User-Agents in "
                f"{profile.duration_seconds/60:.1f} min"
            ),
            technical     = {
                "unique_uas": n_uas,
                "window_sec": round(profile.duration_seconds, 1),
            },
        )


class SourcePortAnomalyDetector(Detector):
    """D5 — source ports skewed to low ephemeral range."""
    detector_id   = "D5"
    detector_name = "SourcePortAnomalyDetector"
    weight        = 0.6

    def analyze(self, profile: IPProfile) -> Optional[Finding]:
        ports = [p for p in profile.src_ports if p is not None]
        if len(ports) < self.t["srcport_min_samples"]:
            return None
        low_count = sum(1 for p in ports if 32768 <= p <= 40000)
        ratio = low_count / len(ports)

        if ratio < self.t["srcport_low_ratio"]:
            return None

        score = int(40 + ratio * 30)
        return Finding(
            detector_id   = self.detector_id,
            detector_name = self.detector_name,
            ip            = profile.ip,
            score         = min(70, score),
            confidence    = "low",
            evidence      = (
                f"{ratio*100:.0f}% of source ports in low ephemeral range "
                f"(32768-40000)"
            ),
            technical     = {"low_ratio": round(ratio, 3),
                             "samples":   len(ports)},
        )


class TorExitDetector(Detector):
    """D6 — source IP is a known Tor exit relay."""
    detector_id   = "D6"
    detector_name = "TorExitDetector"
    weight        = 1.1

    def analyze(self, profile: IPProfile) -> Optional[Finding]:
        if not profile.is_tor_exit:
            return None
        # If ONLY hitting web ports (80/443), reduce score — Tor for
        # anonymity is not by itself malicious
        web_only = (
            profile.unique_dest_ports
            and profile.unique_dest_ports.issubset(self.t["tor_web_only_ports"])
        )
        score = 40 if web_only else 60
        return Finding(
            detector_id   = self.detector_id,
            detector_name = self.detector_name,
            ip            = profile.ip,
            score         = score,
            confidence    = "high",
            evidence      = (
                "Source IP is a known Tor exit relay" +
                (" (web ports only)" if web_only else "")
            ),
            technical     = {"web_only": web_only},
        )


class EmptyHandshakeDetector(Detector):
    """D7 — ratio of TCP conns with no payload is high (TCP connect scan)."""
    detector_id   = "D7"
    detector_name = "EmptyHandshakeDetector"
    weight        = 1.3

    def analyze(self, profile: IPProfile) -> Optional[Finding]:
        if profile.tcp_events < self.t["empty_min_tcp"]:
            return None
        ratio = profile.empty_conns / profile.tcp_events
        if ratio < self.t["empty_min_ratio"]:
            return None
        score = int(50 + ratio * 40)
        return Finding(
            detector_id   = self.detector_id,
            detector_name = self.detector_name,
            ip            = profile.ip,
            score         = min(95, score),
            confidence    = "high",
            evidence      = (
                f"{ratio*100:.0f}% of TCP connections carried no payload "
                f"({profile.empty_conns}/{profile.tcp_events})"
            ),
            technical     = {"ratio":  round(ratio, 3),
                             "empty":  profile.empty_conns,
                             "total":  profile.tcp_events},
        )


# D8 runs at global level — different signature
def distributed_scan_findings(profiles: dict[str, IPProfile],
                              t: dict[str, Any]) -> list[Finding]:
    """D8 — multiple IPs in same /24 scanning complementary ports."""
    findings: list[Finding] = []
    by_subnet: dict[str, list[IPProfile]] = defaultdict(list)
    for ip, prof in profiles.items():
        try:
            net = str(ipaddress.IPv4Network(f"{ip}/24", strict=False))
            by_subnet[net].append(prof)
        except ValueError:
            continue

    for net, profs in by_subnet.items():
        if len(profs) < t["distributed_min_ips"]:
            continue
        # Need at least one common target
        common = set.intersection(*(p.unique_dest_ips for p in profs)) \
                 if all(p.unique_dest_ips for p in profs) else set()
        if not common:
            continue
        port_sets = [p.unique_dest_ports for p in profs]
        total = sum(len(s) for s in port_sets)
        if total == 0:
            continue
        combined = set().union(*port_sets)
        complementarity = len(combined) / total
        if complementarity < t["distributed_complement"]:
            continue
        for p in profs:
            findings.append(Finding(
                detector_id   = "D8",
                detector_name = "DistributedScanDetector",
                ip            = p.ip,
                score         = 70,
                confidence    = "high",
                evidence      = (
                    f"Distributed scan: {len(profs)} IPs from {net} "
                    f"hitting common target(s), complementary ports "
                    f"({complementarity*100:.0f}% distinct)"
                ),
                technical     = {
                    "subnet":         net,
                    "peers":          len(profs),
                    "complement":     round(complementarity, 3),
                },
            ))
    return findings


# Detector registry
DETECTOR_CLASSES = [
    SlowScanDetector, JitterPatternDetector, PortWalkDetector,
    UARotationDetector, SourcePortAnomalyDetector,
    TorExitDetector, EmptyHandshakeDetector,
]


# ─────────────────────────────────────────────────────────────
# SCORING ENGINE
# ─────────────────────────────────────────────────────────────

def score_ip(findings: list[Finding], profile: IPProfile) -> tuple[int, str]:
    """Aggregate findings into total score + severity classification."""
    if not findings:
        return 0, "NONE"

    # Keep best finding per detector
    best: dict[str, Finding] = {}
    for f in findings:
        if f.detector_id not in best or f.score > best[f.detector_id].score:
            best[f.detector_id] = f

    weighted_sum = sum(
        f.score * DETECTOR_WEIGHTS.get(f.detector_id, 1.0)
        for f in best.values()
    )

    # Diminishing returns: asymptote at 100
    raw_score = 100.0 * (1.0 - math.exp(-weighted_sum / 80.0))

    # Penalties
    if profile.is_whitelisted:
        return 0, "WHITELISTED"
    if profile.total_events < 5:
        raw_score *= 0.7

    score = max(0, min(100, int(round(raw_score))))
    severity = _classify(score)
    return score, severity


def _classify(score: int) -> str:
    for threshold, label in SEVERITY_BANDS:
        if score >= threshold:
            return label
    return "NONE"


def build_narrative(profile: IPProfile, findings: list[Finding],
                    score: int, severity: str) -> str:
    """One-paragraph human summary the analyst can paste into a ticket."""
    parts: list[str] = []
    parts.append(
        f"Source IP {profile.ip} scored {score}/100 ({severity}). "
    )
    parts.append(
        f"Active for {profile.duration_seconds/60:.1f} minutes; "
        f"touched {len(profile.unique_dest_ports)} unique port(s) across "
        f"{len(profile.unique_dest_ips)} target(s); "
        f"{profile.total_events} total events. "
    )
    detectors_hit = sorted({f.detector_name for f in findings})
    if detectors_hit:
        parts.append(
            f"Triggered detectors: {', '.join(detectors_hit)}. "
        )
    if profile.is_tor_exit:
        parts.append("Source is a known Tor exit relay. ")
    if profile.user_agents:
        parts.append(f"Saw {len(profile.user_agents)} distinct User-Agent(s). ")
    return "".join(parts)


# ─────────────────────────────────────────────────────────────
# ANALYSIS ORCHESTRATION
# ─────────────────────────────────────────────────────────────

def run_analysis(input_path: Path, fmt: str, args, http_path: Optional[Path] = None
                 ) -> AnalysisReport:
    """Top-level: parse → aggregate → enrich → detect → score."""
    started = datetime.datetime.now()
    report = AnalysisReport(
        input_path   = str(input_path),
        input_format = fmt,
        started_at   = started.isoformat(),
    )

    # Time range
    since = parse_since_until(args.since)
    until = parse_since_until(args.until)
    if args.since and not since:
        console.print(f"[yellow][!] Could not parse --since '{args.since}', ignoring[/yellow]")
    if args.until and not until:
        console.print(f"[yellow][!] Could not parse --until '{args.until}', ignoring[/yellow]")

    # Parser dispatch
    parser_fn = PARSER_DISPATCH.get(fmt)
    if not parser_fn:
        raise ValueError(f"Unsupported format: {fmt}")

    if fmt == "zeek":
        events = parser_fn(input_path, http_path=http_path, since=since, until=until)
    else:
        events = parser_fn(input_path, since=since, until=until)

    # Parse + aggregate (streaming)
    console.print(f"\n[bold cyan]▶[/bold cyan] Parsing {fmt} log: [cyan]{input_path}[/cyan]")
    with console.status("[dim]Streaming events...[/dim]") as status:
        def progress_cb(n):
            status.update(f"[dim]Streamed {n:,} events…[/dim]")
        profiles, total = aggregate_events(events, progress_cb=progress_cb)

    report.events_total = total
    report.events_kept  = total
    report.unique_ips   = len(profiles)

    if not profiles:
        console.print("[yellow][!] No events found. Check time range and format.[/yellow]")
        return report

    console.print(
        f"  [green]✓[/green] {total:,} event(s) | "
        f"{len(profiles):,} unique source IP(s)"
    )

    # Enrichment
    console.print(f"\n[bold cyan]▶[/bold cyan] Enriching IPs")
    tor_exits = set()
    if not args.no_tor:
        with console.status("[dim]Fetching Tor exit list…[/dim]"):
            tor_exits = fetch_tor_exits(force_refresh=args.refresh_tor)
        n_tor_hits = sum(1 for ip in profiles if ip in tor_exits)
        console.print(
            f"  [green]✓[/green] Tor exit list: {len(tor_exits):,} known exits | "
            f"{n_tor_hits} of your IPs match"
        )
    whitelist = load_whitelist(
        Path(args.whitelist) if args.whitelist else None
    )
    if whitelist:
        console.print(f"  [green]✓[/green] Whitelist: {len(whitelist)} CIDR(s) loaded")

    enrich_profiles(profiles, tor_exits, whitelist)

    # Run detectors
    console.print(f"\n[bold cyan]▶[/bold cyan] Running detectors")
    thresholds = dict(DEFAULT_THRESHOLDS)
    # Allow user config override
    if args.config and Path(args.config).exists():
        try:
            user_cfg = yaml.safe_load(Path(args.config).read_text()) or {}
            if "thresholds" in user_cfg:
                thresholds.update(user_cfg["thresholds"])
        except (OSError, yaml.YAMLError):
            pass

    enabled = _parse_enable_list(args.enable, args.disable)

    detectors = [c(thresholds) for c in DETECTOR_CLASSES
                 if c.detector_id in enabled]

    findings_by_ip: dict[str, list[Finding]] = defaultdict(list)
    detector_stats: dict[str, int] = defaultdict(int)

    with Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=28, style="cyan"),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("  Analyzing IPs…", total=len(profiles))
        for ip, prof in profiles.items():
            if prof.is_whitelisted:
                progress.advance(task)
                continue
            for det in detectors:
                f = det.analyze(prof)
                if f:
                    findings_by_ip[ip].append(f)
                    detector_stats[det.detector_id] += 1
            progress.advance(task)

    # D8 distributed (global)
    if "D8" in enabled:
        for f in distributed_scan_findings(profiles, thresholds):
            findings_by_ip[f.ip].append(f)
            detector_stats["D8"] += 1

    # Score + classify
    suspects: list[SuspectIP] = []
    for ip, findings in findings_by_ip.items():
        prof = profiles[ip]
        score, severity = score_ip(findings, prof)
        if severity in ("NONE", "WHITELISTED"):
            continue
        suspects.append(SuspectIP(
            ip           = ip,
            profile      = prof,
            findings     = sorted(findings, key=lambda x: -x.score),
            total_score  = score,
            severity     = severity,
            narrative    = build_narrative(prof, findings, score, severity),
        ))

    suspects.sort(key=lambda s: -s.total_score)
    report.suspects = suspects
    report.detector_stats = dict(detector_stats)
    report.config_used = {"thresholds": thresholds, "enabled": sorted(enabled)}

    finished = datetime.datetime.now()
    report.finished_at = finished.isoformat()
    report.duration_seconds = round((finished - started).total_seconds(), 2)
    return report


def _parse_enable_list(enable: Optional[str], disable: Optional[str]) -> set[str]:
    """Return the set of detector IDs to run."""
    all_ids = {c.detector_id for c in DETECTOR_CLASSES} | {"D8"}
    if enable:
        wanted = {x.strip().upper() for x in enable.split(",") if x.strip()}
        result = wanted & all_ids
    else:
        result = set(all_ids)
    if disable:
        unwanted = {x.strip().upper() for x in disable.split(",") if x.strip()}
        result -= unwanted
    return result


# ─────────────────────────────────────────────────────────────
# OUTPUT — Terminal
# ─────────────────────────────────────────────────────────────

def print_banner() -> None:
    console.print()
    console.print(Panel(
        Text.assemble(
            ("  ███╗   ██╗██╗███╗   ██╗     ██╗ █████╗\n",        "bold cyan"),
            ("  ████╗  ██║██║████╗  ██║     ██║██╔══██╗\n",       "bold cyan"),
            ("  ██╔██╗ ██║██║██╔██╗ ██║     ██║███████║\n",       "bold cyan"),
            ("  ██║╚██╗██║██║██║╚██╗██║██   ██║██╔══██║\n",       "bold cyan"),
            ("  ██║ ╚████║██║██║ ╚████║╚█████╔╝██║  ██║\n",       "bold cyan"),
            ("  ╚═╝  ╚═══╝╚═╝╚═╝  ╚═══╝ ╚════╝ ╚═╝  ╚═╝\n",       "bold cyan"),
            ("  ██████╗ ███████╗████████╗███████╗ ██████╗████████╗\n", "bold cyan"),
            ("  ██╔══██╗██╔════╝╚══██╔══╝██╔════╝██╔════╝╚══██╔══╝\n", "bold cyan"),
            ("  ██║  ██║█████╗     ██║   █████╗  ██║        ██║   \n", "bold cyan"),
            ("  ██║  ██║██╔══╝     ██║   ██╔══╝  ██║        ██║   \n", "bold cyan"),
            ("  ██████╔╝███████╗   ██║   ███████╗╚██████╗   ██║   \n", "bold cyan"),
            ("  ╚═════╝ ╚══════╝   ╚═╝   ╚══════╝ ╚═════╝   ╚═╝   \n", "bold cyan"),
            (f"\n  NinjaDetect v{VERSION} — Stealth Scanner Detection\n", "bold white"),
            ("  Catch the scanners your IDS missed.\n",            "dim cyan"),
            ("  Day 43 — 100 Cybersecurity Apps in 100 Days\n",    "dim"),
        ),
        border_style="cyan", padding=(0, 1),
    ))


def print_report_terminal(report: AnalysisReport, top_n: int = 10) -> None:
    # Summary panels
    panels = [
        Panel(f"[bold cyan]{report.events_total:,}[/bold cyan]\n[dim]events[/dim]",
              border_style="dim", padding=(0, 2)),
        Panel(f"[bold]{report.unique_ips:,}[/bold]\n[dim]unique IPs[/dim]",
              border_style="dim", padding=(0, 2)),
        Panel(f"[bold red]{len(report.suspects)}[/bold red]\n[dim]suspects[/dim]",
              border_style="dim", padding=(0, 2)),
        Panel(f"[bold]{report.duration_seconds:.1f}s[/bold]\n[dim]duration[/dim]",
              border_style="dim", padding=(0, 2)),
    ]
    # Add severity breakdown
    sev_count: dict[str, int] = Counter(s.severity for s in report.suspects)
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if sev_count.get(sev, 0):
            col = SEV_COLORS[sev]
            panels.append(Panel(
                f"[{col}]{sev_count[sev]}[/{col}]\n[dim]{sev.lower()}[/dim]",
                border_style="dim", padding=(0, 2),
            ))
    console.print()
    console.print(Columns(panels, equal=False))
    console.print()

    if not report.suspects:
        console.print(Panel(
            "[green]✓[/green] No suspicious scanner activity detected.",
            border_style="green", padding=(0, 2),
        ))
        return

    # Top suspects table
    table = Table(
        box=box.ROUNDED, border_style="cyan",
        header_style="bold cyan",
        title=f"[bold]Top {min(top_n, len(report.suspects))} Suspect IPs[/bold]",
        title_justify="left", padding=(0, 1),
    )
    table.add_column("",         width=3)
    table.add_column("Score",    width=8, justify="right")
    table.add_column("Severity", width=10)
    table.add_column("Source IP", style="bold cyan", min_width=15)
    table.add_column("Detectors")
    table.add_column("Activity", style="dim")

    sev_icon = {"CRITICAL":"🔴", "HIGH":"🟠", "MEDIUM":"🟡", "LOW":"🔵"}

    for s in report.suspects[:top_n]:
        col = SEV_COLORS.get(s.severity, "white")
        det_ids = sorted({f.detector_id for f in s.findings})
        det_str = ", ".join(det_ids)
        activity = (
            f"{len(s.profile.unique_dest_ports)} ports, "
            f"{s.profile.duration_seconds/60:.0f} min, "
            f"{s.profile.total_events} events"
        )
        if s.profile.is_tor_exit:
            activity += " · TOR"
        table.add_row(
            sev_icon.get(s.severity, "•"),
            f"[bold {col}]{s.total_score}[/bold {col}]",
            f"[{col}]{s.severity}[/{col}]",
            s.ip,
            det_str,
            activity,
        )

    console.print(table)
    console.print()

    # Detector firing stats
    if report.detector_stats:
        stat_table = Table(
            box=box.SIMPLE, border_style="dim", header_style="bold dim",
            title="[bold]Detector firing summary[/bold]",
            title_justify="left", padding=(0, 1),
        )
        stat_table.add_column("ID", width=6)
        stat_table.add_column("Detector", min_width=24)
        stat_table.add_column("Fired on", justify="right", width=10)

        det_names = {c.detector_id: c.detector_name for c in DETECTOR_CLASSES}
        det_names["D8"] = "DistributedScanDetector"
        for did in sorted(report.detector_stats.keys()):
            stat_table.add_row(
                did,
                det_names.get(did, did),
                f"[bold]{report.detector_stats[did]}[/bold] IPs",
            )
        console.print(stat_table)
        console.print()

    # Top suspect detail
    if report.suspects:
        top = report.suspects[0]
        console.print(Panel(
            top.narrative + "\n\n" +
            "[dim]Findings:[/dim]\n" +
            "\n".join(
                f"  • [{SEV_COLORS.get(top.severity, 'white')}]"
                f"[{f.detector_id}][/{SEV_COLORS.get(top.severity, 'white')}] "
                f"{f.evidence}" for f in top.findings
            ),
            title=f"[bold]Highest-scoring suspect: {top.ip}[/bold]",
            border_style=SEV_COLORS.get(top.severity, "white"),
            padding=(1, 2),
        ))


# ─────────────────────────────────────────────────────────────
# OUTPUT — Exports
# ─────────────────────────────────────────────────────────────

def _serialize_report(report: AnalysisReport) -> dict:
    """Convert to JSON-safe nested dict."""
    def _safe(o):
        if isinstance(o, set):
            return sorted(list(o))
        if isinstance(o, datetime.datetime):
            return o.isoformat()
        if dataclasses.is_dataclass(o):
            return {k: _safe(v) for k, v in asdict(o).items()}
        if isinstance(o, dict):
            return {k: _safe(v) for k, v in o.items()}
        if isinstance(o, list):
            return [_safe(x) for x in o]
        return o

    return _safe(asdict(report))


def export_json(report: AnalysisReport, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"ninjadetect_{_safe_label(Path(report.input_path).stem)}_{_ts()}.json"
    path.write_text(json.dumps(_serialize_report(report), indent=2,
                               ensure_ascii=False, default=str),
                    encoding="utf-8")
    console.print(f"[green]✓[/green] JSON → [bold]{path}[/bold]")
    return path


def export_csv(report: AnalysisReport, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"ninjadetect_{_safe_label(Path(report.input_path).stem)}_{_ts()}.csv"
    fields = ["ip","score","severity","detectors","first_seen","last_seen",
              "duration_sec","unique_ports","unique_targets","total_events",
              "is_tor_exit","narrative"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for s in report.suspects:
            w.writerow({
                "ip":             s.ip,
                "score":          s.total_score,
                "severity":       s.severity,
                "detectors":      "|".join(sorted({f.detector_id for f in s.findings})),
                "first_seen":     s.first_seen_iso,
                "last_seen":      s.last_seen_iso,
                "duration_sec":   round(s.profile.duration_seconds, 1),
                "unique_ports":   len(s.profile.unique_dest_ports),
                "unique_targets": len(s.profile.unique_dest_ips),
                "total_events":   s.profile.total_events,
                "is_tor_exit":    s.profile.is_tor_exit,
                "narrative":      s.narrative.replace("\n", " "),
            })
    console.print(f"[green]✓[/green] CSV  → [bold]{path}[/bold]")
    return path


def export_html(report: AnalysisReport, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"ninjadetect_{_safe_label(Path(report.input_path).stem)}_{_ts()}.html"
    path.write_text(_render_html(report), encoding="utf-8")
    console.print(f"[green]✓[/green] HTML → [bold]{path}[/bold]")
    console.print("[dim]   Open in browser for interactive view[/dim]")
    return path


def _esc(s: Any) -> str:
    """HTML escape any value."""
    return html_lib.escape(str(s if s is not None else ""), quote=True)


def _render_html(report: AnalysisReport) -> str:
    """Render a self-contained dark-theme HTML report with charts."""
    # Severity counts
    sev_count: dict[str, int] = Counter(s.severity for s in report.suspects)
    detector_counts = dict(report.detector_stats)

    # Per-IP timeline series (hourly buckets)
    timeline_series = _build_timeline_series(report.suspects)

    # Per-suspect cards
    suspect_cards_html = ""
    for s in report.suspects:
        sev_hex = SEV_HEX.get(s.severity, "#64748b")
        findings_html = "".join(
            f"""<li>
              <span class="d-tag" style="background:{sev_hex}22;color:{sev_hex};
                border:1px solid {sev_hex}44">{_esc(f.detector_id)}</span>
              <strong>{_esc(f.detector_name)}</strong>
              <span class="d-score">+{_esc(f.score)}</span>
              <div class="d-evidence">{_esc(f.evidence)}</div>
            </li>"""
            for f in s.findings
        )

        ports_preview = ", ".join(
            str(p) for p in sorted(s.profile.unique_dest_ports)[:15]
        )
        if len(s.profile.unique_dest_ports) > 15:
            ports_preview += "…"

        suspect_cards_html += f"""
        <div class="suspect-card" data-severity="{_esc(s.severity)}" data-ip="{_esc(s.ip)}">
          <div class="suspect-header">
            <div class="suspect-ip">
              <span class="sev-badge" style="background:{sev_hex};color:#fff">
                {_esc(s.severity)}
              </span>
              <span class="ip-text">{_esc(s.ip)}</span>
              {' <span class="tor-badge" title="Tor exit relay">🧅 TOR</span>' if s.profile.is_tor_exit else ''}
            </div>
            <div class="suspect-score">
              <span class="score-num" style="color:{sev_hex}">{_esc(s.total_score)}</span>
              <span class="score-label">/100</span>
            </div>
          </div>
          <div class="suspect-narrative">{_esc(s.narrative)}</div>
          <div class="suspect-stats">
            <span><strong>{len(s.profile.unique_dest_ports)}</strong> ports</span>
            <span><strong>{len(s.profile.unique_dest_ips)}</strong> targets</span>
            <span><strong>{s.profile.total_events}</strong> events</span>
            <span><strong>{s.profile.duration_seconds/60:.0f}</strong> min</span>
          </div>
          <div class="suspect-ports">
            <span class="dim">Ports touched:</span>
            <code>{_esc(ports_preview)}</code>
          </div>
          <ul class="findings-list">{findings_html}</ul>
        </div>"""

    # Detector stats chart data
    det_names_map = {c.detector_id: c.detector_name for c in DETECTOR_CLASSES}
    det_names_map["D8"] = "DistributedScanDetector"

    det_chart_labels = json.dumps([
        f"{did}: {det_names_map.get(did, did)[:18]}"
        for did in sorted(detector_counts)
    ])
    det_chart_values = json.dumps([detector_counts[d] for d in sorted(detector_counts)])

    # Severity chart data
    sev_chart_labels = json.dumps(["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    sev_chart_values = json.dumps([sev_count.get(s, 0) for s in
                                   ("CRITICAL", "HIGH", "MEDIUM", "LOW")])
    sev_chart_colors = json.dumps([SEV_HEX[s] for s in
                                   ("CRITICAL", "HIGH", "MEDIUM", "LOW")])

    timeline_json = json.dumps(timeline_series)

    ts_human = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_findings = sum(len(s.findings) for s in report.suspects)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NinjaDetect — {_esc(Path(report.input_path).name)}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@700;800&display=swap');
:root {{
  --bg:#0a0c10; --bg2:#111318; --bg3:#1a1d24;
  --border:#2a2d35; --accent:#00b8ff; --accent2:#00ff9d;
  --text:#e2e8f0; --dim:#64748b;
  --crit:#DC2626; --high:#EA580C; --med:#EAB308; --low:#3B82F6;
}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--text);
     font-family:'JetBrains Mono',monospace;min-height:100vh;line-height:1.6}}

.header{{border-left:4px solid var(--accent);padding:1.5rem 2rem;background:var(--bg2);
        display:flex;align-items:center;justify-content:space-between;
        flex-wrap:wrap;gap:.75rem}}
.header h1{{font-family:'Syne',sans-serif;font-size:1.75rem;font-weight:800;
            color:var(--accent)}}
.header .meta{{color:var(--dim);font-size:.8rem;line-height:1.6}}
.header .meta strong{{color:var(--text)}}

.stats-bar{{display:flex;gap:.75rem;padding:1rem 2rem;background:var(--bg2);
            border-bottom:1px solid var(--border);flex-wrap:wrap}}
.stat-card{{background:var(--bg3);border:1px solid var(--border);border-radius:6px;
            padding:.75rem 1.25rem;text-align:center;min-width:110px;flex:1;max-width:200px}}
.stat-num{{font-family:'Syne',sans-serif;font-size:1.75rem;font-weight:800;
           color:var(--accent);display:block;line-height:1.1}}
.stat-label{{color:var(--dim);font-size:.65rem;text-transform:uppercase;letter-spacing:.5px}}

.charts-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));
              gap:1rem;padding:1.5rem 2rem;background:var(--bg)}}
.chart-card{{background:var(--bg2);border:1px solid var(--border);
             border-radius:8px;padding:1.25rem}}
.chart-card h3{{font-family:'Syne',sans-serif;color:var(--accent);
                font-size:.95rem;font-weight:700;margin-bottom:1rem;
                text-transform:uppercase;letter-spacing:1px}}
.chart-wrap{{height:240px;position:relative}}

.section{{padding:1.5rem 2rem}}
.section-title{{font-family:'Syne',sans-serif;font-size:1.1rem;font-weight:700;
                color:var(--accent);margin-bottom:1rem;padding-bottom:.5rem;
                border-bottom:1px solid var(--border);
                display:flex;align-items:center;justify-content:space-between}}

.filters{{display:flex;gap:.5rem;align-items:center}}
.filter-btn{{background:var(--bg3);border:1px solid var(--border);
             color:var(--text);padding:.35rem .85rem;border-radius:4px;
             cursor:pointer;font-family:inherit;font-size:.75rem;
             transition:all .15s}}
.filter-btn:hover,.filter-btn.active{{background:var(--accent);
                                       border-color:var(--accent);color:#000}}
.filter-input{{background:var(--bg2);border:1px solid var(--border);
               color:var(--text);padding:.35rem .85rem;border-radius:4px;
               font-family:inherit;font-size:.75rem;min-width:200px}}
.filter-input:focus{{outline:none;border-color:var(--accent)}}

.suspects-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(500px,1fr));
                gap:1rem;margin-top:1rem}}
.suspect-card{{background:var(--bg2);border:1px solid var(--border);
               border-radius:8px;padding:1.25rem;transition:transform .15s,
               border-color .15s}}
.suspect-card:hover{{transform:translateY(-2px);border-color:var(--accent)}}
.suspect-card[data-severity="CRITICAL"]{{border-left:4px solid var(--crit)}}
.suspect-card[data-severity="HIGH"]{{border-left:4px solid var(--high)}}
.suspect-card[data-severity="MEDIUM"]{{border-left:4px solid var(--med)}}
.suspect-card[data-severity="LOW"]{{border-left:4px solid var(--low)}}

.suspect-header{{display:flex;justify-content:space-between;align-items:flex-start;
                 gap:1rem;margin-bottom:.75rem}}
.suspect-ip{{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}}
.sev-badge{{padding:3px 10px;border-radius:3px;font-size:10px;
            font-weight:700;text-transform:uppercase;letter-spacing:.5px}}
.ip-text{{color:var(--accent);font-weight:700;font-size:1.05rem}}
.tor-badge{{background:#7c1d1d;color:#fca5a5;padding:2px 8px;
            border-radius:3px;font-size:10px;font-weight:700}}
.suspect-score{{text-align:right}}
.score-num{{font-family:'Syne',sans-serif;font-size:2rem;font-weight:800;
            line-height:1;display:block}}
.score-label{{color:var(--dim);font-size:.7rem}}

.suspect-narrative{{color:var(--text);font-size:.85rem;line-height:1.6;
                    margin:.5rem 0;padding:.5rem .75rem;background:var(--bg3);
                    border-radius:4px;border-left:2px solid var(--dim)}}
.suspect-stats{{display:flex;gap:1rem;margin:.75rem 0;
                font-size:.8rem;color:var(--dim);flex-wrap:wrap}}
.suspect-stats span{{display:flex;flex-direction:column}}
.suspect-stats strong{{color:var(--text);font-size:1.05rem}}
.suspect-ports{{font-size:.75rem;margin:.5rem 0;color:var(--dim)}}
.suspect-ports code{{color:var(--accent);background:var(--bg3);padding:1px 6px;
                     border-radius:3px;display:inline-block;margin-left:.5rem;
                     word-break:break-all}}

.findings-list{{list-style:none;margin-top:.75rem;
                border-top:1px solid var(--border);padding-top:.75rem}}
.findings-list li{{padding:.4rem 0;font-size:.8rem}}
.d-tag{{display:inline-block;padding:1px 6px;border-radius:3px;
        font-size:.65rem;font-weight:700;margin-right:.5rem}}
.d-score{{color:var(--accent);font-weight:700;margin-left:.5rem}}
.d-evidence{{color:var(--dim);font-size:.75rem;margin-top:.25rem;
             margin-left:1.75rem}}

.dim{{color:var(--dim)}}
.empty-state{{text-align:center;padding:3rem;color:var(--dim);
              background:var(--bg2);border-radius:8px;
              border:1px dashed var(--border)}}
.empty-state h3{{color:var(--accent2);margin-bottom:.5rem}}

.footer{{text-align:center;color:var(--dim);font-size:.7rem;
        padding:2rem;border-top:1px solid var(--border)}}

@media (max-width: 768px) {{
  .header{{padding:1rem;flex-direction:column;align-items:flex-start}}
  .stats-bar{{padding:.75rem 1rem}}
  .charts-grid,.section,.suspects-grid{{padding:1rem;grid-template-columns:1fr}}
}}
</style>
</head>
<body>

<div class="header">
  <div>
    <h1>🛡️ NinjaDetect</h1>
    <div class="meta">
      Input: <strong>{_esc(Path(report.input_path).name)}</strong>
      ({_esc(report.input_format)}) ·
      Scanned: {_esc(ts_human)} ·
      Duration: {_esc(f"{report.duration_seconds:.1f}")}s ·
      v{VERSION}
    </div>
  </div>
  <div class="meta">
    Catch the scanners your IDS missed.
  </div>
</div>

<div class="stats-bar">
  <div class="stat-card">
    <span class="stat-num">{_esc(f"{report.events_total:,}")}</span>
    <span class="stat-label">Events</span>
  </div>
  <div class="stat-card">
    <span class="stat-num">{_esc(f"{report.unique_ips:,}")}</span>
    <span class="stat-label">Unique IPs</span>
  </div>
  <div class="stat-card">
    <span class="stat-num" style="color:var(--crit)">{_esc(len(report.suspects))}</span>
    <span class="stat-label">Suspects</span>
  </div>
  <div class="stat-card">
    <span class="stat-num" style="color:var(--accent2)">{_esc(total_findings)}</span>
    <span class="stat-label">Findings</span>
  </div>
  <div class="stat-card">
    <span class="stat-num" style="color:var(--crit)">{_esc(sev_count.get('CRITICAL', 0))}</span>
    <span class="stat-label">Critical</span>
  </div>
  <div class="stat-card">
    <span class="stat-num" style="color:var(--high)">{_esc(sev_count.get('HIGH', 0))}</span>
    <span class="stat-label">High</span>
  </div>
</div>

{('<div class="charts-grid">' + '''
  <div class="chart-card">
    <h3>📊 Severity distribution</h3>
    <div class="chart-wrap"><canvas id="sevChart"></canvas></div>
  </div>
  <div class="chart-card">
    <h3>🎯 Detector firing rate</h3>
    <div class="chart-wrap"><canvas id="detChart"></canvas></div>
  </div>
  <div class="chart-card" style="grid-column:1/-1">
    <h3>⏱  Activity timeline (events per hour, top suspects)</h3>
    <div class="chart-wrap" style="height:280px"><canvas id="timelineChart"></canvas></div>
  </div>
''' + '</div>') if report.suspects else ''}

<div class="section">
  <div class="section-title">
    <span>🔴 Suspect IPs ({_esc(len(report.suspects))})</span>
    <div class="filters">
      <input class="filter-input" id="ipFilter" placeholder="Filter by IP…"
             oninput="filterCards()">
      <button class="filter-btn active" onclick="setSeverityFilter('ALL', this)">All</button>
      <button class="filter-btn" onclick="setSeverityFilter('CRITICAL', this)">Critical</button>
      <button class="filter-btn" onclick="setSeverityFilter('HIGH', this)">High</button>
      <button class="filter-btn" onclick="setSeverityFilter('MEDIUM', this)">Medium</button>
      <button class="filter-btn" onclick="setSeverityFilter('LOW', this)">Low</button>
    </div>
  </div>
  {('<div class="suspects-grid">' + suspect_cards_html + '</div>')
   if report.suspects
   else '<div class="empty-state"><h3>✓ No suspicious activity detected</h3><p>The log appears clean. No IP triggered enough behavioral signals to be flagged as a scanner.</p></div>'}
</div>

<div class="footer">
  NinjaDetect v{VERSION} &mdash; Day 43 of 100 Cybersecurity Apps in 100 Days &mdash;
  Built by Gonzabot
</div>

<script>
// ── Filters ──────────────────────────────────────────────────
let currentSeverity = 'ALL';

function setSeverityFilter(sev, btn) {{
  currentSeverity = sev;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  filterCards();
}}

function filterCards() {{
  const q = (document.getElementById('ipFilter').value || '').toLowerCase();
  document.querySelectorAll('.suspect-card').forEach(card => {{
    const sev = card.getAttribute('data-severity');
    const ip = card.getAttribute('data-ip').toLowerCase();
    const sevMatch = currentSeverity === 'ALL' || sev === currentSeverity;
    const ipMatch = !q || ip.includes(q);
    card.style.display = (sevMatch && ipMatch) ? '' : 'none';
  }});
}}

// ── Charts ───────────────────────────────────────────────────
Chart.defaults.color = '#94a3b8';
Chart.defaults.font.family = 'JetBrains Mono';
Chart.defaults.font.size = 11;

const sevLabels = {sev_chart_labels};
const sevValues = {sev_chart_values};
const sevColors = {sev_chart_colors};

if (document.getElementById('sevChart')) {{
  new Chart(document.getElementById('sevChart'), {{
    type: 'doughnut',
    data: {{
      labels: sevLabels,
      datasets: [{{
        data: sevValues,
        backgroundColor: sevColors,
        borderColor: '#111318',
        borderWidth: 3,
      }}]
    }},
    options: {{
      responsive: true,
      maintainAspectRatio: false,
      plugins: {{
        legend: {{ position: 'right', labels: {{ padding: 12, font: {{ size: 11 }} }} }},
      }}
    }}
  }});
}}

const detLabels = {det_chart_labels};
const detValues = {det_chart_values};

if (document.getElementById('detChart')) {{
  new Chart(document.getElementById('detChart'), {{
    type: 'bar',
    data: {{
      labels: detLabels,
      datasets: [{{
        label: 'IPs flagged',
        data: detValues,
        backgroundColor: '#00b8ff',
        borderColor: '#00b8ff',
        borderRadius: 4,
      }}]
    }},
    options: {{
      responsive: true,
      maintainAspectRatio: false,
      plugins: {{ legend: {{ display: false }} }},
      scales: {{
        x: {{ ticks: {{ color: '#94a3b8' }}, grid: {{ color: '#2a2d35' }} }},
        y: {{ beginAtZero: true, ticks: {{ stepSize: 1, color: '#94a3b8' }},
              grid: {{ color: '#2a2d35' }} }},
      }}
    }}
  }});
}}

const timelineData = {timeline_json};

if (document.getElementById('timelineChart') && timelineData.datasets.length > 0) {{
  new Chart(document.getElementById('timelineChart'), {{
    type: 'line',
    data: timelineData,
    options: {{
      responsive: true,
      maintainAspectRatio: false,
      interaction: {{ mode: 'index', intersect: false }},
      plugins: {{
        legend: {{ position: 'bottom', labels: {{ padding: 10, font: {{ size: 10 }} }} }},
      }},
      scales: {{
        x: {{ ticks: {{ color: '#94a3b8', maxRotation: 45 }},
              grid: {{ color: '#2a2d35' }} }},
        y: {{ beginAtZero: true, ticks: {{ color: '#94a3b8' }},
              grid: {{ color: '#2a2d35' }},
              title: {{ display: true, text: 'Events',
                       color: '#94a3b8' }} }},
      }}
    }}
  }});
}}
</script>

</body></html>"""


def _build_timeline_series(suspects: list[SuspectIP], top_n: int = 5) -> dict:
    """Build per-IP hourly histogram for the timeline chart."""
    if not suspects:
        return {"labels": [], "datasets": []}

    # Pick top N by score
    top = suspects[:top_n]

    # Find global time range
    all_ts: list[float] = []
    for s in top:
        all_ts.extend(s.profile.timestamps)
    if not all_ts:
        return {"labels": [], "datasets": []}

    t_min = min(all_ts)
    t_max = max(all_ts)
    bucket_size = max(60.0, (t_max - t_min) / 30.0)   # ~30 buckets

    # Build buckets
    n_buckets = max(1, int((t_max - t_min) / bucket_size) + 1)
    labels = []
    for i in range(n_buckets):
        center = t_min + i * bucket_size
        labels.append(
            datetime.datetime.fromtimestamp(center).strftime("%m-%d %H:%M")
        )

    palette = ["#00b8ff", "#00ff9d", "#EA580C", "#DC2626", "#EAB308"]
    datasets = []
    for i, s in enumerate(top):
        buckets = [0] * n_buckets
        for t in s.profile.timestamps:
            idx = min(n_buckets - 1, int((t - t_min) / bucket_size))
            buckets[idx] += 1
        datasets.append({
            "label":           s.ip,
            "data":            buckets,
            "borderColor":     palette[i % len(palette)],
            "backgroundColor": palette[i % len(palette)] + "33",
            "borderWidth":     2,
            "fill":            False,
            "tension":         0.3,
            "pointRadius":     2,
        })

    return {"labels": labels, "datasets": datasets}


def do_export(report: AnalysisReport, fmt: str, out_dir: Path) -> None:
    if fmt in ("json", "all"): export_json(report, out_dir)
    if fmt in ("csv",  "all"): export_csv(report,  out_dir)
    if fmt in ("html", "all"): export_html(report, out_dir)


def prompt_export(report: AnalysisReport, out_dir: Path) -> None:
    if not report.suspects:
        return
    console.print(
        f"\n[dim]Export {len(report.suspects)} suspect(s)? "
        f"(j=JSON · c=CSV · h=HTML · a=All · n=Skip)[/dim]"
    )
    try:
        ch = input("  Choice [j/c/h/a/n]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return
    fmt = {"j":"json","c":"csv","h":"html","a":"all"}.get(ch)
    if fmt:
        do_export(report, fmt, out_dir)


# ─────────────────────────────────────────────────────────────
# MAIN / CLI
# ─────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        prog="ninjadetect",
        description="NinjaDetect — Catch the scanners your IDS missed.",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  ninjadetect.py --input /var/log/suricata/eve.json
  ninjadetect.py --input access.log --format nginx_combined --export html
  ninjadetect.py --input conn.log --format zeek --http-log http.log
  ninjadetect.py --pcap capture.pcap --since "24 hours ago"
  ninjadetect.py --input eve.json --since "7 days ago" --export all
  ninjadetect.py --input log.json --enable D1,D2,D6 --top 20
        """,
    )
    parser.add_argument("--input", "-i",
        help="Path to log file")
    parser.add_argument("--pcap",
        help="Path to PCAP file (requires scapy)")
    parser.add_argument("--format", "-f",
        choices=["auto","suricata","zeek","iptables","nginx_combined","apache","pcap"],
        default="auto",
        help="Input format (default: auto-detect)")
    parser.add_argument("--http-log",
        help="Zeek http.log (used to enrich conn.log with User-Agents)")
    parser.add_argument("--since",
        help='Filter events after this time (e.g. "7 days ago", "2026-05-01")')
    parser.add_argument("--until",
        help="Filter events before this time")
    parser.add_argument("--enable",
        help="Comma-separated detector IDs to run (e.g. D1,D2,D6)")
    parser.add_argument("--disable",
        help="Comma-separated detector IDs to skip")
    parser.add_argument("--whitelist",
        help="YAML file with trusted CIDRs (key: 'whitelist:')")
    parser.add_argument("--config",
        help="Config YAML to override default thresholds")
    parser.add_argument("--no-tor", action="store_true",
        help="Skip Tor exit cross-reference")
    parser.add_argument("--refresh-tor", action="store_true",
        help="Force refresh of Tor exit list cache")
    parser.add_argument("--export",
        choices=["json","csv","html","all"], default=None,
        help="Export format")
    parser.add_argument("--output", "-o",
        help=f"Reports directory (default: ./reports/)")
    parser.add_argument("--top", type=int, default=10,
        help="Number of top suspects to show in terminal (default: 10)")
    parser.add_argument("--quiet", "-q", action="store_true",
        help="Suppress banner")

    args = parser.parse_args()

    if not args.quiet:
        print_banner()

    # Determine input
    if args.pcap:
        input_path = Path(args.pcap)
        fmt = "pcap"
    elif args.input:
        input_path = Path(args.input)
        fmt = args.format
    else:
        console.print("[red][!] Either --input or --pcap is required[/red]")
        parser.print_help()
        return 2

    if not input_path.exists():
        console.print(f"[red][!] File not found: {input_path}[/red]")
        return 2

    if fmt == "auto":
        fmt = auto_detect_format(input_path)
        if fmt == "unknown":
            console.print(
                "[red][!] Could not auto-detect format. "
                "Please specify --format manually.[/red]"
            )
            return 2
        console.print(f"[dim]  Auto-detected format: [cyan]{fmt}[/cyan][/dim]")

    http_path = Path(args.http_log) if args.http_log else None

    out_dir = Path(args.output) if args.output else REPORTS_DIR

    try:
        report = run_analysis(input_path, fmt, args, http_path=http_path)
    except KeyboardInterrupt:
        console.print("\n[yellow]Aborted by user.[/yellow]")
        return 130
    except ValueError as e:
        console.print(f"[red][!] {e}[/red]")
        return 2
    except Exception as e:
        console.print(f"[red][!] Analysis failed: {e}[/red]")
        if "--verbose" in sys.argv:
            import traceback
            traceback.print_exc()
        return 2

    print_report_terminal(report, top_n=args.top)

    # Export
    if args.export:
        do_export(report, args.export, out_dir)
    elif report.suspects:
        prompt_export(report, out_dir)

    # Exit code
    return 1 if report.suspects else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)