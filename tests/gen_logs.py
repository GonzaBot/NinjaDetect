#!/usr/bin/env python3
"""Generate synthetic test logs covering all formats and edge cases."""
import json, random, datetime, pathlib, time

OUT = pathlib.Path(__file__).parent / "samples"
OUT.mkdir(exist_ok=True)

BASE = datetime.datetime(2026, 5, 18, 10, 0, 0)
SCANNER_IP   = "192.0.2.1"     # known scanner — should be flagged
CLEAN_IP     = "10.0.0.5"      # internal — should NOT be flagged
TOR_IP       = "199.249.230.101"  # in fallback Tor list

random.seed(42)

# ── 1. Suricata eve.json ──────────────────────────────────────────────────────
def suricata_event(ts, src, sport, dst, dport, ua=None):
    obj = {
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000000+0000"),
        "event_type": "flow",
        "src_ip": src, "src_port": sport,
        "dest_ip": dst, "dest_port": dport,
        "proto": "TCP",
    }
    if ua:
        obj["http"] = {"http_user_agent": ua, "url": "/index.html", "status": 200}
    return json.dumps(obj)

lines = []
# Scanner: slow scan over 40 ports in 90 minutes
for i in range(40):
    ts = BASE + datetime.timedelta(seconds=i * 135 + random.randint(-5, 5))
    lines.append(suricata_event(ts, SCANNER_IP, 40000 + i, "10.0.1.1", 1 + i))
# Clean internal IP: just a few connections
for i in range(3):
    ts = BASE + datetime.timedelta(seconds=i * 10)
    lines.append(suricata_event(ts, CLEAN_IP, 50000 + i, "10.0.1.2", 80))
# Tor exit doing web browsing (should get low-medium score)
for i in range(5):
    ts = BASE + datetime.timedelta(seconds=i * 30)
    lines.append(suricata_event(ts, TOR_IP, 30000 + i, "10.0.1.3", 443))

random.shuffle(lines)
(OUT / "test_suricata.json").write_text("\n".join(lines), encoding="utf-8")
print(f"[+] test_suricata.json  ({len(lines)} events)")

# ── 2. nginx combined ─────────────────────────────────────────────────────────
UAS = [
    "Mozilla/5.0 (compatible; Googlebot/2.1)",
    "Mozilla/5.0 (X11; Linux x86_64)",
    "curl/7.68.0",
    "python-requests/2.28.0",
    "Nikto/2.1.6",
    "sqlmap/1.7",
]
nginx_lines = []
# UA rotation scanner
for i in range(30):
    ts = BASE + datetime.timedelta(seconds=i * 60)
    ua = UAS[i % len(UAS)]
    ts_fmt = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    nginx_lines.append(
        f'192.0.2.99 - - [{ts_fmt}] "GET /admin HTTP/1.1" 404 512 "-" "{ua}"'
    )
# Clean IP
for i in range(5):
    ts = BASE + datetime.timedelta(seconds=i * 300)
    ts_fmt = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    nginx_lines.append(
        f'10.0.0.5 - - [{ts_fmt}] "GET / HTTP/1.1" 200 1024 "-" "Mozilla/5.0"'
    )
(OUT / "test_nginx.log").write_text("\n".join(nginx_lines), encoding="utf-8")
print(f"[+] test_nginx.log      ({len(nginx_lines)} events)")

# ── 3. iptables syslog ────────────────────────────────────────────────────────
ipt_lines = []
months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
for i in range(50):
    ts = BASE + datetime.timedelta(seconds=i * 60)
    mon = months[ts.month - 1]
    day = str(ts.day).rjust(2)
    hms = ts.strftime("%H:%M:%S")
    src = "192.0.2.50"
    spt = 1024 + i
    dpt = i + 1
    ipt_lines.append(
        f"{mon} {day} {hms} fw kernel: [1234.5] NINJADROP IN=eth0 OUT= "
        f"SRC={src} DST=10.0.0.1 LEN=40 TTL=64 PROTO=TCP SPT={spt} DPT={dpt} SYN"
    )
(OUT / "test_iptables.log").write_text("\n".join(ipt_lines), encoding="utf-8")
print(f"[+] test_iptables.log   ({len(ipt_lines)} events)")

# ── 4. Zeek conn.log ──────────────────────────────────────────────────────────
zeek_header = """#separator \\x09
#set_separator\t,
#empty_field\t(empty)
#unset_field\t-
#path\tconn
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tconn_state\torig_bytes
"""
zeek_lines = [zeek_header.strip()]
ts_epoch = BASE.timestamp()
for i in range(60):
    t = ts_epoch + i * 90 + random.uniform(-5, 5)
    uid = f"C{i:06d}"
    sport = 32768 + i        # low ephemeral range → D5
    dport = i + 1
    state = "S0"             # SYN-only → D7
    zeek_lines.append(
        f"{t:.6f}\t{uid}\t192.0.2.200\t{sport}\t10.0.1.5\t{dport}\ttcp\t{state}\t0"
    )
(OUT / "test_zeek.log").write_text("\n".join(zeek_lines), encoding="utf-8")
print(f"[+] test_zeek.log       ({len(zeek_lines)} events)")

# ── 5. Distributed scan (multiple /24 IPs, iptables format — has DST) ─────────
months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
dist_lines = []
# 5 IPs in 192.0.2.0/24 each scanning complementary port blocks of same target
for peer in range(5):
    peer_ip = f"192.0.2.{100 + peer}"
    for p in range(20):
        port = peer * 20 + p + 1
        ts = BASE + datetime.timedelta(seconds=peer * 120 + p * 5)
        mon = months[ts.month - 1]
        day = str(ts.day).rjust(2)
        hms = ts.strftime("%H:%M:%S")
        dist_lines.append(
            f"{mon} {day} {hms} fw kernel: [1.0] NINJADROP IN=eth0 OUT= "
            f"SRC={peer_ip} DST=10.0.1.10 LEN=40 TTL=64 PROTO=TCP "
            f"SPT={40000+p} DPT={port} SYN"
        )
(OUT / "test_distributed.log").write_text("\n".join(dist_lines), encoding="utf-8")
print(f"[+] test_distributed.log ({len(dist_lines)} events)")

print("\nAll sample logs written to tests/samples/")
