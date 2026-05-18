#!/usr/bin/env python3
"""
NinjaDetect Web Dashboard — Local Flask app

Wraps the ninjadetect.py engine in a friendly web UI:
  • Drag & drop log files
  • Configure thresholds and filters in the browser
  • Interactive charts + drill-down per IP
  • All local — no data leaves your machine

Run:
  python ninjadetect_web.py
  
Then open http://127.0.0.1:5000 (auto-opens by default).
"""

from __future__ import annotations
import os, sys, io, json, time, threading, webbrowser, tempfile
import datetime, dataclasses
from pathlib import Path
from typing import Optional

try:
    from flask import (
        Flask, request, jsonify, render_template_string,
        send_from_directory, abort,
    )
except ImportError:
    print("[!] Missing dependency: flask")
    print("    Install: pip install flask")
    sys.exit(1)

# Import the engine
SCRIPT_DIR = Path(__file__).parent.resolve()
sys.path.insert(0, str(SCRIPT_DIR))

try:
    import Ninjadetect as nd
except ImportError as e:
    print(f"[!] Could not import Ninjadetect.py from {SCRIPT_DIR}")
    print(f"    Make sure Ninjadetect.py is in the same directory.")
    print(f"    Error: {e}")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────────────────────

HOST = "127.0.0.1"
PORT = 5000

UPLOAD_DIR  = Path(tempfile.gettempdir()) / "ninjadetect_uploads"
REPORTS_DIR = SCRIPT_DIR / "reports"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTS = {".json", ".log", ".txt", ".pcap", ".pcapng"}
MAX_FILE_SIZE = 500 * 1024 * 1024   # 500 MB

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE

# In-memory job results
JOBS: dict[str, dict] = {}


# ─────────────────────────────────────────────────────────────
# HTML TEMPLATE
# ─────────────────────────────────────────────────────────────

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NinjaDetect Dashboard</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@700;800&display=swap');

:root {
  --bg:#0a0c10; --bg2:#111318; --bg3:#1a1d24; --bg4:#252832;
  --border:#2a2d35; --accent:#00b8ff; --accent2:#00ff9d;
  --text:#e2e8f0; --dim:#64748b;
  --crit:#DC2626; --high:#EA580C; --med:#EAB308; --low:#3B82F6;
  --sidebar-w: 300px;
  --fs-base: 14px;
}
*{box-sizing:border-box;margin:0;padding:0}
html{font-size:var(--fs-base)}
body{
  background:var(--bg);color:var(--text);
  font-family:'JetBrains Mono',monospace;
  min-height:100vh;line-height:1.6;
  display:flex;flex-direction:column;
}

/* ── HEADER ──────────────────────────────────────────────── */
.header{
  border-left:4px solid var(--accent);
  padding:.875rem 1.5rem;
  background:var(--bg2);
  display:flex;align-items:center;justify-content:space-between;
  flex-wrap:wrap;gap:.5rem;
  position:sticky;top:0;z-index:50;
  flex-shrink:0;
}
.header h1{font-family:'Syne',sans-serif;font-size:1.25rem;font-weight:800;
           color:var(--accent);white-space:nowrap}
.header h1 .ico{font-size:1.3rem;margin-right:.4rem}
.header .meta{color:var(--dim);font-size:.8rem;line-height:1.4}
.header .meta strong{color:var(--text)}

/* ── LAYOUT ──────────────────────────────────────────────── */
.layout{
  display:grid;
  grid-template-columns:var(--sidebar-w) 1fr;
  flex:1;
  min-height:0;
}
.sidebar{
  background:var(--bg2);
  border-right:1px solid var(--border);
  padding:1.25rem;
  overflow-y:auto;
  position:sticky;
  top:0;
  height:100vh;
}
.main{padding:1.25rem 1.5rem;overflow-x:hidden;min-width:0}

@media (max-width:960px){
  :root{--sidebar-w:260px}
}
@media (max-width:768px){
  .layout{grid-template-columns:1fr}
  .sidebar{position:static;height:auto;border-right:none;
           border-bottom:1px solid var(--border)}
}

/* ── SIDEBAR ─────────────────────────────────────────────── */
.section-title{
  font-family:'Syne',sans-serif;font-size:.75rem;font-weight:700;
  color:var(--accent);text-transform:uppercase;letter-spacing:1.5px;
  margin-bottom:.6rem;padding-bottom:.4rem;
  border-bottom:1px solid var(--border)
}
.section{margin-bottom:1.5rem}

/* Drop zone */
.dropzone{
  background:var(--bg3);border:2px dashed var(--border);border-radius:8px;
  padding:1.25rem 1rem;text-align:center;cursor:pointer;
  transition:all .15s;color:var(--dim)
}
.dropzone:hover,.dropzone.dragover{
  background:var(--bg4);border-color:var(--accent);color:var(--text)
}
.dropzone .icon{font-size:1.75rem;display:block;margin-bottom:.4rem}
.dropzone .label{font-size:.85rem;font-weight:700;color:var(--text)}
.dropzone .hint{font-size:.72rem;color:var(--dim);margin-top:.2rem}
.dropzone input[type=file]{display:none}
.file-info{margin-top:.5rem;padding:.5rem .75rem;background:var(--bg3);
           border-radius:4px;font-size:.78rem;border-left:3px solid var(--accent2);
           display:none;line-height:1.5}
.file-info.visible{display:block}
.file-info strong{color:var(--accent2)}

/* Form controls */
.field{margin-bottom:.65rem}
.field label{display:block;font-size:.72rem;color:var(--dim);
             text-transform:uppercase;letter-spacing:.5px;margin-bottom:.2rem}
.field input,.field select,.field textarea{
  width:100%;background:var(--bg3);border:1px solid var(--border);border-radius:4px;
  color:var(--text);padding:.45rem .65rem;font-family:inherit;font-size:.85rem;
  line-height:1.4
}
.field input:focus,.field select:focus{outline:none;border-color:var(--accent)}
.field .hint{font-size:.7rem;color:var(--dim);margin-top:.2rem}

/* Detector toggles */
.detectors-grid{display:grid;grid-template-columns:1fr 1fr;gap:.35rem}
.detector-toggle{display:flex;align-items:center;gap:.35rem;font-size:.78rem;
                 padding:.3rem .45rem;background:var(--bg3);border-radius:4px;
                 cursor:pointer;transition:background .1s;
                 border:1px solid transparent;user-select:none}
.detector-toggle:hover{background:var(--bg4)}
.detector-toggle input{cursor:pointer;accent-color:var(--accent);flex-shrink:0}
.detector-toggle input:checked + .det-label{color:var(--accent2)}
.det-label{flex:1;font-weight:700}

/* Buttons */
.btn{
  background:var(--accent);color:#000;border:none;border-radius:4px;
  padding:.65rem 1rem;font-family:inherit;font-weight:700;cursor:pointer;
  width:100%;transition:all .15s;font-size:.875rem
}
.btn:hover{background:#0ad}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn.secondary{background:var(--bg3);color:var(--text);border:1px solid var(--border)}
.btn.secondary:hover{background:var(--bg4)}

/* ── MAIN ────────────────────────────────────────────────── */
.welcome{text-align:center;padding:4rem 1rem;color:var(--dim)}
.welcome h2{font-family:'Syne',sans-serif;color:var(--accent);
            font-size:1.6rem;margin-bottom:.75rem}
.welcome p{max-width:520px;margin:0 auto .6rem;line-height:1.75;font-size:.9rem}

/* Stats bar */
.stats-bar{
  display:grid;
  grid-template-columns:repeat(auto-fit,minmax(100px,1fr));
  gap:.6rem;margin-bottom:1.25rem
}
.stat-card{
  background:var(--bg2);border:1px solid var(--border);border-radius:8px;
  padding:.75rem 1rem;text-align:center
}
.stat-num{
  font-family:'Syne',sans-serif;font-size:1.5rem;font-weight:800;
  color:var(--accent);display:block;line-height:1.1
}
.stat-label{
  color:var(--dim);font-size:.68rem;text-transform:uppercase;
  letter-spacing:.5px;margin-top:.15rem;display:block
}

/* Charts */
.charts{display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin-bottom:1.25rem}
.chart-card{background:var(--bg2);border:1px solid var(--border);
            border-radius:8px;padding:1rem 1.25rem}
.chart-card.full{grid-column:1/-1}
.chart-card h3{font-family:'Syne',sans-serif;color:var(--accent);
               font-size:.8rem;text-transform:uppercase;letter-spacing:1px;
               margin-bottom:.65rem}
.chart-wrap{height:220px;position:relative}
.chart-wrap.tall{height:260px}
@media (max-width:680px){.charts{grid-template-columns:1fr}}

/* Filters */
.filters-bar{display:flex;gap:.4rem;align-items:center;
             margin-bottom:1rem;flex-wrap:wrap}
.filter-btn{
  background:var(--bg3);border:1px solid var(--border);
  color:var(--text);padding:.35rem .8rem;border-radius:4px;
  cursor:pointer;font-family:inherit;font-size:.78rem;
  transition:all .15s;white-space:nowrap
}
.filter-btn:hover{background:var(--bg4)}
.filter-btn.active{background:var(--accent);border-color:var(--accent);color:#000}
.filter-input{
  background:var(--bg2);border:1px solid var(--border);
  color:var(--text);padding:.35rem .75rem;border-radius:4px;
  font-family:inherit;font-size:.78rem;flex:1;min-width:140px
}
.filter-input:focus{outline:none;border-color:var(--accent)}

/* Export buttons row */
.export-row{display:flex;gap:.4rem;flex-wrap:wrap;margin-left:auto}
.export-row .btn.secondary{width:auto;padding:.35rem .8rem;font-size:.78rem}

/* Suspect cards */
.suspects-grid{
  display:grid;
  grid-template-columns:repeat(auto-fill,minmax(min(100%,380px),1fr));
  gap:.875rem
}
.suspect-card{
  background:var(--bg2);border:1px solid var(--border);
  border-radius:8px;padding:1rem 1.125rem;cursor:pointer;
  transition:transform .15s,border-color .15s
}
.suspect-card:hover{transform:translateY(-2px);border-color:var(--accent)}
.suspect-card[data-sev="CRITICAL"]{border-left:4px solid var(--crit)}
.suspect-card[data-sev="HIGH"]    {border-left:4px solid var(--high)}
.suspect-card[data-sev="MEDIUM"]  {border-left:4px solid var(--med)}
.suspect-card[data-sev="LOW"]     {border-left:4px solid var(--low)}

.sus-header{display:flex;justify-content:space-between;align-items:flex-start;
            gap:.75rem;margin-bottom:.5rem}
.sus-ip{display:flex;align-items:center;gap:.4rem;flex-wrap:wrap;min-width:0}
.sev-badge{
  padding:2px 8px;border-radius:3px;font-size:.65rem;font-weight:700;
  text-transform:uppercase;letter-spacing:.5px;color:#fff;flex-shrink:0
}
.ip-text{color:var(--accent);font-weight:700;font-size:1rem;word-break:break-all}
.tor-badge{
  background:#7c1d1d;color:#fca5a5;padding:2px 7px;border-radius:3px;
  font-size:.65rem;font-weight:700;flex-shrink:0
}
.sus-score{text-align:right;flex-shrink:0}
.score-num{font-family:'Syne',sans-serif;font-size:1.75rem;font-weight:800;
           line-height:1;display:block}
.score-label{color:var(--dim);font-size:.68rem}

.sus-narrative{
  color:var(--text);font-size:.8rem;line-height:1.55;
  margin:.5rem 0;padding:.5rem .75rem;background:var(--bg3);
  border-radius:4px;border-left:2px solid var(--dim)
}
.sus-stats{display:flex;gap:.75rem;font-size:.78rem;color:var(--dim);
           margin:.45rem 0;flex-wrap:wrap}
.sus-stats span{display:flex;flex-direction:column;line-height:1.3}
.sus-stats strong{color:var(--text);font-size:.9rem}
.findings-list{list-style:none;margin-top:.5rem;
               border-top:1px solid var(--border);padding-top:.5rem}
.findings-list li{padding:.3rem 0;font-size:.78rem}
.d-tag{display:inline-block;padding:1px 6px;border-radius:3px;
       font-size:.65rem;font-weight:700;margin-right:.35rem}
.d-score{color:var(--accent);font-weight:700;margin-left:.35rem}
.d-evidence{color:var(--dim);font-size:.72rem;margin-top:.2rem;margin-left:1.5rem}

/* Loading */
.loading{text-align:center;padding:4rem 2rem;color:var(--dim)}
.loading .spin{display:inline-block;width:36px;height:36px;
               border:3px solid var(--border);border-top-color:var(--accent);
               border-radius:50%;animation:spin 1s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.loading p{margin-top:1rem;font-size:.875rem}
.loading .status{color:var(--accent2);margin-top:.5rem;font-size:.78rem}

.empty{text-align:center;padding:3rem 2rem;color:var(--dim);background:var(--bg2);
       border-radius:8px;border:1px dashed var(--border)}
.empty h3{color:var(--accent2);margin-bottom:.5rem;font-size:1rem}

/* Modal */
.modal-backdrop{position:fixed;inset:0;background:rgba(0,0,0,.85);
                z-index:100;display:none;align-items:center;justify-content:center;
                padding:1rem}
.modal-backdrop.visible{display:flex}
.modal{background:var(--bg2);border:1px solid var(--border);border-radius:12px;
       max-width:860px;width:100%;max-height:90vh;overflow-y:auto;
       padding:1.5rem 1.75rem}
.modal-header{display:flex;justify-content:space-between;align-items:center;
              margin-bottom:1rem;padding-bottom:.75rem;border-bottom:1px solid var(--border);
              gap:1rem}
.modal-header h2{font-family:'Syne',sans-serif;color:var(--accent);font-size:1.2rem;
                 min-width:0;word-break:break-all}
.modal-close{background:none;border:none;color:var(--dim);font-size:1.5rem;
             cursor:pointer;line-height:1;flex-shrink:0;padding:0 .25rem}
.modal-close:hover{color:var(--text)}
.modal section{margin-bottom:1.25rem}
.modal h3{font-family:'Syne',sans-serif;color:var(--accent);font-size:.8rem;
          text-transform:uppercase;letter-spacing:1px;margin-bottom:.5rem}
.modal table{width:100%;border-collapse:collapse;font-size:.82rem}
.modal th,.modal td{padding:7px 10px;text-align:left;
                    border-bottom:1px solid var(--border)}
.modal th{color:var(--dim);font-weight:700;text-transform:uppercase;
          font-size:.68rem;letter-spacing:.5px}
.kv-grid{display:grid;grid-template-columns:auto 1fr;gap:.4rem 1.2rem;
         font-size:.82rem}
.kv-grid dt{color:var(--dim);font-weight:700}
.kv-grid dd{color:var(--text);word-break:break-all}
.ports-list{display:flex;flex-wrap:wrap;gap:.3rem;margin-top:.4rem}
.port-tag{background:var(--bg3);border:1px solid var(--border);border-radius:3px;
          padding:2px 7px;font-size:.72rem;color:var(--accent)}

/* Toast */
.toast{position:fixed;bottom:1.25rem;right:1.25rem;background:var(--bg2);
       border-left:4px solid var(--accent2);padding:.75rem 1.1rem;
       border-radius:6px;color:var(--text);font-size:.82rem;
       box-shadow:0 4px 20px rgba(0,0,0,.6);z-index:200;
       transform:translateX(130%);transition:transform .3s}
.toast.visible{transform:translateX(0)}
.toast.error{border-left-color:var(--crit)}

.dim{color:var(--dim)}
</style>
</head>
<body>

<div class="header">
  <h1><span class="ico">🛡️</span>NinjaDetect</h1>
  <div class="meta">
    Local Dashboard · <strong>v{{ version }}</strong> ·
    Catch the scanners your IDS missed
  </div>
</div>

<div class="layout">

<!-- ── SIDEBAR ────────────────────────────────────────────── -->
<aside class="sidebar">
  <div class="section">
    <div class="section-title">📁 Log Source</div>
    <label for="fileInput" class="dropzone" id="dropzone">
      <span class="icon">📥</span>
      <span class="label">Drop log file here</span>
      <span class="hint">or click to browse</span>
      <input type="file" id="fileInput" accept=".json,.log,.txt,.pcap,.pcapng">
    </label>
    <div class="file-info" id="fileInfo"></div>
  </div>

  <div class="section">
    <div class="section-title">⚙️ Format & Filters</div>
    <div class="field">
      <label>Log format</label>
      <select id="formatSel">
        <option value="auto">Auto-detect</option>
        <option value="suricata">Suricata eve.json</option>
        <option value="zeek">Zeek conn.log</option>
        <option value="iptables">iptables syslog</option>
        <option value="nginx_combined">nginx combined</option>
        <option value="apache">Apache combined</option>
        <option value="pcap">PCAP (needs scapy)</option>
      </select>
    </div>
    <div class="field">
      <label>Since (optional)</label>
      <input type="text" id="sinceInput" placeholder="e.g. 7 days ago">
      <div class="hint">"24 hours ago", "2026-05-01", or ISO timestamp</div>
    </div>
    <div class="field">
      <label>Top N suspects</label>
      <input type="number" id="topN" value="50" min="1" max="500">
    </div>
  </div>

  <div class="section">
    <div class="section-title">🎯 Detectors</div>
    <div class="detectors-grid" id="detectorsGrid"></div>
  </div>

  <div class="section">
    <div class="section-title">🌐 Tor cross-ref</div>
    <label class="detector-toggle" style="display:flex">
      <input type="checkbox" id="useTor" checked>
      <span class="det-label">Check Tor exits</span>
    </label>
    <div class="hint" style="font-size:.65rem;color:var(--dim);margin-top:.3rem">
      Fetches public Tor exit list (cached 24h)
    </div>
  </div>

  <div class="section">
    <button class="btn" id="analyzeBtn" disabled>🔍 Analyze</button>
  </div>
</aside>

<!-- ── MAIN AREA ──────────────────────────────────────────── -->
<main class="main" id="main">
  <div class="welcome" id="welcome">
    <h2>🛡️ Welcome to NinjaDetect</h2>
    <p>Drag a log file into the sidebar — Suricata, Zeek, iptables, nginx or Apache — and click <strong>Analyze</strong>.</p>
    <p class="dim">All analysis runs locally. Your logs never leave this machine.</p>
  </div>
</main>

</div>

<!-- ── MODAL ──────────────────────────────────────────────── -->
<div class="modal-backdrop" id="modal" onclick="if(event.target===this)closeModal()">
  <div class="modal" id="modalContent"></div>
</div>

<!-- ── TOAST ──────────────────────────────────────────────── -->
<div class="toast" id="toast"></div>

<script>
// ── State ─────────────────────────────────────────────────
const STATE = {
  uploadId: null,
  filename: null,
  detectors: {{ detectors_json | safe }},
  enabled: new Set({{ default_enabled | safe }}),
  result: null,
  charts: {},
  filterSev: 'ALL',
  filterText: '',
};

// ── Helpers ────────────────────────────────────────────────
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

function escapeHtml(s){
  if (s === null || s === undefined) return '';
  return String(s).replace(/[&<>"']/g, c => ({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  }[c]));
}

function toast(msg, isError){
  const t = $('#toast');
  t.textContent = msg;
  t.classList.toggle('error', !!isError);
  t.classList.add('visible');
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => t.classList.remove('visible'), 4000);
}

// ── Detector toggles ──────────────────────────────────────
function buildDetectorGrid(){
  const grid = $('#detectorsGrid');
  grid.innerHTML = '';
  STATE.detectors.forEach(d => {
    const lbl = document.createElement('label');
    lbl.className = 'detector-toggle';
    lbl.title = d.name;
    const ck = STATE.enabled.has(d.id) ? 'checked' : '';
    lbl.innerHTML = `<input type="checkbox" data-did="${d.id}" ${ck}>
                     <span class="det-label">${d.id}</span>`;
    lbl.querySelector('input').addEventListener('change', e => {
      if (e.target.checked) STATE.enabled.add(d.id);
      else STATE.enabled.delete(d.id);
    });
    grid.appendChild(lbl);
  });
}

// ── File upload ───────────────────────────────────────────
const dz = $('#dropzone');
const fi = $('#fileInput');

['dragover','dragenter'].forEach(ev => {
  dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add('dragover'); });
});
['dragleave','drop'].forEach(ev => {
  dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove('dragover'); });
});
dz.addEventListener('drop', e => {
  if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
});
fi.addEventListener('change', e => {
  if (e.target.files.length) handleFile(e.target.files[0]);
});

async function handleFile(file){
  if (file.size > 500 * 1024 * 1024){
    toast('File too large (max 500MB)', true);
    return;
  }
  const info = $('#fileInfo');
  info.classList.add('visible');
  info.innerHTML = `<strong>Uploading…</strong> ${escapeHtml(file.name)} `
                 + `(${(file.size/1024/1024).toFixed(1)} MB)`;
  $('#analyzeBtn').disabled = true;

  const fd = new FormData();
  fd.append('file', file);
  try {
    const r = await fetch('/api/upload', { method:'POST', body: fd });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'Upload failed');
    STATE.uploadId = data.upload_id;
    STATE.filename = file.name;
    info.innerHTML = `<strong>Ready:</strong> ${escapeHtml(file.name)}<br>`
                   + `<span class="dim">Detected: ${escapeHtml(data.detected_format)}</span>`;
    if (data.detected_format !== 'unknown') {
      $('#formatSel').value = data.detected_format;
    }
    $('#analyzeBtn').disabled = false;
    toast('File uploaded — ready to analyze');
  } catch (err) {
    info.innerHTML = `<strong style="color:var(--crit)">Error:</strong> ${escapeHtml(err.message)}`;
    toast(err.message, true);
  }
}

// ── Analyze ───────────────────────────────────────────────
$('#analyzeBtn').addEventListener('click', async () => {
  if (!STATE.uploadId){ toast('Upload a log file first', true); return; }
  if (STATE.enabled.size === 0){ toast('Enable at least one detector', true); return; }

  const main = $('#main');
  main.innerHTML = `<div class="loading">
    <div class="spin"></div>
    <p>Analyzing ${escapeHtml(STATE.filename)}…</p>
    <div class="status" id="loadingStatus">Starting…</div>
  </div>`;

  const body = {
    upload_id: STATE.uploadId,
    format:    $('#formatSel').value,
    since:     $('#sinceInput').value.trim(),
    top_n:     parseInt($('#topN').value) || 50,
    enabled:   Array.from(STATE.enabled),
    no_tor:    !$('#useTor').checked,
  };

  try {
    const r = await fetch('/api/analyze', {
      method:'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(body),
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'Analysis failed');
    STATE.result = data;
    renderResults();
    toast(`Analysis complete: ${data.suspects.length} suspect(s)`);
  } catch (err) {
    main.innerHTML = `<div class="empty">
      <h3 style="color:var(--crit)">Analysis failed</h3>
      <p>${escapeHtml(err.message)}</p>
    </div>`;
    toast(err.message, true);
  }
});

// ── Render results ────────────────────────────────────────
function renderResults(){
  const r = STATE.result;
  const main = $('#main');
  const sevCount = {CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0};
  r.suspects.forEach(s => { sevCount[s.severity] = (sevCount[s.severity]||0)+1; });
  const totalFindings = r.suspects.reduce((acc,s) => acc + s.findings.length, 0);

  main.innerHTML = `
    <div class="stats-bar">
      <div class="stat-card">
        <span class="stat-num">${r.events_total.toLocaleString()}</span>
        <span class="stat-label">Events</span>
      </div>
      <div class="stat-card">
        <span class="stat-num">${r.unique_ips.toLocaleString()}</span>
        <span class="stat-label">Unique IPs</span>
      </div>
      <div class="stat-card">
        <span class="stat-num" style="color:var(--crit)">${r.suspects.length}</span>
        <span class="stat-label">Suspects</span>
      </div>
      <div class="stat-card">
        <span class="stat-num" style="color:var(--accent2)">${totalFindings}</span>
        <span class="stat-label">Findings</span>
      </div>
      <div class="stat-card">
        <span class="stat-num" style="color:var(--crit)">${sevCount.CRITICAL}</span>
        <span class="stat-label">Critical</span>
      </div>
      <div class="stat-card">
        <span class="stat-num" style="color:var(--high)">${sevCount.HIGH}</span>
        <span class="stat-label">High</span>
      </div>
      <div class="stat-card">
        <span class="stat-num">${r.duration_seconds.toFixed(1)}s</span>
        <span class="stat-label">Duration</span>
      </div>
    </div>

    ${r.suspects.length > 0 ? `
    <div class="charts">
      <div class="chart-card">
        <h3>📊 Severity distribution</h3>
        <div class="chart-wrap"><canvas id="sevChart"></canvas></div>
      </div>
      <div class="chart-card">
        <h3>🎯 Detector firing rate</h3>
        <div class="chart-wrap"><canvas id="detChart"></canvas></div>
      </div>
      <div class="chart-card full">
        <h3>⏱  Activity timeline (top suspects)</h3>
        <div class="chart-wrap tall"><canvas id="timelineChart"></canvas></div>
      </div>
    </div>` : ''}

    <h3 class="section-title">🔴 Suspect IPs (${r.suspects.length})</h3>
    <div class="filters-bar">
      <input class="filter-input" id="filterInput" placeholder="Filter by IP…">
      <button class="filter-btn active" data-sev="ALL">All</button>
      <button class="filter-btn" data-sev="CRITICAL">Critical (${sevCount.CRITICAL})</button>
      <button class="filter-btn" data-sev="HIGH">High (${sevCount.HIGH})</button>
      <button class="filter-btn" data-sev="MEDIUM">Medium (${sevCount.MEDIUM})</button>
      <button class="filter-btn" data-sev="LOW">Low (${sevCount.LOW})</button>
      <div class="export-row">
        <button class="btn secondary" onclick="exportReport('json')">JSON</button>
        <button class="btn secondary" onclick="exportReport('csv')">CSV</button>
        <button class="btn secondary" onclick="exportReport('html')">HTML</button>
      </div>
    </div>
    <div id="suspectsContainer"></div>
  `;

  if (r.suspects.length > 0) {
    drawCharts(sevCount);
  }
  renderSuspects();
  attachFilters();
}

function drawCharts(sevCount){
  Chart.defaults.color = '#94a3b8';
  Chart.defaults.font.family = 'JetBrains Mono';
  Chart.defaults.font.size = 11;
  Object.values(STATE.charts).forEach(c => c && c.destroy());

  // Severity doughnut
  const sevColors = {CRITICAL:'#DC2626', HIGH:'#EA580C', MEDIUM:'#EAB308', LOW:'#3B82F6'};
  STATE.charts.sev = new Chart($('#sevChart'), {
    type:'doughnut',
    data:{
      labels:['CRITICAL','HIGH','MEDIUM','LOW'],
      datasets:[{
        data:[sevCount.CRITICAL,sevCount.HIGH,sevCount.MEDIUM,sevCount.LOW],
        backgroundColor:[sevColors.CRITICAL,sevColors.HIGH,sevColors.MEDIUM,sevColors.LOW],
        borderColor:'#111318',borderWidth:3,
      }]
    },
    options:{
      responsive:true,maintainAspectRatio:false,
      plugins:{legend:{position:'right',labels:{padding:12,font:{size:11}}}}
    }
  });

  // Detector bar chart
  const detLabels = [], detValues = [];
  STATE.detectors.forEach(d => {
    if (STATE.result.detector_stats[d.id]) {
      detLabels.push(`${d.id}: ${d.name.slice(0,15)}`);
      detValues.push(STATE.result.detector_stats[d.id]);
    }
  });
  STATE.charts.det = new Chart($('#detChart'), {
    type:'bar',
    data:{labels:detLabels,datasets:[{
      label:'IPs flagged',data:detValues,
      backgroundColor:'#00b8ff',borderRadius:4,
    }]},
    options:{responsive:true,maintainAspectRatio:false,
      plugins:{legend:{display:false}},
      scales:{
        x:{ticks:{color:'#94a3b8'},grid:{color:'#2a2d35'}},
        y:{beginAtZero:true,ticks:{stepSize:1,color:'#94a3b8'},grid:{color:'#2a2d35'}}
      }}
  });

  // Timeline
  if (STATE.result.timeline.datasets.length > 0) {
    STATE.charts.time = new Chart($('#timelineChart'), {
      type:'line',
      data:STATE.result.timeline,
      options:{
        responsive:true,maintainAspectRatio:false,
        interaction:{mode:'index',intersect:false},
        plugins:{legend:{position:'bottom',labels:{padding:10,font:{size:10}}}},
        scales:{
          x:{ticks:{color:'#94a3b8',maxRotation:45},grid:{color:'#2a2d35'}},
          y:{beginAtZero:true,ticks:{color:'#94a3b8'},grid:{color:'#2a2d35'},
             title:{display:true,text:'Events',color:'#94a3b8'}}
        }
      }
    });
  }
}

function renderSuspects(){
  const container = $('#suspectsContainer');
  const suspects = STATE.result.suspects.filter(s => {
    if (STATE.filterSev !== 'ALL' && s.severity !== STATE.filterSev) return false;
    if (STATE.filterText && !s.ip.toLowerCase().includes(STATE.filterText.toLowerCase())) return false;
    return true;
  });

  if (suspects.length === 0){
    container.innerHTML = STATE.result.suspects.length === 0
      ? `<div class="empty"><h3>✓ Clean log</h3>
         <p>No IP triggered enough behavioral signals to be flagged.</p></div>`
      : `<div class="empty"><p class="dim">No suspects match the current filter.</p></div>`;
    return;
  }

  const sevColors = {CRITICAL:'#DC2626', HIGH:'#EA580C', MEDIUM:'#EAB308', LOW:'#3B82F6'};

  container.innerHTML = '<div class="suspects-grid">' + suspects.map(s => {
    const sevHex = sevColors[s.severity] || '#64748b';
    const portsList = s.profile.unique_ports.slice(0, 12).join(', ');
    const portsMore = s.profile.unique_ports.length > 12 ? '…' : '';

    return `<div class="suspect-card" data-sev="${s.severity}" data-ip="${escapeHtml(s.ip)}"
                  onclick="openModal('${escapeHtml(s.ip)}')">
      <div class="sus-header">
        <div class="sus-ip">
          <span class="sev-badge" style="background:${sevHex}">${s.severity}</span>
          <span class="ip-text">${escapeHtml(s.ip)}</span>
          ${s.profile.is_tor_exit ? '<span class="tor-badge">🧅 TOR</span>' : ''}
        </div>
        <div class="sus-score">
          <span class="score-num" style="color:${sevHex}">${s.total_score}</span>
          <span class="score-label">/100</span>
        </div>
      </div>
      <div class="sus-narrative">${escapeHtml(s.narrative)}</div>
      <div class="sus-stats">
        <span><strong>${s.profile.unique_ports.length}</strong>ports</span>
        <span><strong>${s.profile.unique_targets}</strong>targets</span>
        <span><strong>${s.profile.total_events}</strong>events</span>
        <span><strong>${(s.profile.duration_sec/60).toFixed(0)}</strong>min</span>
      </div>
      <ul class="findings-list">
        ${s.findings.slice(0, 4).map(f => `<li>
          <span class="d-tag" style="background:${sevHex}22;color:${sevHex};
                border:1px solid ${sevHex}44">${escapeHtml(f.detector_id)}</span>
          <strong>${escapeHtml(f.detector_name)}</strong>
          <span class="d-score">+${f.score}</span>
          <div class="d-evidence">${escapeHtml(f.evidence)}</div>
        </li>`).join('')}
      </ul>
    </div>`;
  }).join('') + '</div>';
}

function attachFilters(){
  $$('.filter-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      $$('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      STATE.filterSev = btn.dataset.sev;
      renderSuspects();
    });
  });
  const fi = $('#filterInput');
  if (fi) {
    fi.addEventListener('input', e => {
      STATE.filterText = e.target.value;
      renderSuspects();
    });
  }
}

// ── Modal ─────────────────────────────────────────────────
function openModal(ip){
  const s = STATE.result.suspects.find(x => x.ip === ip);
  if (!s) return;

  const sevColors = {CRITICAL:'#DC2626', HIGH:'#EA580C', MEDIUM:'#EAB308', LOW:'#3B82F6'};
  const sevHex = sevColors[s.severity] || '#64748b';

  $('#modalContent').innerHTML = `
    <div class="modal-header">
      <h2>${escapeHtml(s.ip)}
        <span class="sev-badge" style="background:${sevHex};margin-left:.5rem">
          ${s.severity}
        </span>
        ${s.profile.is_tor_exit ? '<span class="tor-badge" style="margin-left:.4rem">🧅 TOR</span>' : ''}
      </h2>
      <button class="modal-close" onclick="closeModal()">✕</button>
    </div>

    <section>
      <h3>Operator Summary</h3>
      <div class="sus-narrative">${escapeHtml(s.narrative)}</div>
    </section>

    <section>
      <h3>Activity</h3>
      <dl class="kv-grid">
        <dt>Score</dt><dd><strong style="color:${sevHex};font-size:1.2rem">${s.total_score}</strong> / 100</dd>
        <dt>First seen</dt><dd>${escapeHtml(s.first_seen)}</dd>
        <dt>Last seen</dt><dd>${escapeHtml(s.last_seen)}</dd>
        <dt>Duration</dt><dd>${(s.profile.duration_sec/60).toFixed(1)} min</dd>
        <dt>Total events</dt><dd>${s.profile.total_events}</dd>
        <dt>Unique targets</dt><dd>${s.profile.unique_targets}</dd>
        <dt>Unique ports</dt><dd>${s.profile.unique_ports.length}</dd>
        <dt>User-Agents seen</dt><dd>${s.profile.user_agents_count}</dd>
        ${s.profile.is_tor_exit ? '<dt>Tor exit</dt><dd>Yes</dd>' : ''}
      </dl>
    </section>

    <section>
      <h3>Ports touched</h3>
      <div class="ports-list">
        ${s.profile.unique_ports.map(p => `<span class="port-tag">${p}</span>`).join('')}
      </div>
    </section>

    <section>
      <h3>All findings (${s.findings.length})</h3>
      <table>
        <thead><tr><th>Detector</th><th>Score</th><th>Confidence</th><th>Evidence</th></tr></thead>
        <tbody>
        ${s.findings.map(f => `<tr>
          <td><strong>${escapeHtml(f.detector_id)}</strong> ${escapeHtml(f.detector_name)}</td>
          <td style="color:${sevHex};font-weight:700">${f.score}</td>
          <td>${escapeHtml(f.confidence)}</td>
          <td class="dim">${escapeHtml(f.evidence)}</td>
        </tr>`).join('')}
        </tbody>
      </table>
    </section>
  `;
  $('#modal').classList.add('visible');
}

function closeModal(){ $('#modal').classList.remove('visible'); }
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') closeModal();
});

// ── Export ────────────────────────────────────────────────
async function exportReport(fmt){
  if (!STATE.result){ toast('Run an analysis first', true); return; }
  try {
    const r = await fetch('/api/export', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({format: fmt, upload_id: STATE.uploadId}),
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'Export failed');
    toast(`${fmt.toUpperCase()} saved → ${data.filename}`);
  } catch (err) {
    toast(err.message, true);
  }
}

// ── Init ──────────────────────────────────────────────────
buildDetectorGrid();
</script>

</body></html>
"""


# ─────────────────────────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────────────────────────

@app.route("/")
def index():
    detectors = [
        {"id": c.detector_id, "name": c.detector_name, "weight": c.weight}
        for c in nd.DETECTOR_CLASSES
    ] + [{"id": "D8", "name": "DistributedScanDetector", "weight": 1.2}]
    default_enabled = [d["id"] for d in detectors]
    return render_template_string(
        DASHBOARD_HTML,
        version=nd.VERSION,
        detectors_json=json.dumps(detectors),
        default_enabled=json.dumps(default_enabled),
    )


@app.route("/api/upload", methods=["POST"])
def upload():
    if "file" not in request.files:
        return jsonify({"error": "No file in request"}), 400
    file = request.files["file"]
    if not file.filename:
        return jsonify({"error": "Empty filename"}), 400

    ext = Path(file.filename).suffix.lower()
    if ext not in ALLOWED_EXTS:
        return jsonify({
            "error": f"File type {ext} not allowed. "
                     f"Use one of: {', '.join(sorted(ALLOWED_EXTS))}"
        }), 400

    # Save with a unique ID
    upload_id = f"{int(time.time())}_{os.urandom(4).hex()}"
    safe_name = "".join(c for c in file.filename if c.isalnum() or c in "._-")[:120]
    save_path = UPLOAD_DIR / f"{upload_id}_{safe_name}"
    file.save(save_path)

    # Auto-detect format
    detected = nd.auto_detect_format(save_path)
    if save_path.suffix.lower() in (".pcap", ".pcapng"):
        detected = "pcap"

    JOBS[upload_id] = {
        "path": str(save_path),
        "filename": file.filename,
        "detected_format": detected,
        "size": save_path.stat().st_size,
    }

    return jsonify({
        "upload_id": upload_id,
        "filename": file.filename,
        "detected_format": detected,
        "size": save_path.stat().st_size,
    })


@app.route("/api/analyze", methods=["POST"])
def analyze():
    body = request.get_json(silent=True) or {}
    upload_id = body.get("upload_id")
    if not upload_id or upload_id not in JOBS:
        return jsonify({"error": "Invalid upload_id"}), 400

    job = JOBS[upload_id]
    input_path = Path(job["path"])
    if not input_path.exists():
        return jsonify({"error": "Uploaded file is gone"}), 400

    fmt = body.get("format", "auto")
    if fmt == "auto":
        fmt = job["detected_format"]
    if fmt == "unknown":
        return jsonify({"error": "Could not detect format. Choose one manually."}), 400

    enabled = set(body.get("enabled", []))
    if not enabled:
        return jsonify({"error": "Enable at least one detector"}), 400

    # Build an args-like object
    class Args: pass
    args = Args()
    args.since         = body.get("since") or None
    args.until         = None
    args.enable        = ",".join(enabled) if enabled else None
    args.disable       = None
    args.whitelist     = None
    args.config        = None
    args.no_tor        = body.get("no_tor", False)
    args.refresh_tor   = False
    args.http_log      = None
    args.quiet         = True

    try:
        # Suppress engine's terminal output during web runs
        from rich.console import Console as _C
        nd.console = _C(file=io.StringIO())
        report = nd.run_analysis(input_path, fmt, args)
    except Exception as e:
        return jsonify({"error": f"Analysis failed: {type(e).__name__}: {e}"}), 500
    finally:
        nd.console = _C(legacy_windows=False)   # restore

    top_n = body.get("top_n", 50)

    # Build timeline series
    timeline = nd._build_timeline_series(report.suspects[:5], top_n=5)

    # Trim to top_n and serialize
    serialized_suspects = []
    for s in report.suspects[:top_n]:
        serialized_suspects.append({
            "ip":          s.ip,
            "total_score": s.total_score,
            "severity":    s.severity,
            "narrative":   s.narrative,
            "first_seen":  s.first_seen_iso,
            "last_seen":   s.last_seen_iso,
            "profile": {
                "unique_ports":      sorted(list(s.profile.unique_dest_ports)),
                "unique_targets":    len(s.profile.unique_dest_ips),
                "total_events":      s.profile.total_events,
                "duration_sec":      s.profile.duration_seconds,
                "is_tor_exit":       s.profile.is_tor_exit,
                "user_agents_count": len(s.profile.user_agents),
            },
            "findings": [
                {
                    "detector_id":   f.detector_id,
                    "detector_name": f.detector_name,
                    "score":         f.score,
                    "confidence":    f.confidence,
                    "evidence":      f.evidence,
                } for f in s.findings
            ],
        })

    # Save the full report in memory for export
    JOBS[upload_id]["last_report"] = report

    return jsonify({
        "input_file":       job["filename"],
        "input_format":     fmt,
        "events_total":     report.events_total,
        "unique_ips":       report.unique_ips,
        "duration_seconds": report.duration_seconds,
        "suspects":         serialized_suspects,
        "detector_stats":   report.detector_stats,
        "timeline":         timeline,
    })


@app.route("/api/export", methods=["POST"])
def export():
    body = request.get_json(silent=True) or {}
    upload_id = body.get("upload_id")
    fmt = body.get("format", "json")
    if not upload_id or upload_id not in JOBS:
        return jsonify({"error": "Invalid upload_id"}), 400
    job = JOBS[upload_id]
    report = job.get("last_report")
    if not report:
        return jsonify({"error": "Run an analysis first"}), 400

    try:
        if fmt == "json":
            path = nd.export_json(report, REPORTS_DIR)
        elif fmt == "csv":
            path = nd.export_csv(report, REPORTS_DIR)
        elif fmt == "html":
            path = nd.export_html(report, REPORTS_DIR)
        else:
            return jsonify({"error": "Invalid format"}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

    return jsonify({"filename": path.name, "path": str(path)})


@app.route("/health")
def health():
    return jsonify({"status": "ok", "version": nd.VERSION})


# ─────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────

def open_browser_delayed():
    """Open default browser after a tiny delay so the server is up."""
    time.sleep(1.0)
    try:
        webbrowser.open(f"http://{HOST}:{PORT}")
    except Exception:
        pass


def main():
    parser_args = sys.argv[1:]
    no_browser = "--no-browser" in parser_args
    port = PORT
    for i, a in enumerate(parser_args):
        if a == "--port" and i + 1 < len(parser_args):
            try:
                port = int(parser_args[i+1])
            except ValueError:
                pass

    print(f"""
  ╔══════════════════════════════════════════════════════╗
  ║         NinjaDetect Dashboard v{nd.VERSION}                  ║
  ║         Catch the scanners your IDS missed.          ║
  ╚══════════════════════════════════════════════════════╝

  ▶ Server URL:    http://{HOST}:{port}
  ▶ Uploads dir:   {UPLOAD_DIR}
  ▶ Reports dir:   {REPORTS_DIR}

  Press Ctrl+C to stop.
""")

    if not no_browser:
        threading.Thread(target=lambda: (
            time.sleep(1.0),
            webbrowser.open(f"http://{HOST}:{port}")
        ), daemon=True).start()

    try:
        app.run(host=HOST, port=port, debug=False, use_reloader=False)
    except KeyboardInterrupt:
        print("\n  Server stopped.")


if __name__ == "__main__":
    main()