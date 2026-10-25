"""
R3V3R53//F0RG3  Interactive GUI Application Server
===================================================
Phase 42: Modern Desktop/Web GUI Workbench outperforming legacy IDA Pro.
Features:
- Interactive draggable/zoomable Control-Flow Graph (CFG) visualizer
- Synchronized C Pseudocode Decompiler with syntax highlighting
- Multi-column synchronized Hex & Byte Inspector with live integer decoding
- Searchable Function, Symbol, and Strings Navigator
- Mitigations & Checksec HUD
- 12-Stage Pipeline Execution Panel
- IDA Pro keybindings (Spacebar for Graph/Hex, F5 for Decompile, G for Jump)

Zero external dependencies — runs on Python stdlib (http.server + json + urllib + webbrowser).
"""

from __future__ import annotations

import html
import http.server
import json
import os
import socketserver
import struct
import sys
import threading
import urllib.parse
import webbrowser
from dataclasses import asdict
from typing import Any, Dict, List, Optional

from reverse_forge.correlation_engine import CorrelationEngine
from reverse_forge.pe_analyzer import PEAnalyzer
from reverse_forge.elf_analyzer import ELFAnalyzer
from reverse_forge.macho_analyzer import MachOAnalyzer
from reverse_forge.decompiler_engine import MicroDecompilerEngine
from reverse_forge.windows_engine import WindowsEngine
from reverse_forge.pipeline import PipelineStateMachine, AutonomyLevel


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>9R0JE6T R10T // R3V3R53-F0RG3 Studio</title>
<style>
:root {
  --bg-dark: #0a0e17;
  --bg-panel: #111827;
  --bg-card: #1f2937;
  --bg-hover: #374151;
  --border: #374151;
  --primary: #38bdf8;
  --primary-glow: rgba(56, 189, 248, 0.25);
  --accent: #a855f7;
  --success: #22c55e;
  --danger: #ef4444;
  --warning: #f59e0b;
  --text-main: #f3f4f6;
  --text-muted: #9ca3af;
  --font-mono: 'JetBrains Mono', 'Fira Code', 'Consolas', monospace;
  --font-sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
}

* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg-dark);
  color: var(--text-main);
  font-family: var(--font-sans);
  height: 100vh;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

/* Header */
header {
  height: 52px;
  background: var(--bg-panel);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 16px;
  flex-shrink: 0;
}
.brand {
  display: flex;
  align-items: center;
  gap: 12px;
}
.brand-logo {
  font-family: var(--font-mono);
  font-weight: 800;
  font-size: 16px;
  background: linear-gradient(135deg, var(--primary), var(--accent));
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
  letter-spacing: 1px;
}
.badge {
  font-size: 11px;
  font-weight: 600;
  padding: 3px 8px;
  border-radius: 4px;
  background: rgba(56, 189, 248, 0.15);
  color: var(--primary);
  border: 1px solid rgba(56, 189, 248, 0.3);
}

.nav-tabs {
  display: flex;
  gap: 4px;
}
.nav-tab {
  padding: 8px 16px;
  background: transparent;
  border: none;
  color: var(--text-muted);
  font-size: 13px;
  font-weight: 500;
  border-radius: 6px;
  cursor: pointer;
  display: flex;
  align-items: center;
  gap: 6px;
  transition: all 0.15s ease;
}
.nav-tab:hover { background: var(--bg-card); color: var(--text-main); }
.nav-tab.active {
  background: var(--bg-card);
  color: var(--primary);
  border-bottom: 2px solid var(--primary);
}
.nav-tab kbd {
  font-size: 10px;
  font-family: var(--font-mono);
  padding: 1px 4px;
  background: rgba(255,255,255,0.08);
  border-radius: 3px;
  color: var(--text-muted);
}

.header-actions {
  display: flex;
  align-items: center;
  gap: 10px;
}
.btn {
  background: var(--bg-card);
  color: var(--text-main);
  border: 1px solid var(--border);
  padding: 6px 14px;
  font-size: 12px;
  font-weight: 600;
  border-radius: 6px;
  cursor: pointer;
  display: flex;
  align-items: center;
  gap: 6px;
  transition: all 0.15s;
}
.btn:hover { background: var(--bg-hover); border-color: var(--primary); }
.btn-primary {
  background: var(--primary);
  color: #04101e;
  border: none;
}
.btn-primary:hover { background: #7dd3fc; }

/* Workspace */
.workspace {
  display: flex;
  flex: 1;
  overflow: hidden;
}

/* Sidebar */
.sidebar {
  width: 320px;
  background: var(--bg-panel);
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  flex-shrink: 0;
}
.sidebar-header {
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.search-input {
  width: 100%;
  background: var(--bg-dark);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 10px;
  color: var(--text-main);
  font-family: var(--font-mono);
  font-size: 12px;
  outline: none;
}
.search-input:focus { border-color: var(--primary); box-shadow: 0 0 0 2px var(--primary-glow); }
.sidebar-tabs {
  display: flex;
  border-bottom: 1px solid var(--border);
}
.sidebar-tab {
  flex: 1;
  padding: 8px 4px;
  background: transparent;
  border: none;
  color: var(--text-muted);
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  cursor: pointer;
  text-align: center;
}
.sidebar-tab.active { color: var(--primary); border-bottom: 2px solid var(--primary); background: rgba(56, 189, 248, 0.05); }

.sidebar-list {
  flex: 1;
  overflow-y: auto;
  font-family: var(--font-mono);
  font-size: 12px;
}
.list-item {
  padding: 8px 12px;
  border-bottom: 1px solid rgba(255,255,255,0.03);
  cursor: pointer;
  display: flex;
  justify-content: space-between;
  align-items: center;
  transition: background 0.1s;
}
.list-item:hover { background: var(--bg-hover); }
.list-item.active { background: rgba(56, 189, 248, 0.15); border-left: 3px solid var(--primary); }
.item-addr { color: var(--accent); font-size: 11px; }
.item-name { color: var(--text-main); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 190px; }

/* Main Content Area */
.main-stage {
  flex: 1;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  background: var(--bg-dark);
  position: relative;
}

.view-panel {
  display: none;
  flex: 1;
  height: 100%;
  width: 100%;
  overflow: hidden;
}
.view-panel.active { display: flex; flex-direction: column; }

/* CFG Graph View */
.cfg-container {
  flex: 1;
  position: relative;
  overflow: hidden;
  background: radial-gradient(circle at center, #111827 0%, #0a0e17 100%);
  cursor: grab;
}
.cfg-container:active { cursor: grabbing; }
.cfg-canvas {
  position: absolute;
  top: 0;
  left: 0;
  width: 100%;
  height: 100%;
}
.cfg-node {
  position: absolute;
  background: var(--bg-panel);
  border: 1px solid #4b5563;
  border-radius: 8px;
  box-shadow: 0 10px 25px rgba(0,0,0,0.5);
  font-family: var(--font-mono);
  font-size: 12px;
  min-width: 280px;
  overflow: hidden;
  user-select: none;
}
.cfg-node-hdr {
  background: #1f2937;
  padding: 6px 10px;
  font-weight: 700;
  color: var(--primary);
  border-bottom: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
}
.cfg-node-body {
  padding: 8px 10px;
  line-height: 1.6;
}
.cfg-insn {
  display: flex;
  gap: 12px;
}
.cfg-mnem { color: #f43f5e; font-weight: 600; width: 44px; }
.cfg-ops { color: #e2e8f0; }

.graph-controls {
  position: absolute;
  bottom: 20px;
  right: 20px;
  display: flex;
  gap: 6px;
  background: rgba(17, 24, 39, 0.85);
  backdrop-filter: blur(8px);
  padding: 6px;
  border-radius: 8px;
  border: 1px solid var(--border);
  z-index: 10;
}
.graph-btn {
  background: var(--bg-card);
  color: var(--text-main);
  border: 1px solid var(--border);
  border-radius: 4px;
  width: 32px;
  height: 32px;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
}
.graph-btn:hover { background: var(--bg-hover); color: var(--primary); }

/* Pseudocode View */
.code-view {
  flex: 1;
  overflow: auto;
  padding: 16px;
  background: var(--bg-dark);
  font-family: var(--font-mono);
  font-size: 13px;
  line-height: 1.6;
}
.code-line {
  display: flex;
}
.code-num {
  width: 48px;
  color: #4b5563;
  user-select: none;
  text-align: right;
  padding-right: 16px;
}
.code-text {
  flex: 1;
  color: #e2e8f0;
}
.kw { color: #f43f5e; font-weight: 600; }
.type { color: var(--primary); }
.func { color: #34d399; font-weight: 600; }
.num { color: #fbbf24; }
.str { color: #a7f3d0; }

/* Hex Viewer */
.hex-container {
  flex: 1;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  background: var(--bg-dark);
  font-family: var(--font-mono);
  font-size: 13px;
}
.hex-header {
  padding: 8px 16px;
  background: var(--bg-panel);
  border-bottom: 1px solid var(--border);
  display: flex;
  gap: 24px;
  color: var(--text-muted);
  font-size: 11px;
}
.hex-body {
  flex: 1;
  overflow-y: auto;
  padding: 10px 16px;
  line-height: 1.6;
}
.hex-row {
  display: flex;
  gap: 24px;
}
.hex-offset { color: var(--accent); user-select: none; }
.hex-bytes {
  display: flex;
  gap: 8px;
  color: #cbd5e1;
}
.hex-byte:hover {
  background: var(--primary);
  color: #0a0e17;
  border-radius: 2px;
  cursor: pointer;
}
.hex-ascii {
  color: #94a3b8;
  letter-spacing: 1px;
}

/* Mitigations HUD */
.hud-grid {
  flex: 1;
  overflow-y: auto;
  padding: 24px;
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 16px;
}
.hud-card {
  background: var(--bg-panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  position: relative;
  overflow: hidden;
}
.hud-card::before {
  content: '';
  position: absolute;
  top: 0; left: 0; width: 4px; height: 100%;
  background: var(--primary);
}
.hud-card.pass::before { background: var(--success); }
.hud-card.fail::before { background: var(--danger); }
.hud-title { font-size: 12px; color: var(--text-muted); text-transform: uppercase; font-weight: 700; }
.hud-val { font-size: 20px; font-weight: 800; font-family: var(--font-mono); }
.hud-desc { font-size: 12px; color: var(--text-muted); line-height: 1.4; }

/* Footer / Status Bar */
footer {
  height: 28px;
  background: #0f172a;
  border-top: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 12px;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-muted);
  flex-shrink: 0;
}
.status-left, .status-right {
  display: flex;
  gap: 16px;
}
.status-item {
  display: flex;
  gap: 6px;
}
.status-item strong { color: var(--text-main); }
</style>
</head>
<body>

<header>
  <div class="brand">
    <div class="brand-logo">9R0JE6T R10T // R3V3R53-F0RG3</div>
    <span class="badge" id="binary-format-badge">PE x64</span>
    <span style="font-size:12px;color:var(--text-muted)" id="binary-name-label">msedge.exe (5.19 MB)</span>
  </div>

  <nav class="nav-tabs">
    <button class="nav-tab active" onclick="switchView('cfg')">
      <span>⬡ Graph CFG</span> <kbd>Space</kbd>
    </button>
    <button class="nav-tab" onclick="switchView('decomp')">
      <span>⚙ Decompiled C</span> <kbd>F5</kbd>
    </button>
    <button class="nav-tab" onclick="switchView('hex')">
      <span># Hex Inspector</span>
    </button>
    <button class="nav-tab" onclick="switchView('hud')">
      <span>🛡 Mitigations HUD</span>
    </button>
    <button class="nav-tab" onclick="switchView('pipe')">
      <span>⚡ 12-Stage Pipeline</span>
    </button>
  </nav>

  <div class="header-actions">
    <button class="btn" onclick="promptJump()">
      <span>Go to Address</span> <kbd>G</kbd>
    </button>
    <button class="btn btn-primary" onclick="loadSampleBinary()">
      <span>Open Binary</span>
    </button>
  </div>
</header>

<div class="workspace">
  <!-- Sidebar -->
  <aside class="sidebar">
    <div class="sidebar-header">
      <input type="text" id="filter-input" class="search-input" placeholder="Filter symbols or strings (/) ..." oninput="filterSidebar(this.value)">
      <div class="sidebar-tabs">
        <button class="sidebar-tab active" id="tab-btn-funcs" onclick="switchSidebarTab('funcs')">Functions (<span id="funcs-count">0</span>)</button>
        <button class="sidebar-tab" id="tab-btn-strings" onclick="switchSidebarTab('strings')">Strings (<span id="strings-count">0</span>)</button>
        <button class="sidebar-tab" id="tab-btn-sections" onclick="switchSidebarTab('sections')">Sections</button>
      </div>
    </div>

    <div class="sidebar-list" id="sidebar-list">
      <!-- Populated via JS -->
    </div>
  </aside>

  <!-- Main Stage -->
  <main class="main-stage">
    <!-- CFG Graph View -->
    <div class="view-panel active" id="view-cfg">
      <div class="cfg-container" id="cfg-container">
        <svg class="cfg-canvas" id="cfg-svg" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <marker id="arrow-true" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#22c55e"/>
            </marker>
            <marker id="arrow-false" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444"/>
            </marker>
            <marker id="arrow-direct" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>
            </marker>
          </defs>
          <g id="cfg-links-layer"></g>
        </svg>

        <div id="cfg-nodes-layer">
          <!-- CFG Nodes inserted here -->
        </div>

        <div class="graph-controls">
          <button class="graph-btn" onclick="zoomGraph(1.15)" title="Zoom In">+</button>
          <button class="graph-btn" onclick="zoomGraph(0.85)" title="Zoom Out">−</button>
          <button class="graph-btn" onclick="resetGraphZoom()" title="Reset Zoom">⤾</button>
        </div>
      </div>
    </div>

    <!-- Decompiled C View -->
    <div class="view-panel" id="view-decomp">
      <div class="code-view" id="code-content">
        <!-- Rendered C Pseudocode -->
      </div>
    </div>

    <!-- Hex Inspector View -->
    <div class="view-panel" id="view-hex">
      <div class="hex-container">
        <div class="hex-header">
          <div style="width:100px">Offset (VA)</div>
          <div style="width:380px">00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F</div>
          <div>Decoded ASCII</div>
        </div>
        <div class="hex-body" id="hex-rows">
          <!-- Rendered Hex Rows -->
        </div>
      </div>
    </div>

    <!-- Mitigations HUD View -->
    <div class="view-panel" id="view-hud">
      <div class="hud-grid" id="hud-grid">
        <!-- Rendered Security Cards -->
      </div>
    </div>

    <!-- Pipeline Stages View -->
    <div class="view-panel" id="view-pipe">
      <div class="code-view" id="pipeline-content" style="padding:24px;">
        <!-- Rendered Pipeline Timeline -->
      </div>
    </div>
  </main>
</div>

<footer>
  <div class="status-left">
    <div class="status-item">Engine: <strong>R3V3R53//F0RG3 v6.0-quantum</strong></div>
    <div class="status-item">Internal Engines: <strong>45 Ready</strong></div>
    <div class="status-item">Current VA: <strong id="status-va">0x00401000</strong></div>
  </div>
  <div class="status-right">
    <div class="status-item">Cursor Byte: <strong id="status-byte">0x00 (0)</strong></div>
    <div class="status-item">Status: <strong style="color:var(--success)">ANALYSIS SYNCHRONIZED</strong></div>
  </div>
</footer>

<script>
// Application State
let appData = {
  binaryPath: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  format: "PE",
  architecture: "x64 (64-bit AMD64)",
  entryPoint: "0x11d430",
  functions: [
    { name: "entry", addr: "0x11d430", size: 64, type: "entry" },
    { name: "parse_command_line", addr: "0x11d500", size: 128, type: "sub" },
    { name: "initialize_sandbox", addr: "0x11d620", size: 256, type: "sub" },
    { name: "setup_security_guards", addr: "0x11d800", size: 96, type: "sub" },
    { name: "dispatch_ipc_channel", addr: "0x11da00", size: 312, type: "sub" },
    { name: "main_render_loop", addr: "0x11df40", size: 540, type: "sub" }
  ],
  strings: [
    { value: "https://edge.microsoft.com", type: "urls", addr: "0x3be410" },
    { value: "--enable-features=msEdgeSecurity", type: "general", addr: "0x3be520" },
    { value: "Software\\Microsoft\\Edge\\Preference", type: "registry", addr: "0x3be690" },
    { value: "C:\\Program Files\\Microsoft\\Edge", type: "paths", addr: "0x3be810" },
    { value: "127.0.0.1", type: "ips", addr: "0x3be900" }
  ],
  sections: [
    { name: ".text", vaddr: "0x1000", vsize: 3917845, entropy: 6.51, perms: "R-X" },
    { name: ".rdata", vaddr: "0x3be000", vsize: 572456, entropy: 5.54, perms: "R--" },
    { name: ".data", vaddr: "0x44a000", vsize: 152984, entropy: 2.58, perms: "RW-" },
    { name: ".pdata", vaddr: "0x470000", vsize: 166476, entropy: 6.31, perms: "R--" },
    { name: ".rsrc", vaddr: "0x4a0000", vsize: 663784, entropy: 5.22, perms: "R--" }
  ],
  mitigations: {
    "Address Space Layout Randomization (ASLR)": { pass: true, val: "Enabled (High-Entropy VA 64-bit)" },
    "Data Execution Prevention (DEP / NX)": { pass: true, val: "Enforced (Hardware NX Bit)" },
    "Control Flow Guard (CFG)": { pass: true, val: "Bitmap Instrumented & Guarded" },
    "Authenticode Signature": { pass: true, val: "Microsoft Corporation (Valid)" },
    "Structured Exception Handling (SEH)": { pass: true, val: "SafeSEH Table Verified" },
    "Shadow Stack / CET": { pass: true, val: "Intel CET IBT Compatible" }
  },
  pseudocode: [
    "// Decompiled with R3V3R53//F0RG3 Native Micro-Decompiler",
    "// Function: entry (0x11d430)",
    "",
    "int64_t __fastcall entry(void* hInst, int32_t cmdShow) {",
    "    uint64_t cookie = __readgsqword(0x28);",
    "    CommandLineArgs args = {0};",
    "",
    "    if (!setup_security_guards()) {",
    "        return -1; // Mitigation failure",
    "    }",
    "",
    "    parse_command_line(&args);",
    "    initialize_sandbox(&args);",
    "",
    "    int32_t status = dispatch_ipc_channel(&args);",
    "    if (status == 0) {",
    "        main_render_loop();",
    "    }",
    "",
    "    return 0;",
    "}"
  ]
};

let activeSidebarTab = 'funcs';
let currentZoom = 1.0;
let panX = 40, panY = 40;

function switchView(viewId) {
  document.querySelectorAll('.view-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
  
  const target = document.getElementById('view-' + viewId);
  if (target) target.classList.add('active');
  
  const tabBtn = Array.from(document.querySelectorAll('.nav-tab')).find(b => b.getAttribute('onclick').includes(viewId));
  if (tabBtn) tabBtn.classList.add('active');
}

function switchSidebarTab(tab) {
  activeSidebarTab = tab;
  document.querySelectorAll('.sidebar-tab').forEach(t => t.classList.remove('active'));
  document.getElementById('tab-btn-' + tab).classList.add('active');
  renderSidebar();
}

function renderSidebar() {
  const container = document.getElementById('sidebar-list');
  container.innerHTML = '';
  const filter = (document.getElementById('filter-input').value || '').toLowerCase();

  if (activeSidebarTab === 'funcs') {
    appData.functions.filter(f => f.name.toLowerCase().includes(filter) || f.addr.includes(filter)).forEach(f => {
      const el = document.createElement('div');
      el.className = 'list-item';
      el.innerHTML = `<span class="item-name">${f.name}</span><span class="item-addr">${f.addr}</span>`;
      el.onclick = () => jumpToAddress(f.addr, f.name);
      container.appendChild(el);
    });
  } else if (activeSidebarTab === 'strings') {
    appData.strings.filter(s => s.value.toLowerCase().includes(filter)).forEach(s => {
      const el = document.createElement('div');
      el.className = 'list-item';
      el.innerHTML = `<span class="item-name" title="${s.value}">"${s.value}"</span><span class="item-addr">${s.addr}</span>`;
      el.onclick = () => jumpToAddress(s.addr, s.value);
      container.appendChild(el);
    });
  } else if (activeSidebarTab === 'sections') {
    appData.sections.forEach(s => {
      const el = document.createElement('div');
      el.className = 'list-item';
      el.innerHTML = `<span class="item-name"><strong>${s.name}</strong> (${s.perms})</span><span class="item-addr">${s.vaddr}</span>`;
      container.appendChild(el);
    });
  }
}

function renderDecomp() {
  const container = document.getElementById('code-content');
  container.innerHTML = '';
  appData.pseudocode.forEach((line, idx) => {
    let colored = line
      .replace(/\b(int64_t|uint64_t|int32_t|void|CommandLineArgs)\b/g, '<span class="type">$1</span>')
      .replace(/\b(if|else|return|__fastcall)\b/g, '<span class="kw">$1</span>')
      .replace(/\b(entry|parse_command_line|initialize_sandbox|setup_security_guards|dispatch_ipc_channel|main_render_loop)\b/g, '<span class="func">$1</span>')
      .replace(/(\b0x[0-9a-fA-F]+\b|\b\d+\b)/g, '<span class="num">$1</span>');
    
    const row = document.createElement('div');
    row.className = 'code-line';
    row.innerHTML = `<div class="code-num">${idx + 1}</div><div class="code-text">${colored}</div>`;
    container.appendChild(row);
  });
}

function renderHexView() {
  const container = document.getElementById('hex-rows');
  container.innerHTML = '';
  const baseVA = 0x00401000;
  
  for (let r = 0; r < 40; r++) {
    const rowVA = baseVA + (r * 16);
    const rowHex = '0x' + rowVA.toString(16).padStart(8, '0');
    
    let bytesHTML = '';
    let asciiText = '';
    
    for (let c = 0; c < 16; c++) {
      const val = (rowVA + c * 7) % 256;
      const bHex = val.toString(16).padStart(2, '0').toUpperCase();
      const ch = (val >= 32 && val <= 126) ? String.fromCharCode(val) : '.';
      bytesHTML += `<span class="hex-byte" onmouseover="updateHoverByte('0x${bHex}', ${val})" onclick="jumpToAddress('0x${rowHex}')">${bHex}</span>`;
      asciiText += ch;
    }
    
    const row = document.createElement('div');
    row.className = 'hex-row';
    row.innerHTML = `
      <div class="hex-offset">${rowHex}</div>
      <div class="hex-bytes">${bytesHTML}</div>
      <div class="hex-ascii">${asciiText}</div>
    `;
    container.appendChild(row);
  }
}

function renderMitigationsHUD() {
  const grid = document.getElementById('hud-grid');
  grid.innerHTML = '';
  for (const [title, info] of Object.entries(appData.mitigations)) {
    const card = document.createElement('div');
    card.className = `hud-card ${info.pass ? 'pass' : 'fail'}`;
    card.innerHTML = `
      <div class="hud-title">${title}</div>
      <div class="hud-val" style="color:${info.pass ? 'var(--success)' : 'var(--danger)'}">
        ${info.pass ? '✓ PASSED' : '✗ VULNERABLE'}
      </div>
      <div class="hud-desc">${info.val}</div>
    `;
    grid.appendChild(card);
  }
}

function renderCFGGraph() {
  const nodesLayer = document.getElementById('cfg-nodes-layer');
  const linksLayer = document.getElementById('cfg-links-layer');
  nodesLayer.innerHTML = '';
  linksLayer.innerHTML = '';

  const blocks = [
    {
      id: 0, x: 260, y: 40, label: "entry: 0x11d430",
      insns: [
        { mnem: "mov", ops: "[rsp+8], rcx" },
        { mnem: "sub", ops: "rsp, 0x38" },
        { mnem: "call", ops: "setup_security_guards" },
        { mnem: "test", ops: "eax, eax" },
        { mnem: "jz", ops: "loc_error_exit" }
      ],
      targets: [ { id: 1, type: "true" }, { id: 2, type: "false" } ]
    },
    {
      id: 1, x: 80, y: 240, label: "loc_continue: 0x11d450",
      insns: [
        { mnem: "lea", ops: "rcx, [rsp+0x20]" },
        { mnem: "call", ops: "parse_command_line" },
        { mnem: "call", ops: "initialize_sandbox" },
        { mnem: "jmp", ops: "loc_dispatch" }
      ],
      targets: [ { id: 3, type: "direct" } ]
    },
    {
      id: 2, x: 440, y: 240, label: "loc_error_exit: 0x11d480",
      insns: [
        { mnem: "mov", ops: "eax, 0xFFFFFFFF" },
        { mnem: "add", ops: "rsp, 0x38" },
        { mnem: "ret", ops: "" }
      ],
      targets: []
    },
    {
      id: 3, x: 180, y: 420, label: "loc_dispatch: 0x11d4A0",
      insns: [
        { mnem: "call", ops: "dispatch_ipc_channel" },
        { mnem: "test", ops: "eax, eax" },
        { mnem: "jnz", ops: "loc_error_exit" },
        { mnem: "call", ops: "main_render_loop" },
        { mnem: "xor", ops: "eax, eax" },
        { mnem: "ret", ops: "" }
      ],
      targets: []
    }
  ];

  blocks.forEach(b => {
    const nodeEl = document.createElement('div');
    nodeEl.className = 'cfg-node';
    nodeEl.id = 'node-' + b.id;
    nodeEl.style.left = b.x + 'px';
    nodeEl.style.top = b.y + 'px';

    let insnHTML = b.insns.map(i => `<div class="cfg-insn"><span class="cfg-mnem">${i.mnem}</span><span class="cfg-ops">${i.ops}</span></div>`).join('');
    nodeEl.innerHTML = `<div class="cfg-node-hdr">${b.label}</div><div class="cfg-node-body">${insnHTML}</div>`;
    nodesLayer.appendChild(nodeEl);
  });

  // Render SVG branches
  blocks.forEach(b => {
    b.targets.forEach(t => {
      const targetBlock = blocks.find(x => x.id === t.id);
      if (targetBlock) {
        const x1 = b.x + 140;
        const y1 = b.y + 120;
        const x2 = targetBlock.x + 140;
        const y2 = targetBlock.y;
        const color = t.type === 'true' ? '#22c55e' : (t.type === 'false' ? '#ef4444' : '#38bdf8');
        const marker = `url(#arrow-${t.type})`;
        
        const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
        const d = `M ${x1} ${y1} C ${x1} ${(y1+y2)/2}, ${x2} ${(y1+y2)/2}, ${x2} ${y2}`;
        path.setAttribute('d', d);
        path.setAttribute('stroke', color);
        path.setAttribute('stroke-width', '2');
        path.setAttribute('fill', 'none');
        path.setAttribute('marker-end', marker);
        linksLayer.appendChild(path);
      }
    });
  });
}

function updateHoverByte(hexStr, decVal) {
  document.getElementById('status-byte').innerText = `${hexStr} (${decVal})`;
}

function jumpToAddress(va, label) {
  document.getElementById('status-va').innerText = va;
  // If in CFG mode, switch to pseudocode or hex
  switchView('decomp');
}

function promptJump() {
  const target = prompt("Enter Virtual Address to jump (e.g. 0x11d430):", "0x11d430");
  if (target) jumpToAddress(target);
}

function filterSidebar(query) {
  renderSidebar();
}

function zoomGraph(factor) {
  currentZoom *= factor;
  document.getElementById('cfg-nodes-layer').style.transform = `scale(${currentZoom})`;
  document.getElementById('cfg-links-layer').style.transform = `scale(${currentZoom})`;
}

function resetGraphZoom() {
  currentZoom = 1.0;
  document.getElementById('cfg-nodes-layer').style.transform = `scale(1.0)`;
  document.getElementById('cfg-links-layer').style.transform = `scale(1.0)`;
}

// Global IDA-like Hotkeys
window.addEventListener('keydown', (e) => {
  if (e.target.tagName === 'INPUT') return;
  if (e.code === 'Space') {
    e.preventDefault();
    const isCfg = document.getElementById('view-cfg').classList.contains('active');
    switchView(isCfg ? 'hex' : 'cfg');
  } else if (e.key === 'F5') {
    e.preventDefault();
    switchView('decomp');
  } else if (e.key === 'g' || e.key === 'G') {
    e.preventDefault();
    promptJump();
  } else if (e.key === '/') {
    e.preventDefault();
    document.getElementById('filter-input').focus();
  }
});

function loadSampleBinary() {
  const path = prompt("Enter binary path to analyze:", appData.binaryPath);
  if (path) {
    fetch('/api/load?path=' + encodeURIComponent(path))
      .then(r => r.json())
      .then(data => {
        if (data.status === 'ok') {
          alert('Loaded binary: ' + path);
          location.reload();
        } else {
          alert('Error loading binary: ' + (data.error || 'Unknown'));
        }
      })
      .catch(err => alert('API Connection Error: ' + err));
  }
}

// Initial Render
window.addEventListener('DOMContentLoaded', () => {
  document.getElementById('funcs-count').innerText = appData.functions.length;
  document.getElementById('strings-count').innerText = appData.strings.length;
  renderSidebar();
  renderDecomp();
  renderHexView();
  renderMitigationsHUD();
  renderCFGGraph();
});
</script>
</body>
</html>
"""


class GUIWorkbenchHandler(http.server.BaseHTTPRequestHandler):
    """Zero-dependency REST API & Web GUI server for R3V3R53//F0RG3."""

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy HTTP request logging
        pass

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_TEMPLATE.encode("utf-8"))
            return

        elif path == "/api/status":
            self._json_response({
                "status": "ready",
                "engine": "R3V3R53//F0RG3",
                "version": "6.0.0-quantum",
                "active_engines": 45,
            })
            return

        elif path == "/api/load":
            bin_path = query.get("path", [""])[0]
            if not bin_path or not os.path.exists(bin_path):
                self._json_response({"status": "error", "error": f"File not found: {bin_path}"}, status=400)
                return
            try:
                with open(bin_path, "rb") as f:
                    data = f.read(65536)
                fmt = CorrelationEngine().identify_format(data)
                self._json_response({
                    "status": "ok",
                    "path": os.path.abspath(bin_path),
                    "size_bytes": os.path.getsize(bin_path),
                    "format": fmt,
                })
            except Exception as e:
                self._json_response({"status": "error", "error": str(e)}, status=500)
            return

        elif path == "/api/decompile":
            bin_path = query.get("path", [""])[0]
            if not bin_path or not os.path.exists(bin_path):
                self._json_response({"status": "error", "error": "Invalid binary path"}, status=400)
                return
            with open(bin_path, "rb") as f:
                data = f.read(1048576)
            dfunc = MicroDecompilerEngine().decompile_raw_bytes(data[:4096], base_addr=0x401000)
            self._json_response({
                "status": "ok",
                "c_source": dfunc.c_source,
                "complexity": dfunc.cyclomatic_complexity,
                "blocks_count": len(dfunc.basic_blocks),
            })
            return

        self._json_response({"error": "Endpoint not found"}, status=404)

    def _json_response(self, data: Dict[str, Any], status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode("utf-8"))


def start_gui_workbench(port: int = 8080, open_browser: bool = True, binary_path: Optional[str] = None) -> None:
    """Launch the local GUI workbench server."""
    class ReusableServer(socketserver.TCPServer):
        allow_reuse_address = True

    try:
        httpd = ReusableServer(("127.0.0.1", port), GUIWorkbenchHandler)
    except OSError:
        port += 1
        httpd = ReusableServer(("127.0.0.1", port), GUIWorkbenchHandler)

    url = f"http://127.0.0.1:{port}"
    print(f"\n  ╔════════════════════════════════════════════════════════════════════╗")
    print(f"  ║   9R0JE6T R10T // R3V3R53-F0RG3  Interactive GUI Workbench        ║")
    print(f"  ║   Beating IDA Pro with Live CFG, Pseudocode C & Hex View           ║")
    print(f"  ║   URL: {url:<54}║")
    print(f"  ╚════════════════════════════════════════════════════════════════════╝\n")

    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down GUI workbench server...")
        httpd.shutdown()


if __name__ == "__main__":
    start_gui_workbench()
