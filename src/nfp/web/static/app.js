/* Network Forensics Studio (Kelompok 3 ITS)
 * Pure vanilla JS, zero external CDNs, 100% DOM-safe rendering via createElement/textContent.
 * Supports both local live server (`python -m nfp web`) and GitHub Pages static mode (`window.NFP_STATIC_MODE`).
 */
(function () {
  "use strict";

  const STATIC_READONLY_MSG =
    "Mode pratinjau statis (GitHub Pages) bersifat read-only. Jalankan python -m nfp web secara lokal untuk analisis PCAP baru, Ollama lokal, dan koneksi live Azure.";

  const state = {
    view: "pipeline",
    inspectorMode: "web",
    status: null,
    cases: [],
    activeCaseId: null,
    caseDetail: null,
    selectedNode: "agent",
    ownerFilter: "all",
    selectedAlertId: null,
    zoom: 1,
    askHistory: [],
    azureData: null,
    workbenchData: null,
    activeJobId: null,
    jobPollTimer: null,
    toastTimer: null,
    terminal: {
      open: false,
      tab: "local_nfp",
      sessionId: null,
      eventSource: null,
      status: "idle",
      height: 310,
      maximized: false,
      reqSeq: 0,
      hasRunOnce: { local_nfp: false, azure_wb: false, cloud_logs: false },
    },
  };

  const NODE_META = {
    collect: { step: "Modul 1", title: "Collect (Akuisisi Bukti)", logo: "static/logos/wireshark.svg" },
    protect: { step: "Modul 2", title: "Protect (Chain of Custody RFC 3227)", logo: "static/logos/python.svg" },
    extract: { step: "Modul 3", title: "Extract (Zeek, Host, HTTP, SQLite)", logo: "static/logos/zeek.png" },
    detect: { step: "Modul 4", title: "Detect (Deteksi Deterministik)", logo: "static/logos/mitre-attack.svg" },
    agent: { step: "Lapisan 5b", title: "Forensic Triage & Citation Verifier", logo: "static/logos/ollama.svg" },
    quarantine: { step: "Audit Lapisan 5b", title: "Karantina Klaim Ditolak", logo: "static/logos/qwen.svg" },
    report: { step: "Modul 5", title: "Report (Laporan DFIR Luring)", logo: "static/logos/its.png" },
    azure: { step: "Cloud Vault", title: "Azure Blob, job-nfp & wb-arya", logo: "static/logos/azure.svg" },
  };

  const STEP_LABELS = {
    collect: "1. Collect (Validasi PCAP & Manifest)",
    protect: "2. Protect (Rantai SHA-256 Custody)",
    extract: "3. Extract (Zeek, Host & SQLite)",
    detect: "4. Detect (Rule Deterministik)",
    agent: "5b. Triage & Citation Verifier",
    report: "5. Report (HTML & PDF Luring)",
  };

  const CHECK_LABELS = {
    endpoint_mismatch: "IP/Port Alert vs Koneksi Berbeda",
    time_out_of_window: "Waktu Paket Di Luar Rentang Alert",
    packet_not_in_conn: "Aliran Paket Tidak Cocok dengan Koneksi Zeek",
    uid_not_in_alert: "UID Tidak Terdaftar pada Alert",
    frame_not_in_alert: "Nomor Frame Tidak Terdaftar pada Alert",
    packet_missing: "Paket Tidak Ditemukan di SQLite",
    ip_mismatch: "IP Tidak Cocok dengan Koneksi",
    domain_mismatch: "Domain Tidak Ditemukan pada UID",
    sha256_mismatch: "Hash SHA-256 Tidak Cocok pada UID",
    format_invalid: "Format Sitasi Tidak Valid",
  };

  const ZOOM_STEPS = [55, 60, 65, 70, 75, 80, 85, 90, 95, 100, 110, 120];
  let canvasResizeObserver = null;
  let edgeRafId = 0;

  function isStaticMode() {
    return window.NFP_STATIC_MODE === true;
  }

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = String(v);
        else if (k === "disabled") node.disabled = Boolean(v);
        else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (Array.isArray(children)) {
      for (const child of children) {
        if (child === null || child === undefined || child === false) continue;
        node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
      }
    } else if (children instanceof Node) {
      node.appendChild(children);
    } else if (typeof children === "string") {
      node.textContent = children;
    }
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  function showToast(message) {
    const toast = $("toast");
    const live = $("live-status");
    if (toast) {
      toast.textContent = message;
      toast.hidden = false;
    }
    if (live) live.textContent = message;
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      if (toast) toast.hidden = true;
    }, 3600);
  }

  function artifactUrl(caseId, filename, fallbackUrl) {
    if (isStaticMode()) {
      return `./artifacts/${encodeURIComponent(caseId)}/${encodeURIComponent(filename)}`;
    }
    if (fallbackUrl) return fallbackUrl;
    return `/api/cases/${encodeURIComponent(caseId)}/artifact/${encodeURIComponent(filename)}`;
  }

  /* ----------------------------------------------------------------------
   * Static GitHub Pages Client-Side Deterministic Q&A Fallback
   * ---------------------------------------------------------------------- */
  function runStaticPreviewAsk(caseId, query) {
    const detail = state.caseDetail;
    const q = String(query || "").trim().toLowerCase();
    const findings = [];
    if (detail) {
      const frameMatch = q.match(/frame\s*#?\s*(\d+)/i);
      const wantedFrame = frameMatch ? parseInt(frameMatch[1], 10) : null;
      const agentFindings = (detail.agent && detail.agent.handoff_verified && Array.isArray(detail.agent.findings))
        ? detail.agent.findings
        : [];

      const wantsRejected = /(tolak|ditolak|karantina|gagal|reject|tidak terverifikasi)/i.test(q);
      for (const f of agentFindings) {
        if (f.verified !== true) {
          if (wantsRejected) findings.push(f);
          continue;
        }
        if (wantedFrame !== null && f.frame_number !== wantedFrame) continue;
        if (
          wantedFrame !== null
          || /(kill|urutan|ringkas|host|serangan|filter|wireshark|tertinggi|semua|profil|indikator|target|domain)/i.test(q)
        ) {
          findings.push(f);
        } else {
          const hay = [f.claim, f.alert_id, f.zeek_uid, f.src, f.dst, f.domain, ...(f.attack || []), ...(f.citations || [])]
            .join(" ")
            .toLowerCase();
          const tokens = q.split(/\s+/).filter((t) => t.length >= 3);
          if (!tokens.length || tokens.some((tok) => hay.includes(tok))) {
            findings.push(f);
          }
        }
      }

      if (!findings.length && detail.alerts && detail.alerts.length) {
        for (const a of detail.alerts.slice(0, 4)) {
          if (wantedFrame !== null && !(a.frame_number || []).includes(wantedFrame)) continue;
          findings.push({
            verified: true,
            alert_id: a.alert_id,
            tactic: a.label,
            start_utc: a.start_utc,
            attack: a.attack || [],
            claim: `${a.start_utc} | ${a.label} (${a.severity.toUpperCase()}) dari ${a.src} ke ${a.dst}. ${(a.reasons || []).join(" ")}`,
            citations: [a.alert_id, ...(a.zeek_uid || []), ...(a.frame_number || []).map((n) => "frame " + n)],
            filter: a.wireshark_filter || "",
          });
        }
      }
    }
    return {
      case_id: caseId,
      query,
      mode: "static_preview",
      requested_mode: "off",
      status: "Mode Pratinjau Statis (GitHub Pages): jawaban deterministik dari artefak terverifikasi.",
      tool_calls: 1,
      truncated: false,
      findings,
      trace_sha256: detail && detail.agent ? detail.agent.trace_sha256 : null,
      trace: detail && detail.agent ? (detail.agent.trace || []) : [],
      inference: [],
      session_dir: "static-preview",
    };
  }

  async function apiJson(url, options) {
    const method = (options && options.method ? options.method : "GET").toUpperCase();
    if (isStaticMode()) {
      if (method === "GET") {
        let staticUrl = null;
        if (url === "/api/status") staticUrl = "./data/status.json";
        else if (url === "/api/cases") staticUrl = "./data/cases.json";
        else if (url === "/api/azure/workbench") staticUrl = "./data/azure-workbench.json";
        else if (url === "/api/azure/cases") staticUrl = "./data/azure-cases.json";
        else if (url.startsWith("/api/cases/")) {
          const cid = url.slice("/api/cases/".length);
          staticUrl = `./data/cases/${cid}.json`;
        }
        if (staticUrl) {
          const resp = await fetch(staticUrl);
          if (!resp.ok) {
            if (url === "/api/azure/cases") {
              return { connected: false, storage_account: "stnfpkel3ev1212", cases: [], error: STATIC_READONLY_MSG };
            }
            if (url === "/api/azure/workbench") {
              return { connected: false, storage_account: "stnfpkel3ev1212", job_executions: [], workbenches: [], workbench_logs: [], active_rules: [], error: STATIC_READONLY_MSG };
            }
            throw new Error("Berkas data pratinjau tidak ditemukan: " + staticUrl);
          }
          return await resp.json();
        }
      }
      if (method === "POST" && /^\/api\/cases\/[^/]+\/ask$/.test(url)) {
        const parsed = options && options.body ? JSON.parse(options.body) : {};
        const cid = decodeURIComponent(url.split("/")[3] || state.activeCaseId || "");
        return runStaticPreviewAsk(cid, parsed.query || "");
      }
      throw new Error(STATIC_READONLY_MSG);
    }

    const resp = await fetch(url, options);
    const data = await resp.json().catch(() => ({ error: "Respons server bukan JSON yang valid." }));
    if (!resp.ok) {
      throw new Error(data.error || "Permintaan gagal dengan status HTTP " + resp.status);
    }
    return data;
  }

  function formatBytes(n) {
    if (!n || n <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let val = n;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx += 1;
    }
    return (idx === 0 ? val : val.toFixed(1)) + " " + units[idx];
  }

  function shortHash(h) {
    if (!h) return "-";
    return h.length > 16 ? h.slice(0, 12) + "..." + h.slice(-4) : h;
  }

  function extractHostIp(ep) {
    const val = String(ep || "").trim();
    if (!val) return "";
    if (val.startsWith("[")) {
      const end = val.indexOf("]");
      return end > 1 ? val.slice(1, end) : val;
    }
    const firstColon = val.indexOf(":");
    if (firstColon === -1) return val;
    const lastColon = val.lastIndexOf(":");
    return firstColon === lastColon ? val.slice(0, firstColon) : val;
  }

  function formatWib(utcStr) {
    if (!utcStr) return "";
    const ms = Date.parse(utcStr);
    if (!Number.isFinite(ms)) return "";
    const d = new Date(ms + 7 * 3600 * 1000);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} WIB`;
  }

  function statusTagClass(status) {
    const s = String(status || "").toUpperCase();
    if (["LULUS", "PASS", "DONE", "SELESAI", "TERVERIFIKASI", "PDF & HTML", "STIX / TSR", "SUCCEEDED", "RUNNING"].includes(s)) {
      return "tag-pass";
    }
    if (["GAGAL", "FAIL", "FAILED", "ERROR", "CRITICAL", "HIGH", "DITOLAK"].includes(s)) {
      return "tag-fail";
    }
    if (["WARN", "WARNING", "MEDIUM", "PERLU CEK", "SEBAGIAN", "LURING", "BELUM TERCATAT", "STOPPED", "TERMINATED"].includes(s)) {
      return "tag-warn";
    }
    if (["ALERT", "BERJALAN", "INFO", "LOCAL", "STATIC_PREVIEW"].includes(s)) {
      return "tag-info";
    }
    return "tag-neutral";
  }

  async function copyText(text, btn) {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const tmp = document.createElement("textarea");
        tmp.value = text;
        tmp.setAttribute("readonly", "");
        tmp.style.position = "fixed";
        tmp.style.left = "-9999px";
        document.body.appendChild(tmp);
        tmp.select();
        document.execCommand("copy");
        document.body.removeChild(tmp);
      }
      if (btn) {
        const prev = btn.textContent;
        btn.textContent = "Tersalin";
        setTimeout(() => {
          btn.textContent = prev;
        }, 1800);
      }
      showToast("Disalin ke clipboard: " + (text.length > 56 ? text.slice(0, 56) + "..." : text));
    } catch (_err) {
      showToast("Gagal menyalin otomatis. Salin teks secara manual.");
    }
  }

  function switchView(viewName) {
    state.view = viewName;
    const views = ["pipeline", "timeline", "ask", "azure"];
    for (const v of views) {
      const sec = $("view-" + v);
      if (sec) sec.hidden = v !== viewName;
    }
    document.querySelectorAll(".view-pill[data-view]").forEach((btn) => {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    });
    document.querySelectorAll(".mob-nav-btn[data-view]").forEach((btn) => {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle("is-active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });

    if (viewName === "pipeline") {
      scheduleEdgeRecompute();
    } else if (viewName === "timeline") {
      renderTimelineView();
    } else if (viewName === "ask") {
      renderAskContext();
      renderAskResults();
    } else if (viewName === "azure") {
      renderLocalCasesTable();
      if (!state.azureData) loadAzureCases();
      if (!state.workbenchData) loadAzureWorkbench();
    }
  }

  function setInspectorMode(mode) {
    state.inspectorMode = mode === "terminal" ? "terminal" : "web";
    document.querySelectorAll("[data-inspector-mode]").forEach((btn) => {
      const active = btn.dataset.inspectorMode === state.inspectorMode;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    });
    if (state.inspectorMode === "terminal" && !state.workbenchData) {
      loadAzureWorkbench();
    }
    renderInspector();
  }

  /* ----------------------------------------------------------------------
   * Dynamic 0.0px Port-Anchored SVG Edges + Auto-Fit + ResizeObserver
   * ---------------------------------------------------------------------- */
  function getPortCenter(nodeId, portName, worldRect, scale) {
    const port = document.querySelector(`#node-${nodeId} [data-port="${portName}"]`);
    if (!port) return null;
    const r = port.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) return null;
    return {
      x: (r.left + r.width / 2 - worldRect.left) / scale,
      y: (r.top + r.height / 2 - worldRect.top) / scale,
    };
  }

  function scheduleEdgeRecompute() {
    if (edgeRafId) cancelAnimationFrame(edgeRafId);
    edgeRafId = requestAnimationFrame(() => {
      edgeRafId = 0;
      recomputeCanvasEdges();
    });
  }

  function recomputeCanvasEdges() {
    const svg = $("canvas-wires");
    const world = $("canvas-world");
    if (!svg || !world || world.hidden) return;
    if (window.matchMedia && window.matchMedia("(max-width: 767px)").matches) {
      clearEl(svg);
      return;
    }

    const worldRect = world.getBoundingClientRect();
    if (worldRect.width <= 0 || world.offsetWidth <= 0) return;
    const scale = worldRect.width / world.offsetWidth || state.zoom || 1;
    clearEl(svg);

    const edges = [
      { from: ["collect", "right"], to: ["extract", "left"], cls: "wire-path", mode: "bezier" },
      { from: ["extract", "right"], to: ["detect", "left"], cls: "wire-path", mode: "bezier" },
      { from: ["detect", "right"], to: ["agent", "left"], cls: "wire-path", mode: "bezier" },
      {
        from: ["agent", "out-ok"],
        to: ["report", "left"],
        cls: "wire-path-pass",
        mode: "bezier",
        pill: { text: "Terverifikasi", width: 88, bgCls: "wire-pill-bg-pass", dy: -4 },
      },
      {
        from: ["agent", "out-reject"],
        to: ["quarantine", "left"],
        cls: "wire-path-reject",
        mode: "bezier",
        pill: { text: "Ditolak", width: 66, bgCls: "wire-pill-bg-reject", dy: 4 },
      },
      { from: ["collect", "bottom"], to: ["protect", "top-collect"], cls: "wire-path-audit", mode: "ortho" },
      { from: ["extract", "bottom"], to: ["protect", "top-extract"], cls: "wire-path-audit", mode: "ortho" },
      { from: ["detect", "bottom"], to: ["protect", "top-detect"], cls: "wire-path-audit", mode: "ortho" },
      { from: ["agent", "bottom"], to: ["protect", "top-agent"], cls: "wire-path-audit", mode: "ortho" },
      { from: ["protect", "right"], to: ["azure", "left"], cls: "wire-path-audit", mode: "bezier" },
    ];

    const pillsToDraw = [];

    for (const edge of edges) {
      const p1 = getPortCenter(edge.from[0], edge.from[1], worldRect, scale);
      const p2 = getPortCenter(edge.to[0], edge.to[1], worldRect, scale);
      if (!p1 || !p2) continue;

      let d = "";
      if (edge.mode === "ortho") {
        const midY = (p1.y + p2.y) / 2;
        if (Math.abs(p1.x - p2.x) < 1.5) {
          d = `M ${p1.x.toFixed(2)} ${p1.y.toFixed(2)} L ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`;
        } else {
          d = `M ${p1.x.toFixed(2)} ${p1.y.toFixed(2)} L ${p1.x.toFixed(2)} ${midY.toFixed(2)} L ${p2.x.toFixed(2)} ${midY.toFixed(2)} L ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`;
        }
      } else {
        const dx = Math.max(24, Math.abs(p2.x - p1.x) * 0.45);
        const c1x = p1.x + dx;
        const c2x = p2.x - dx;
        d = `M ${p1.x.toFixed(2)} ${p1.y.toFixed(2)} C ${c1x.toFixed(2)} ${p1.y.toFixed(2)}, ${c2x.toFixed(2)} ${p2.y.toFixed(2)}, ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`;
        if (edge.pill) {
          const mx = 0.125 * p1.x + 0.375 * c1x + 0.375 * c2x + 0.125 * p2.x;
          const my = 0.5 * (p1.y + p2.y) + (edge.pill.dy || 0);
          pillsToDraw.push({ mx, my, ...edge.pill });
        }
      }
      svg.appendChild(svgEl("path", { d, class: edge.cls }));
    }

    for (const pill of pillsToDraw) {
      const g = svgEl("g", {});
      const h = 20;
      g.appendChild(
        svgEl("rect", {
          x: (pill.mx - pill.width / 2).toFixed(2),
          y: (pill.my - h / 2).toFixed(2),
          width: pill.width,
          height: h,
          rx: 10,
          class: pill.bgCls,
        })
      );
      const txt = svgEl("text", {
        x: pill.mx.toFixed(2),
        y: (pill.my + 3.5).toFixed(2),
        class: "wire-pill-text",
      });
      txt.textContent = pill.text;
      g.appendChild(txt);
      svg.appendChild(g);
    }
  }

  function applyZoom() {
    const world = $("canvas-world");
    const readout = $("btn-zoom-reset");
    if (!world) return;
    const pct = Math.round(state.zoom * 100);
    world.setAttribute("data-zoom", String(pct));
    if (readout) readout.textContent = pct + "%";
    scheduleEdgeRecompute();
  }

  function fitCanvas() {
    const vp = $("canvas-viewport");
    const world = $("canvas-world");
    if (!vp || !world) return;
    if (window.matchMedia && window.matchMedia("(max-width: 767px)").matches) {
      state.zoom = 1;
      applyZoom();
      return;
    }
    const availW = Math.max(320, vp.clientWidth - 36);
    const ratioPct = Math.floor((availW / 1320) * 100);
    let best = ZOOM_STEPS[0];
    for (const step of ZOOM_STEPS) {
      if (step <= 100 && step <= ratioPct) best = step;
    }
    state.zoom = best / 100;
    applyZoom();
  }

  function setupCanvasObservers() {
    if (typeof ResizeObserver === "undefined") return;
    if (canvasResizeObserver) canvasResizeObserver.disconnect();
    canvasResizeObserver = new ResizeObserver(() => scheduleEdgeRecompute());
    const world = $("canvas-world");
    const vp = $("canvas-viewport");
    if (world) canvasResizeObserver.observe(world);
    if (vp) canvasResizeObserver.observe(vp);
    document.querySelectorAll(".flow-node").forEach((n) => canvasResizeObserver.observe(n));
  }

  /* ----------------------------------------------------------------------
   * Real-Data Inline SVG Forensic Activity Sparkline
   * ---------------------------------------------------------------------- */
  function renderVitalsSparkline(detail) {
    const svg = $("vitals-sparkline-svg");
    const pill = $("sparkline-peak-pill");
    const caption = $("sparkline-caption");
    if (!svg) return;
    clearEl(svg);

    const w = 220;
    const h = 56;
    const padX = 6;
    const padY = 8;

    const alerts = detail && Array.isArray(detail.alerts) ? detail.alerts : [];
    const samples = detail && detail.extract && Array.isArray(detail.extract.sample_packets)
      ? detail.extract.sample_packets
      : [];

    const sourceTs = (alerts.length ? alerts.map((a) => Date.parse(a.start_utc)) : samples.map((p) => Date.parse(p.ts_utc)))
      .filter((t) => Number.isFinite(t));

    const buckets = new Array(10).fill(0);
    if (sourceTs.length === 1) {
      buckets[4] = 1;
    } else if (sourceTs.length > 1) {
      const tMin = Math.min(...sourceTs);
      const tMax = Math.max(...sourceTs);
      const span = Math.max(1, tMax - tMin);
      for (const t of sourceTs) {
        const idx = Math.min(buckets.length - 1, Math.floor(((t - tMin) / span) * (buckets.length - 1)));
        buckets[idx] += 1;
      }
    }

    const maxVal = Math.max(1, ...buckets);
    const pts = buckets.map((val, i) => {
      const x = padX + (i / (buckets.length - 1)) * (w - padX * 2);
      const y = h - padY - (val / maxVal) * (h - padY * 2 - 4);
      return { x, y, val };
    });

    // Subtle baseline
    svg.appendChild(svgEl("line", { x1: padX, y1: h - padY, x2: w - padX, y2: h - padY, stroke: "#CFD1C8", "stroke-width": 1.2 }));

    if (pts.length >= 2) {
      let lineD = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
      for (let i = 1; i < pts.length; i += 1) {
        const prev = pts[i - 1];
        const cur = pts[i];
        const mx = (prev.x + cur.x) / 2;
        lineD += ` C ${mx.toFixed(1)} ${prev.y.toFixed(1)}, ${mx.toFixed(1)} ${cur.y.toFixed(1)}, ${cur.x.toFixed(1)} ${cur.y.toFixed(1)}`;
      }
      const areaD = `${lineD} L ${pts[pts.length - 1].x.toFixed(1)} ${(h - padY).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(h - padY).toFixed(1)} Z`;

      svg.appendChild(svgEl("path", { d: areaD, fill: "rgba(225, 244, 57, 0.45)" }));
      svg.appendChild(svgEl("path", { d: lineD, fill: "none", stroke: "#1E201F", "stroke-width": 2.2, "stroke-linecap": "round" }));

      // Peak marker
      let peak = pts[0];
      for (const p of pts) {
        if (p.val > peak.val) peak = p;
      }
      svg.appendChild(svgEl("rect", {
        x: (peak.x - 4).toFixed(1),
        y: (peak.y - 4).toFixed(1),
        width: 8,
        height: 8,
        rx: 2,
        fill: "#E1F439",
        stroke: "#1E201F",
        "stroke-width": 1.8,
      }));
    }

    if (pill) {
      const pktTotal = detail && detail.manifest ? detail.manifest.packets || 0 : 0;
      pill.textContent = alerts.length ? `${alerts.length} alert | ${pktTotal} pkt` : `${pktTotal} paket`;
    }
    if (caption) {
      caption.textContent = alerts.length
        ? `Puncak ${Math.max(...buckets)} alert per segmen waktu UTC`
        : (samples.length ? "0 alert, memplot distribusi sampel paket" : "Belum ada data kronologis");
    }
  }

  /* ----------------------------------------------------------------------
   * Data Loading: Runtime Status + Cases List + Active Case Detail
   * ---------------------------------------------------------------------- */
  async function loadStatus() {
    try {
      const data = await apiJson("/api/status");
      state.status = data;
      const ollamaPill = $("pill-ollama");
      const ollamaText = $("pill-ollama-text");
      const azurePill = $("pill-azure");
      const azureText = $("pill-azure-text");
      const fabChip = $("ai-fab-mode");

      if (data.ollama && data.ollama.online) {
        const modelName = data.ollama.active_default || (data.ollama.models[0] || "aktif");
        if (ollamaText) ollamaText.textContent = "Ollama: " + modelName;
        if (ollamaPill) ollamaPill.classList.add("is-online");
        if (fabChip) {
          fabChip.textContent = modelName;
          fabChip.classList.add("is-online");
        }
      } else {
        const label = isStaticMode() ? "Mode Statis" : "Aturan Luring";
        if (ollamaText) ollamaText.textContent = "AI: " + label;
        if (ollamaPill) ollamaPill.classList.remove("is-online");
        if (fabChip) {
          fabChip.textContent = label;
          fabChip.classList.remove("is-online");
        }
      }

      const az = data.azure || {};
      const acct = az.storage_account || "stnfpkel3ev1212";
      if (az.connected) {
        const shortUser = az.username ? az.username.split("@")[0] : acct;
        if (azureText) azureText.textContent = `Azure: ${shortUser}`;
        if (azurePill) {
          azurePill.classList.add("is-online");
          azurePill.title = az.username ? `Terhubung: ${az.username} (${acct})` : `Terhubung ke ${acct}`;
        }
      } else {
        if (azureText) azureText.textContent = isStaticMode() ? "Azure: Pratinjau" : "Azure: Hubungkan";
        if (azurePill) {
          azurePill.classList.remove("is-online");
          azurePill.title = "Klik untuk menghubungkan Azure Entra ID";
        }
      }

      if ($("azure-account-name")) $("azure-account-name").textContent = acct;
      if (az.subscription_id && $("azure-sub-id")) {
        $("azure-sub-id").textContent = az.subscription_id;
      }
      const logoutBtn = $("btn-azure-logout");
      if (logoutBtn) logoutBtn.hidden = !(az.connected || az.has_cached_login) || isStaticMode();
      const authBanner = $("azure-auth-banner");
      if (authBanner) {
        if (az.connected) {
          const who = az.username ? ` (${az.username})` : "";
          const src = az.auth_source ? ` via ${az.auth_source}` : "";
          authBanner.textContent = `Terhubung ke ${acct}${who}${src}.`;
          authBanner.hidden = false;
        } else {
          authBanner.hidden = true;
        }
      }
      renderAskContext();
    } catch (err) {
      if ($("pill-ollama-text")) $("pill-ollama-text").textContent = "Status: gagal";
      if ($("pill-azure-text")) $("pill-azure-text").textContent = "Azure: gagal";
      showToast("Gagal memeriksa status layanan: " + err.message);
    }
  }

  async function loadCases(preferredCaseId) {
    const select = $("case-select");
    try {
      const data = await apiJson("/api/cases");
      state.cases = data.cases || [];
      clearEl(select);

      if (state.cases.length === 0) {
        select.appendChild(el("option", { value: "" }, "Belum ada kasus lokal"));
        state.activeCaseId = null;
        state.caseDetail = null;
        renderEmptyCaseState();
        renderLocalCasesTable();
        return;
      }

      for (const c of state.cases) {
        const label = `${c.label} (${c.alerts_count} alert, ${c.integrity_status})`;
        select.appendChild(el("option", { value: c.case_id }, label));
      }

      let targetId = preferredCaseId || state.activeCaseId;
      if (!targetId || !state.cases.some((c) => c.case_id === targetId)) {
        const complete = state.cases.find((c) => c.has_report && c.integrity_status === "LULUS");
        targetId = complete ? complete.case_id : state.cases[0].case_id;
      }
      select.value = targetId;
      await loadCaseDetail(targetId);
      renderLocalCasesTable();
    } catch (err) {
      clearEl(select);
      select.appendChild(el("option", { value: "" }, "Gagal memuat kasus"));
      showToast("Gagal memuat daftar kasus: " + err.message);
    }
  }

  async function loadCaseDetail(caseId) {
    if (!caseId) return;
    state.activeCaseId = caseId;
    const body = $("inspector-body");
    clearEl(body);
    body.appendChild(el("p", { class: "muted-note" }, "Memuat artefak kasus " + caseId + "..."));

    try {
      const detail = await apiJson("/api/cases/" + encodeURIComponent(caseId));
      state.caseDetail = detail;
      state.selectedAlertId = detail.alerts.length ? detail.alerts[0].alert_id : null;
      $("canvas-empty").hidden = true;
      $("canvas-world").hidden = false;

      renderSummaryStrip(detail);
      renderVitalsSparkline(detail);
      renderCanvasNodes(detail);
      renderScrubber(detail);
      renderInspector();
      updateGuidedSteps(detail);
      renderAskContext();
      if (state.view === "timeline") renderTimelineView();
      scheduleEdgeRecompute();
    } catch (err) {
      clearEl(body);
      body.appendChild(el("p", { class: "job-error-msg" }, "Gagal memuat kasus: " + err.message));
      showToast("Gagal memuat detail kasus: " + err.message);
    }
  }

  function renderEmptyCaseState() {
    $("canvas-empty").hidden = false;
    $("canvas-world").hidden = true;
    $("sum-file").textContent = "Belum ada kasus";
    $("sum-format").textContent = "Bukti PCAP";
    $("sum-window").textContent = "Belum ada rentang waktu";
    $("sum-packets").textContent = "0 paket";
    $("sum-integrity").textContent = "-";
    $("sum-head").textContent = "-";
    $("sum-alerts").textContent = "0 alert";
    $("sum-techniques").textContent = "0 teknik ATT&CK";
    $("sum-hosts").textContent = "0 host";
    $("sum-agent").textContent = "Belum jalan";
    $("sum-agent-mode").textContent = "Siapkan kasus untuk memulai";
    renderVitalsSparkline(null);
    const body = $("inspector-body");
    clearEl(body);
    body.appendChild(
      el("div", { class: "inspector-card" }, [
        el("h4", null, "Belum ada kasus aktif"),
        el("p", { class: "muted-note" }, "Klik Analisis PCAP Baru untuk mengunggah rekaman paket nyata atau menjalankan kasus sintetis."),
      ])
    );
    renderScrubber(null);
    updateGuidedSteps(null);
  }

  function updateGuidedSteps(detail) {
    const s1 = $("gstep-1");
    const s2 = $("gstep-2");
    const s3 = $("gstep-3");
    const s4 = $("gstep-4");
    if (!s1 || !s2 || !s3 || !s4) return;

    const hasCase = Boolean(detail);
    const integrityOk = Boolean(detail && detail.integrity && detail.integrity.status === "LULUS");
    const hasExtract = Boolean(detail && (detail.alerts.length > 0 || detail.extract.packet_count > 0));
    const hasPdf = Boolean(detail && detail.report && detail.report.has_pdf);

    s1.classList.toggle("is-done", hasCase);
    s2.classList.toggle("is-done", integrityOk);
    s3.classList.toggle("is-done", hasExtract);
    s4.classList.toggle("is-done", hasPdf);

    $("gstep-1-sub").textContent = hasCase ? `Aktif: ${detail.case_id}` : "Unggah PCAP atau pilih kasus";
    $("gstep-2-sub").textContent = integrityOk ? `Rantai LULUS (${detail.integrity.entries} entri)` : "Cek rantai SHA-256 RFC 3227";
    $("gstep-3-sub").textContent = hasExtract ? `${detail.alerts.length} alert, ${detail.extract.hosts.length} host` : "Klik kartu modul untuk bukti paket";
    $("gstep-4-sub").textContent = hasPdf ? "PDF siap, buka Tanya AI" : "Buat laporan PDF atau tanya AI";
  }

  function renderSummaryStrip(detail) {
    const m = detail.manifest || {};
    $("sum-format").textContent = m.format ? `Bukti ${m.format.toUpperCase()}` : "Bukti PCAP";
    $("sum-file").textContent = m.file || detail.case_id;
    $("sum-window").textContent = m.first_utc ? `${m.first_utc} .. ${m.last_utc || "-"}` : "Rentang UTC belum tercatat";
    $("sum-packets").textContent = `${m.packets || 0} paket`;

    const integ = detail.integrity || {};
    $("sum-integrity").textContent = `${integ.status || "-"} (${integ.entries || 0} entri)`;
    $("sum-head").textContent = integ.head ? "head " + shortHash(integ.head) : "belum disegel";

    const techniques = new Set((detail.alerts || []).flatMap((a) => a.attack || []));
    $("sum-alerts").textContent = `${detail.alerts.length} alert`;
    $("sum-techniques").textContent = `${techniques.size} teknik ATT&CK`;
    const zeekRows = Object.values(detail.extract.zeek_counts || {}).reduce((a, b) => a + b, 0);
    $("sum-hosts").textContent = `${detail.extract.hosts.length} host, ${zeekRows} log Zeek`;

    const ag = detail.agent || {};
    if (ag.available) {
      if (ag.handoff_error) {
        $("sum-agent").textContent = "Klaim ditahan";
        $("sum-agent-mode").textContent = `Mode: ${ag.mode || "-"} (verifikasi handoff gagal)`;
      } else {
        $("sum-agent").textContent = `${ag.verified_count} lulus, ${ag.rejected_count} tolak`;
        $("sum-agent-mode").textContent = `Mode: ${ag.mode || "-"} (handoff terverifikasi)`;
      }
    } else {
      $("sum-agent").textContent = "Belum jalan";
      $("sum-agent-mode").textContent = "Klik modul 5b untuk triase";
    }
  }

  function updateNodeCard(nodeId, badgeText, metricText, subText) {
    const card = $("node-" + nodeId);
    if (!card) return;
    const badge = card.querySelector('[data-field="badge"]');
    const metric = card.querySelector('[data-field="metric"]');
    const sub = card.querySelector('[data-field="subtitle"]');
    if (badge) {
      badge.textContent = badgeText;
      badge.className = "status-tag " + statusTagClass(badgeText);
    }
    if (metric) metric.textContent = metricText;
    if (sub) sub.textContent = subText;
  }

  function renderCanvasNodes(detail) {
    for (const n of detail.nodes || []) {
      updateNodeCard(n.id, n.badge, n.metric, n.subtitle);
    }
    const rej = detail.agent ? detail.agent.rejected_count : 0;
    updateNodeCard(
      "quarantine",
      rej > 0 ? rej + " DITOLAK" : "0 DITOLAK",
      rej > 0 ? `${rej} klaim dikarantina` : "Tidak ada klaim ditolak",
      rej > 0 ? "TIDAK TERVERIFIKASI" : "Semua klaim konsisten"
    );

    if (detail.integrity && detail.integrity.head) {
      const protectSub = $("node-protect")?.querySelector('[data-field="subtitle"]');
      if (protectSub) protectSub.textContent = "head: " + shortHash(detail.integrity.head);
    }
    applyNodeSelection();
    applyOwnerFilter();
  }

  function applyNodeSelection() {
    document.querySelectorAll(".flow-node").forEach((btn) => {
      const selected = btn.dataset.node === state.selectedNode;
      btn.classList.toggle("is-selected", selected);
      btn.setAttribute("aria-pressed", String(selected));
    });
  }

  function applyOwnerFilter() {
    document.querySelectorAll(".filter-chip").forEach((btn) => {
      const active = btn.dataset.owner === state.ownerFilter;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    });
    document.querySelectorAll(".flow-node").forEach((node) => {
      if (state.ownerFilter === "all") {
        node.classList.remove("is-dimmed");
      } else {
        const match = node.dataset.owner === state.ownerFilter;
        node.classList.toggle("is-dimmed", !match);
      }
    });
  }

  /* ----------------------------------------------------------------------
   * Bottom Floating Timeline Scrubber
   * ---------------------------------------------------------------------- */
  function renderScrubber(detail) {
    const rangeEl = $("scrubber-range");
    const trackEl = $("scrubber-track");
    const activeEl = $("scrubber-active");
    clearEl(trackEl);

    if (!detail || !detail.alerts || detail.alerts.length === 0) {
      rangeEl.textContent = detail && detail.manifest.first_utc
        ? `${detail.manifest.first_utc} .. ${detail.manifest.last_utc}`
        : "Tidak ada rentang waktu";
      trackEl.appendChild(el("span", { class: "muted-note" }, "Belum ada alert pada kasus ini."));
      activeEl.textContent = "Tidak ada penanda kejadian";
      return;
    }

    const alerts = detail.alerts;
    rangeEl.textContent = `${alerts[0].start_utc} .. ${alerts[alerts.length - 1].end_utc}`;

    alerts.forEach((alert, idx) => {
      const isSelected = alert.alert_id === state.selectedAlertId;
      const timeShort = (alert.start_utc || "").replace(/^.*T/, "").replace("Z", "");
      const pin = el(
        "button",
        {
          type: "button",
          class: "scrubber-pin" + (isSelected ? " is-active" : ""),
          "aria-pressed": String(isSelected),
          onClick: () => {
            state.selectedAlertId = alert.alert_id;
            state.selectedNode = "detect";
            applyNodeSelection();
            renderScrubber(detail);
            renderInspector();
          },
        },
        [
          el("span", { class: "scrubber-pin-idx" }, String(idx + 1)),
          el("span", null, `${alert.alert_id} (${timeShort || "UTC"})`),
        ]
      );
      trackEl.appendChild(pin);
    });

    const current = alerts.find((a) => a.alert_id === state.selectedAlertId) || alerts[0];
    activeEl.textContent = `${current.alert_id}: ${current.label} (${current.src} -> ${current.dst})`;
  }

  /* ----------------------------------------------------------------------
   * Dual-Mode Right Inspector Panel (Mode Web | Mode Terminal Azure)
   * ---------------------------------------------------------------------- */
  function kvCard(title, rows, extraChildren) {
    const dl = el("dl", { class: "kv-list" });
    for (const [k, v, isMono] of rows) {
      dl.appendChild(el("dt", null, k));
      dl.appendChild(el("dd", { class: isMono ? "mono" : null }, v === null || v === undefined || v === "" ? "-" : String(v)));
    }
    const items = [el("h4", null, title), dl];
    if (Array.isArray(extraChildren)) items.push(...extraChildren);
    return el("div", { class: "inspector-card" }, items);
  }

  function renderInspector() {
    const detail = state.caseDetail;
    const nodeId = state.selectedNode;
    const meta = NODE_META[nodeId] || { step: "Modul", title: nodeId, logo: "static/logos/python.svg" };
    $("inspector-step").textContent = meta.step;
    $("inspector-title").textContent = meta.title;
    const logoImg = $("inspector-logo");
    if (logoImg && meta.logo) {
      logoImg.src = meta.logo;
      logoImg.alt = meta.title;
    }

    const badge = $("inspector-badge");
    const body = $("inspector-body");
    clearEl(body);

    if (!detail) {
      badge.textContent = "KOSONG";
      badge.className = "status-tag tag-neutral";
      body.appendChild(el("p", { class: "muted-note" }, "Pilih atau buat kasus untuk memeriksa artefak."));
      return;
    }

    const nodeInfo = (detail.nodes || []).find((n) => n.id === nodeId);
    const badgeText = nodeId === "quarantine"
      ? `${detail.agent.rejected_count} DITOLAK`
      : (nodeInfo ? nodeInfo.badge : "SIAP");
    badge.textContent = badgeText;
    badge.className = "status-tag " + statusTagClass(badgeText);

    if (state.inspectorMode === "terminal") {
      renderInspectorTerminal(body, detail, nodeId);
      return;
    }

    if (nodeId === "collect") renderInspectorCollect(body, detail);
    else if (nodeId === "protect") renderInspectorProtect(body, detail);
    else if (nodeId === "extract") renderInspectorExtract(body, detail);
    else if (nodeId === "detect") renderInspectorDetect(body, detail);
    else if (nodeId === "agent") renderInspectorAgent(body, detail, false);
    else if (nodeId === "quarantine") renderInspectorAgent(body, detail, true);
    else if (nodeId === "report") renderInspectorReport(body, detail);
    else if (nodeId === "azure") renderInspectorAzure(body, detail);
  }

  function renderInspectorTerminal(body, detail, nodeId) {
    const views = detail.terminal_views || {};
    const tv = views[nodeId] || {
      title: NODE_META[nodeId] ? NODE_META[nodeId].title : nodeId,
      shell_label: "wb-arya@rg-nfp-app | job-nfp",
      azure_cmd: "wb status",
      local_cmd: `python -m nfp verify --case cases/${detail.path}`,
      output_lines: ["Tidak ada cuplikan terminal untuk modul ini."],
    };

    const copyAzBtn = el("button", { type: "button", class: "term-copy-btn" }, "Salin Perintah");
    copyAzBtn.addEventListener("click", () => copyText(tv.azure_cmd, copyAzBtn));

    const copyLocBtn = el("button", { type: "button", class: "term-copy-btn" }, "Salin Perintah");
    copyLocBtn.addEventListener("click", () => copyText(tv.local_cmd, copyLocBtn));

    const openLiveTermBtn = el("button", { type: "button", class: "term-copy-btn" }, "Buka Terminal Live");
    openLiveTermBtn.addEventListener("click", () => {
      const targetTab = nodeId === "azure" ? "cloud_logs" : "local_nfp";
      const targetAction = nodeId === "protect" ? "verify_case" : (nodeId === "detect" ? "validate_rules" : "full_audit");
      openBottomTerminal(targetTab, { autoRun: true, action: targetAction });
    });

    const termWin = el("div", { class: "terminal-window" }, [
      el("div", { class: "terminal-header" }, [
        el("span", { class: "terminal-ident" }, [
          el("img", { src: "static/logos/azure.svg", alt: "Azure Workbench", width: "15", height: "15" }),
          el("span", null, tv.shell_label || "wb-arya@rg-nfp-app | job-nfp"),
        ]),
        openLiveTermBtn,
      ]),
      el("div", { class: "terminal-body" }, [
        el("div", { class: "term-cmd-box" }, [
          el("div", { class: "term-cmd-head" }, [
            el("span", null, "Perintah Azure Workbench (wb / az)"),
            copyAzBtn,
          ]),
          el("pre", { class: "term-cmd-line" }, "$ " + tv.azure_cmd),
        ]),
        el("div", { class: "term-cmd-box" }, [
          el("div", { class: "term-cmd-head" }, [
            el("span", null, "Perintah CLI Lokal (python -m nfp)"),
            copyLocBtn,
          ]),
          el("pre", { class: "term-cmd-line" }, "$ " + tv.local_cmd),
        ]),
        el("pre", { class: "term-output" }, (tv.output_lines || []).join("\n")),
      ]),
    ]);
    body.appendChild(termWin);

    // Compact Live Azure Compute Status Card right below terminal output
    const wb = state.workbenchData;
    const computeCard = el("div", { class: "inspector-card" });
    const refreshBtn = el("button", { type: "button", class: "btn-small" }, "Segarkan Azure");
    refreshBtn.addEventListener("click", async () => {
      await loadAzureWorkbench();
      if (state.inspectorMode === "terminal") renderInspector();
    });
    const openAzBtn = el("button", { type: "button", class: "btn-small" }, "Buka Panel Workbench");
    openAzBtn.addEventListener("click", () => switchView("azure"));

    computeCard.appendChild(
      el("div", { class: "node-head" }, [
        el("h4", null, "Live Azure Compute (rg-nfp-app)"),
        el("span", { class: "status-tag " + (wb && wb.connected ? "tag-pass" : "tag-warn") }, wb && wb.connected ? "TERHUBUNG" : "LURING"),
      ])
    );

    if (!wb) {
      computeCard.appendChild(el("p", { class: "muted-note" }, "Memeriksa status job-nfp dan wb-arya..."));
    } else if (!wb.connected) {
      computeCard.appendChild(el("p", { class: "muted-note" }, wb.error || "Belum masuk Azure Entra ID. Buka tab Azure & Kasus untuk 1-klik Hubungkan Azure."));
    } else {
      const latestJob = (wb.job_executions || [])[0];
      const wbArya = (wb.workbenches || []).find((w) => String(w.name || "").includes("arya")) || (wb.workbenches || [])[0];
      const wbState = wbArya ? (wbArya.group_state || wbArya.container_state || wbArya.state || wbArya.status || "-") : "-";
      const ruleInfo = summarizeActiveRules(wb);
      const logInfo = extractWbLogInfo(wb);
      const rows = [
        ["Eksekusi job-nfp", latestJob ? `${latestJob.name} (${latestJob.status})` : "Belum ada eksekusi"],
        ["Workbench ACI", wbArya ? `${wbArya.name} (${wbState})` : `${(wb.workbenches || []).length} kontainer`],
        ["Aturan aktif", ruleInfo.shortLabel],
      ];
      const dl = el("dl", { class: "kv-list" });
      for (const [k, v] of rows) {
        dl.appendChild(el("dt", null, k));
        dl.appendChild(el("dd", { class: "mono" }, v));
      }
      computeCard.appendChild(dl);
      if (logInfo.lines.length) {
        computeCard.appendChild(
          el("details", { class: "trace-details" }, [
            el("summary", null, `Lihat log kontainer ${logInfo.containerGroup} (${logInfo.lines.length} baris)`),
            el("pre", { class: "code-block" }, logInfo.lines.slice(-20).join("\n")),
          ])
        );
      } else if (logInfo.error) {
        computeCard.appendChild(el("p", { class: "muted-note" }, `Log ${logInfo.containerGroup}: ${logInfo.error}`));
      }
    }
    computeCard.appendChild(el("div", { class: "action-row" }, [refreshBtn, openAzBtn]));
    body.appendChild(computeCard);
  }

  function renderInspectorCollect(body, detail) {
    const m = detail.manifest || {};
    const extras = [];
    if (m.evidence_sha256) {
      const btn = el("button", { type: "button", class: "btn-small" }, "Salin SHA-256 Bukti");
      btn.addEventListener("click", () => copyText(m.evidence_sha256, btn));
      extras.push(el("div", { class: "action-row" }, [btn]));
    }
    body.appendChild(
      kvCard(
        "Metadata Akuisisi (manifest.json)",
        [
          ["Berkas", m.file || "-"],
          ["Format", m.format || "-"],
          ["Ukuran", formatBytes(m.size_bytes)],
          ["Jumlah paket", m.packets || 0],
          ["Paket pertama UTC", m.first_utc || "-", true],
          ["Paket terakhir UTC", m.last_utc || "-", true],
          ["TLS Key Log", m.has_keylog ? "Tersedia (" + m.keylog_source + ")" : "Tidak ada"],
          ["Mesin ekstraktor", m.extractor_engine || detail.extract.engine || "-"],
          ["SHA-256 bukti", m.evidence_sha256 || "Belum tercatat", true],
        ],
        extras
      )
    );
  }

  function renderInspectorProtect(body, detail) {
    const integ = detail.integrity || {};
    const verifyBtn = el("button", { type: "button", class: "btn-primary" }, "Verifikasi Rantai Sekarang");
    verifyBtn.addEventListener("click", () => runLiveVerify(verifyBtn));

    const actions = [verifyBtn];
    if (integ.head) {
      const copyBtn = el("button", { type: "button", class: "btn-small" }, "Salin Hash Akhir");
      copyBtn.addEventListener("click", () => copyText(integ.head, copyBtn));
      actions.push(copyBtn);
    }

    body.appendChild(
      kvCard(
        "Status Integritas RFC 3227",
        [
          ["Status", integ.status || "-"],
          ["Status penutupan", integ.closed ? "Tertutup (case_closed)" : "Masih terbuka"],
          ["Entri custody.jsonl", integ.entries || 0],
          ["Berkas diperiksa", integ.files_checked || 0],
          ["Hash akhir (head)", integ.head || "-", true],
        ],
        [el("div", { class: "action-row" }, actions)]
      )
    );

    if (integ.problems && integ.problems.length) {
      const list = el("ul", { class: "muted-note" });
      for (const p of integ.problems) list.appendChild(el("li", null, p));
      body.appendChild(el("div", { class: "inspector-card quarantine-card" }, [el("h4", null, "Temuan Masalah Integritas"), list]));
    }

    if (integ.warnings && integ.warnings.length) {
      const list = el("ul", { class: "muted-note" });
      for (const w of integ.warnings) list.appendChild(el("li", null, w));
      body.appendChild(el("div", { class: "inspector-card" }, [el("h4", null, "Peringatan (" + integ.warnings.length + ")"), list]));
    }

    if (detail.custody && detail.custody.length) {
      const card = el("div", { class: "inspector-card" }, [el("h4", null, `Entri Rantai Custody (${detail.custody.length})`)]);
      const table = el("table", { class: "data-table" });
      table.appendChild(el("thead", null, [el("tr", null, [el("th", null, "Aksi"), el("th", null, "Modul"), el("th", null, "Berkas")])]));
      const tbody = el("tbody");
      for (const e of detail.custody.slice(0, 25)) {
        const pathLabel = e.path ? String(e.path).replace(/^.*[\\/]/, "") : "-";
        tbody.appendChild(
          el("tr", null, [
            el("td", { class: "mono" }, e.action || "-"),
            el("td", null, e.module || "-"),
            el("td", { class: "mono" }, pathLabel),
          ])
        );
      }
      table.appendChild(tbody);
      card.appendChild(el("div", { class: "table-scroll" }, [table]));
      body.appendChild(card);
    }
  }

  function renderInspectorExtract(body, detail) {
    const ext = detail.extract || {};
    const zeekEntries = Object.entries(ext.zeek_counts || {});
    const zeekCard = el("div", { class: "inspector-card" }, [
      el("div", { class: "node-head" }, [
        el("h4", null, "Distribusi Log Zeek"),
        el("span", { class: "status-tag tag-neutral mono" }, ext.engine || "-"),
      ]),
    ]);
    if (!zeekEntries.length) {
      zeekCard.appendChild(el("p", { class: "muted-note" }, "Belum ada berkas log Zeek."));
    } else {
      const maxCnt = Math.max(1, ...zeekEntries.map(([, c]) => Number(c) || 0));
      const bars = el("div", { class: "mini-bars" });
      for (const [name, count] of zeekEntries) {
        const pct = Math.max(4, Math.round(((Number(count) || 0) / maxCnt) * 100));
        const fill = el("div", { class: "mini-bar-fill" });
        fill.style.width = pct + "%";
        bars.appendChild(
          el("div", { class: "mini-bar-row" }, [
            el("span", { class: "mono" }, name + ".log"),
            el("div", { class: "mini-bar-track" }, [fill]),
            el("strong", { class: "mono" }, String(count)),
          ])
        );
      }
      zeekCard.appendChild(bars);
    }
    body.appendChild(zeekCard);

    const hostCard = el("div", { class: "inspector-card" }, [el("h4", null, `Profil Host (${ext.hosts.length})`)]);
    if (!ext.hosts.length) {
      hostCard.appendChild(el("p", { class: "muted-note" }, "Belum ada data hosts.json."));
    } else {
      for (const h of ext.hosts.slice(0, 12)) {
        hostCard.appendChild(
          el("div", { class: "host-item" }, [
            el("strong", { class: "mono" }, `${h.ip}${h.hostname ? " (" + h.hostname + ")" : ""}`),
            el("span", { class: "muted-note" }, `${h.role || "Host"} | ${h.alerts} alert${h.mac ? " | MAC " + h.mac : ""}`),
          ])
        );
      }
    }
    body.appendChild(hostCard);

    const objCard = el("div", { class: "inspector-card" }, [el("h4", null, `Objek HTTP Karantina (${ext.http_objects.length})`)]);
    if (!ext.http_objects.length) {
      objCard.appendChild(el("p", { class: "muted-note" }, "Tidak ada objek HTTP terekspor."));
    } else {
      for (const o of ext.http_objects.slice(0, 8)) {
        objCard.appendChild(
          el("div", { class: "host-item" }, [
            el("strong", { class: "mono" }, o.filename || o.quarantine_file || "objek"),
            el("span", { class: "muted-note mono" }, `UID ${o.zeek_uid || "-"} | ${formatBytes(o.size_bytes)} | ${shortHash(o.sha256)}`),
          ])
        );
      }
    }
    body.appendChild(objCard);

    body.appendChild(
      kvCard("Indeks Paket SQLite (packets.sqlite)", [
        ["Total paket terindeks", ext.packet_count || 0],
        ["Sampel ditampilkan", (ext.sample_packets || []).length + " frame awal"],
      ])
    );
  }

  function renderInspectorDetect(body, detail) {
    const alerts = detail.alerts || [];
    if (!alerts.length) {
      body.appendChild(
        el("div", { class: "inspector-card" }, [
          el("h4", null, "Tidak ada alert terdeteksi"),
          el("p", { class: "muted-note" }, "Detektor deterministik tidak menemukan anomali pada ambang konfigurasi aktif."),
        ])
      );
      return;
    }

    // Forensic alert token pills
    const tokenCard = el("div", { class: "inspector-card" }, [el("h4", null, `Token Alert Cepat (${alerts.length})`)]);
    const tokenRow = el("div", { class: "token-pill-list" });
    for (const a of alerts.slice(0, 12)) {
      const pillBtn = el(
        "button",
        {
          type: "button",
          class: "forensic-token-pill",
          onClick: () => {
            state.selectedAlertId = a.alert_id;
            renderScrubber(detail);
            renderInspector();
          },
        },
        [
          el("span", { class: "token-pill-badge" }, a.alert_id),
          el("span", null, a.type),
        ]
      );
      tokenRow.appendChild(pillBtn);
    }
    tokenCard.appendChild(tokenRow);
    body.appendChild(tokenCard);

    for (const alert of alerts) {
      const isFocused = alert.alert_id === state.selectedAlertId;
      const card = el("div", { class: "inspector-card" + (isFocused ? " is-focused-alert" : "") });
      card.appendChild(
        el("div", { class: "node-head" }, [
          el("h4", null, `${alert.alert_id}: ${alert.label}`),
          el("span", { class: "status-tag " + statusTagClass(alert.severity) }, alert.severity.toUpperCase()),
        ])
      );
      card.appendChild(el("div", { class: "muted-note mono" }, `${alert.start_utc} | ${alert.src} -> ${alert.dst}`));
      if (alert.attack && alert.attack.length) {
        const chips = el("div", { class: "citation-list" });
        for (const t of alert.attack) chips.appendChild(el("span", { class: "citation-chip" }, t));
        card.appendChild(chips);
      }
      if (alert.reasons && alert.reasons.length) {
        card.appendChild(el("p", { class: "muted-note" }, alert.reasons.join("; ")));
      }
      if (alert.wireshark_filter) {
        const copyBtn = el("button", { type: "button", class: "btn-small" }, "Salin Filter");
        copyBtn.addEventListener("click", () => copyText(alert.wireshark_filter, copyBtn));
        card.appendChild(
          el("div", { class: "filter-box" }, [
            el("code", null, alert.wireshark_filter),
            copyBtn,
          ])
        );
      }
      const askAlertBtn = el("button", { type: "button", class: "btn-small" }, "Tanya AI tentang Alert Ini");
      askAlertBtn.addEventListener("click", () => {
        const firstFrame = alert.frame_number && alert.frame_number[0];
        const prefill = firstFrame
          ? `Jelaskan bukti pada alert ${alert.alert_id} (frame ${firstFrame}) dan kaitannya dengan host ${alert.src}.`
          : `Jelaskan bukti pada alert ${alert.alert_id} (${alert.type}) dari ${alert.src} ke ${alert.dst}.`;
        openAiPopup(prefill);
      });
      card.appendChild(el("div", { class: "action-row" }, [askAlertBtn]));
      body.appendChild(card);
    }
  }

  function renderMismatchKv(title, obj) {
    const col = el("div", { class: "mismatch-col" }, [el("span", { class: "mismatch-col-title" }, title)]);
    const entries = obj && typeof obj === "object" ? Object.entries(obj) : [];
    if (!entries.length) {
      col.appendChild(el("span", { class: "mismatch-row" }, "Tidak ada detail tambahan."));
      return col;
    }
    for (const [k, v] of entries) {
      const valText = Array.isArray(v) ? v.join(", ") : String(v);
      col.appendChild(el("div", { class: "mismatch-row mono" }, `${k}: ${valText}`));
    }
    return col;
  }

  function renderRejectedFindingCard(f) {
    const parts = [];
    if (f.alert_id) parts.push(String(f.alert_id));
    if (f.zeek_uid) parts.push(String(f.zeek_uid));
    if (typeof f.frame_number === "number" && f.frame_number >= 1) parts.push("frame " + f.frame_number);
    const titleText = parts.length ? "DITOLAK: " + parts.join(" | ") : "DITOLAK: Kandidat Tidak Konsisten";

    const card = el("div", { class: "inspector-card claim-card quarantine-card" });
    card.appendChild(
      el("div", { class: "node-head" }, [
        el("h4", null, titleText),
        el("span", { class: "status-tag tag-fail" }, "TIDAK TERVERIFIKASI"),
      ])
    );
    card.appendChild(el("p", { class: "muted-note" }, f.reason || "Alert, koneksi Zeek, dan paket tidak konsisten."));

    const mm = f.mismatch && typeof f.mismatch === "object" ? f.mismatch : null;
    if (mm) {
      if (Array.isArray(mm.checks_failed) && mm.checks_failed.length) {
        const checksBox = el("div", { class: "mismatch-checks" });
        for (const code of mm.checks_failed) {
          checksBox.appendChild(el("span", { class: "check-pill" }, CHECK_LABELS[code] || code));
        }
        card.appendChild(checksBox);
      }
      const leftData = { ...(mm.candidate || {}), ...(mm.expected || {}) };
      const rightData = mm.observed || {};
      if (Object.keys(leftData).length || Object.keys(rightData).length) {
        card.appendChild(
          el("div", { class: "mismatch-grid" }, [
            renderMismatchKv("Yang Diklaim / Acuan Alert", leftData),
            renderMismatchKv("Fakta Aktual di Log & Paket", rightData),
          ])
        );
      }
    }
    return card;
  }

  function renderVerifiedFindingCard(f) {
    const card = el("div", { class: "inspector-card claim-card" });
    const attackList = Array.isArray(f.attack) ? f.attack : [];
    card.appendChild(
      el("div", { class: "node-head" }, [
        el("h4", null, `${f.alert_id || "Temuan"}: ${f.tactic || "Sintesis"}`),
        el("span", { class: "status-tag tag-pass" }, "TERVERIFIKASI"),
      ])
    );

    if (f.start_utc || attackList.length) {
      const metaRow = el("div", { class: "action-row" });
      if (f.start_utc) {
        const wib = formatWib(f.start_utc);
        metaRow.appendChild(el("span", { class: "muted-note mono" }, wib ? `${f.start_utc} (${wib})` : f.start_utc));
      }
      for (const tech of attackList) {
        metaRow.appendChild(el("span", { class: "status-tag tag-info mono" }, tech));
      }
      card.appendChild(metaRow);
    }

    card.appendChild(el("p", { class: "muted-note" }, f.claim || ""));

    if (f.relation && typeof f.relation === "object") {
      const prevId = f.previous_alert_id ? `setelah ${f.previous_alert_id} ` : "";
      const secs = typeof f.relation.elapsed_seconds === "number" ? `(${f.relation.elapsed_seconds.toFixed(2)} detik)` : "";
      card.appendChild(el("div", { class: "relation-note" }, `Korelasi urutan: ${prevId}${secs}`.trim()));
    }

    if (Array.isArray(f.citations) && f.citations.length) {
      const cites = el("div", { class: "citation-list" });
      for (const c of f.citations) cites.appendChild(el("span", { class: "citation-chip" }, c));
      card.appendChild(cites);
    }
    if (f.filter) {
      const btn = el("button", { type: "button", class: "btn-small" }, "Salin Filter Wireshark");
      btn.addEventListener("click", () => copyText(f.filter, btn));
      card.appendChild(el("div", { class: "filter-box" }, [el("code", null, f.filter), btn]));
    }
    return card;
  }

  function renderInspectorAgent(body, detail, quarantineOnly) {
    const ag = detail.agent || {};
    const triageBtn = el("button", { type: "button", class: "btn-primary" }, "Jalankan Triase Ulang");
    triageBtn.addEventListener("click", () => runLiveTriage(triageBtn));

    // ALWAYS open floating pop-up directly without switching tabs!
    const askBtn = el("button", { type: "button", class: "btn-outline", "data-open-popup": "true" }, "Buka Tanya Jawab AI");
    askBtn.addEventListener("click", () => {
      const firstRej = (ag.findings || []).find((f) => f && f.verified !== true);
      const firstRejId = firstRej && firstRej.alert_id ? String(firstRej.alert_id) : "";
      const prefill = quarantineOnly
        ? (firstRejId
            ? `Mengapa alert ${firstRejId} ditolak Citation Verifier dan bagaimana urutan alert pada kasus ini?`
            : "Ringkas urutan alert dan alasan klaim ditolak pada kasus ini.")
        : "";
      openAiPopup(prefill);
    });

    if (!ag.available) {
      body.appendChild(
        el("div", { class: "inspector-card" }, [
          el("h4", null, "Lapisan 5b belum dijalankan"),
          el("p", { class: "muted-note" }, "Jalankan triase read-only untuk menyusun korelasi ATT&CK dengan Deterministic Citation Verifier."),
          el("div", { class: "action-row" }, [triageBtn, askBtn]),
        ])
      );
      return;
    }

    const inf = (ag.inference && ag.inference[0]) || null;
    const summaryRows = [
      ["Mode aktif", ag.mode || "-"],
      ["Mode diminta", ag.requested_mode || "-"],
      ["Handoff verify_handoff()", ag.handoff_verified ? "LULUS" : "PERLU CEK"],
      ["Klaim terverifikasi", ag.verified_count],
      ["Klaim ditolak", ag.rejected_count],
      ["Pemanggilan tool", ag.tool_calls],
    ];
    if (inf) {
      summaryRows.push(["Model Ollama", inf.model || "-", true]);
      if (inf.eval_count !== undefined) {
        summaryRows.push(["Token inferensi", `${inf.prompt_eval_count || 0} prompt / ${inf.eval_count} output`, true]);
      }
      if (inf.total_duration) {
        summaryRows.push(["Durasi inferensi", (inf.total_duration / 1e9).toFixed(2) + " detik"]);
      }
    }
    if (ag.handoff_error) {
      summaryRows.push(["Catatan handoff", ag.handoff_error]);
    }

    body.appendChild(
      kvCard("Ringkasan Citation Verifier", summaryRows, [el("div", { class: "action-row" }, [triageBtn, askBtn])])
    );

    if (ag.handoff_error) {
      body.appendChild(
        el("div", { class: "inspector-card quarantine-card" }, [
          el("div", { class: "node-head" }, [
            el("h4", null, "Peringatan Integritas Lapisan 5b"),
            el("span", { class: "status-tag tag-fail" }, "TIDAK TERVERIFIKASI"),
          ]),
          el("p", { class: "muted-note" }, "Klaim terverifikasi disembunyikan karena verifikasi handoff Lapisan 5b gagal atau custody.jsonl tidak tersedia."),
          el("p", { class: "muted-note" }, "Detail: " + ag.handoff_error),
        ])
      );
      if (!quarantineOnly && ag.trace && ag.trace.length) {
        const traceCard = el("div", { class: "inspector-card" }, [
          el("h4", null, `Jejak Audit Tool (${ag.trace.length} baris)`),
          el("pre", { class: "code-block" }, ag.trace.map((r) => JSON.stringify(r)).join("\n")),
        ]);
        body.appendChild(traceCard);
      }
      return;
    }

    const findings = ag.findings || [];
    const filtered = quarantineOnly
      ? findings.filter((f) => f.verified !== true)
      : findings;

    if (!filtered.length) {
      body.appendChild(
        el("div", { class: "inspector-card" }, [
          el("h4", null, quarantineOnly ? "Karantina kosong" : "Belum ada klaim"),
          el("p", { class: "muted-note" }, quarantineOnly
            ? "Seluruh klaim pada kasus ini lulus pemeriksaan silang terhadap Zeek dan SQLite."
            : "Tidak ada temuan pada agent_findings.json."),
        ])
      );
      return;
    }

    for (const f of filtered) {
      body.appendChild(f.verified === true ? renderVerifiedFindingCard(f) : renderRejectedFindingCard(f));
    }

    if (!quarantineOnly && ag.trace && ag.trace.length) {
      const details = el("details", { class: "trace-details" }, [
        el("summary", null, `Lihat Jejak Audit Tool (${ag.trace.length} baris)`),
        el("pre", { class: "code-block" }, ag.trace.map((r) => JSON.stringify(r)).join("\n")),
      ]);
      body.appendChild(el("div", { class: "inspector-card" }, [details]));
    }
  }

  function renderInspectorReport(body, detail) {
    const rep = detail.report || {};
    const actions = [];
    if (rep.has_pdf) {
      actions.push(
        el("a", {
          href: artifactUrl(detail.case_id, "report.pdf", rep.pdf_url),
          target: "_blank",
          rel: "noopener",
          class: "btn-primary",
        }, "Buka report.pdf")
      );
    }
    if (rep.has_html) {
      actions.push(
        el("a", {
          href: artifactUrl(detail.case_id, "timeline.html", rep.html_url),
          target: "_blank",
          rel: "noopener",
          class: "btn-outline",
        }, "Buka timeline.html")
      );
    }

    body.appendChild(
      kvCard(
        "Laporan Investigasi DFIR Luring",
        [
          ["timeline.html", rep.has_html ? "Tersedia" : "Belum dibuat"],
          ["report.pdf", rep.has_pdf ? "Tersedia" : "Belum dibuat"],
        ],
        actions.length
          ? [el("div", { class: "action-row" }, actions)]
          : [el("p", { class: "muted-note" }, ["Jalankan ", el("code", null, "nfp report"), " atau buat kasus baru untuk menghasilkan PDF dan HTML."])]
      )
    );

    const jsonCard = el("div", { class: "inspector-card" }, [
      el("h4", null, isStaticMode() ? "Unduh Snapshot Kasus (Mode Statis)" : "Unduh Artefak JSON / Custody"),
    ]);
    const links = el("div", { class: "action-row" });
    if (isStaticMode()) {
      links.appendChild(
        el("a", {
          href: `./data/cases/${encodeURIComponent(detail.case_id)}.json`,
          target: "_blank",
          rel: "noopener",
          class: "btn-small",
        }, "Unduh Snapshot Kasus (JSON Tersanitasi)")
      );
      jsonCard.appendChild(links);
      jsonCard.appendChild(
        el("p", { class: "muted-note" }, [
          "Berkas artefak mentah (",
          el("code", null, "custody.jsonl"),
          ", ",
          el("code", null, "manifest.json"),
          ", ",
          el("code", null, "alerts.json"),
          ") tersedia saat menjalankan server lokal ",
          el("code", null, "python -m nfp web"),
          ".",
        ])
      );
    } else {
      for (const file of ["manifest.json", "alerts.json", "agent_findings.json", "custody.jsonl", "hosts.json"]) {
        links.appendChild(
          el("a", {
            href: artifactUrl(detail.case_id, file, null),
            target: "_blank",
            rel: "noopener",
            class: "btn-small",
          }, file)
        );
      }
      jsonCard.appendChild(links);
    }
    body.appendChild(jsonCard);
  }

  function renderInspectorAzure(body, detail) {
    const az = detail.azure_meta;
    const openBtn = el("button", { type: "button", class: "btn-primary" }, "Buka Katalog & Workbench Azure");
    openBtn.addEventListener("click", () => switchView("azure"));
    const termBtn = el("button", { type: "button", class: "btn-outline" }, "Lihat di Mode Terminal Azure");
    termBtn.addEventListener("click", () => setInspectorMode("terminal"));

    if (!az) {
      body.appendChild(
        el("div", { class: "inspector-card" }, [
          el("h4", null, "Kasus Lokal"),
          el("p", { class: "muted-note" }, "Kasus ini belum memiliki bundel STIX 2.1 atau stempel waktu RFC 3161 (.tsr) dari worker job-nfp. Buka tab Azure & Kasus atau alihkan ke Mode Terminal Azure untuk melihat status rg-nfp-app."),
          el("div", { class: "action-row" }, [openBtn, termBtn]),
        ])
      );
      return;
    }

    const rows = [
      ["STIX 2.1", az.has_stix ? az.stix_files.join(", ") : "Tidak ada"],
      ["Timestamp RFC 3161 (.tsr)", az.has_tsr ? az.tsr_files.join(", ") : "Tidak ada"],
      ["Log worker job-nfp", az.has_run_log ? `${(az.run_log || []).length} baris` : "Tidak ada"],
      ["Objek STIX", az.stix_summary ? az.stix_summary.object_count : 0],
    ];
    body.appendChild(kvCard("Metadata Azure Vault", rows, [el("div", { class: "action-row" }, [openBtn, termBtn])]));
  }

  /* ----------------------------------------------------------------------
   * Live Actions: Verify Chain & Re-Run Triage
   * ---------------------------------------------------------------------- */
  async function runLiveVerify(triggerBtn) {
    if (!state.activeCaseId) return;
    if (isStaticMode()) {
      showToast(STATIC_READONLY_MSG);
      return;
    }
    const prev = triggerBtn ? triggerBtn.textContent : "";
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "Memverifikasi...";
    }
    try {
      const res = await apiJson(`/api/cases/${encodeURIComponent(state.activeCaseId)}/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      await loadCaseDetail(state.activeCaseId);
      showToast(
        `Verifikasi selesai: ${res.integrity.status} (${res.integrity.files_checked} berkas), handoff 5b ${res.handoff_verified ? "LULUS" : "belum terverifikasi"}.`
      );
    } catch (err) {
      showToast("Verifikasi gagal: " + err.message);
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = prev;
      }
    }
  }

  async function runLiveTriage(triggerBtn) {
    if (!state.activeCaseId) return;
    if (isStaticMode()) {
      showToast(STATIC_READONLY_MSG);
      return;
    }
    const mode = $("quick-ai-mode").value || "local";
    const prev = triggerBtn.textContent;
    triggerBtn.disabled = true;
    triggerBtn.textContent = "Menjalankan triase...";
    try {
      const res = await apiJson(`/api/cases/${encodeURIComponent(state.activeCaseId)}/triage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ai_mode: mode, register: false }),
      });
      const verified = (res.report.findings || []).filter((f) => f.verified === true).length;
      const rejected = (res.report.findings || []).length - verified;
      showToast(`Triase sesi baru selesai (mode ${res.report.mode}): ${verified} terverifikasi, ${rejected} ditolak.`);
      await loadCaseDetail(state.activeCaseId);
    } catch (err) {
      showToast("Triase gagal: " + err.message);
    } finally {
      triggerBtn.disabled = false;
      triggerBtn.textContent = prev;
    }
  }

  /* ----------------------------------------------------------------------
   * VIEW 2: Full Chronological UTC Timeline & Affected Hosts
   * ---------------------------------------------------------------------- */
  function renderTimelineView() {
    const detail = state.caseDetail;
    const linksBox = $("timeline-report-links");
    const typeSelect = $("tl-type");
    const hostSelect = $("tl-host");
    clearEl(linksBox);

    if (!detail) {
      clearEl($("tl-swimlanes"));
      $("tl-swimlanes").appendChild(el("p", { class: "muted-note" }, "Belum ada kasus aktif."));
      clearEl($("tl-tbody"));
      clearEl($("tl-hosts-list"));
      return;
    }

    if (detail.report.has_pdf) {
      linksBox.appendChild(
        el("a", {
          href: artifactUrl(detail.case_id, "report.pdf", detail.report.pdf_url),
          target: "_blank",
          rel: "noopener",
          class: "btn-primary",
        }, "Buka report.pdf")
      );
    }
    if (detail.report.has_html) {
      linksBox.appendChild(
        el("a", {
          href: artifactUrl(detail.case_id, "timeline.html", detail.report.html_url),
          target: "_blank",
          rel: "noopener",
          class: "btn-outline",
        }, "Buka timeline.html")
      );
    }

    const curType = typeSelect.value;
    const curHost = hostSelect.value;
    clearEl(typeSelect);
    typeSelect.appendChild(el("option", { value: "all" }, "Semua jenis"));
    const types = Array.from(new Map(detail.alerts.map((a) => [a.type, a.label])).entries());
    for (const [k, label] of types) typeSelect.appendChild(el("option", { value: k }, label));
    if (types.some(([k]) => k === curType)) typeSelect.value = curType;

    clearEl(hostSelect);
    hostSelect.appendChild(el("option", { value: "all" }, "Semua host"));
    const hostIps = Array.from(
      new Set(detail.alerts.flatMap((a) => [extractHostIp(a.src), extractHostIp(a.dst)]).filter(Boolean))
    ).sort();
    for (const ip of hostIps) hostSelect.appendChild(el("option", { value: ip }, ip));
    if (hostIps.includes(curHost)) hostSelect.value = curHost;

    applyTimelineFilters();
    renderTimelineHosts(detail);
  }

  function applyTimelineFilters() {
    const detail = state.caseDetail;
    if (!detail) return;
    const sev = $("tl-severity").value;
    const kind = $("tl-type").value;
    const host = $("tl-host").value;
    const q = ($("tl-search").value || "").trim().toLowerCase();

    const filtered = detail.alerts.filter((a) => {
      if (sev !== "all" && a.severity !== sev) return false;
      if (kind !== "all" && a.type !== kind) return false;
      if (host !== "all" && extractHostIp(a.src) !== host && extractHostIp(a.dst) !== host) return false;
      if (q) {
        const hay = [a.alert_id, a.type, a.label, a.src, a.dst, ...(a.attack || []), ...(a.zeek_uid || [])].join(" ").toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const swim = $("tl-swimlanes");
    clearEl(swim);
    if (!filtered.length) {
      swim.appendChild(el("p", { class: "muted-note" }, "Tidak ada alert yang cocok dengan filter saat ini."));
    } else {
      const times = filtered.map((a) => Date.parse(a.start_utc) || 0);
      const tMin = Math.min(...times);
      const tMax = Math.max(...times);
      const span = Math.max(tMax - tMin, 1000);
      const groups = new Map();
      for (const a of filtered) {
        if (!groups.has(a.label)) groups.set(a.label, []);
        groups.get(a.label).push(a);
      }
      for (const [label, list] of groups.entries()) {
        const bar = el("div", { class: "swimlane-bar-bg" });
        for (const a of list) {
          const ts = Date.parse(a.start_utc) || tMin;
          const pct = Math.min(94, Math.max(1, ((ts - tMin) / span) * 92 + 1));
          const btn = el("button", {
            type: "button",
            class: "swimlane-marker sev-" + a.severity,
            title: `${a.alert_id} (${a.start_utc})`,
            "aria-label": `Pilih alert ${a.alert_id} pada ${a.start_utc}`,
            onClick: () => {
              state.selectedAlertId = a.alert_id;
              state.selectedNode = "detect";
              switchView("pipeline");
              renderInspector();
            },
          });
          btn.style.left = pct.toFixed(1) + "%";
          bar.appendChild(btn);
        }
        swim.appendChild(el("div", { class: "swimlane-row" }, [el("span", { class: "swimlane-label" }, `${label} (${list.length})`), bar]));
      }
    }

    const tbody = $("tl-tbody");
    clearEl(tbody);
    if (!filtered.length) {
      tbody.appendChild(el("tr", null, [el("td", { colspan: "6", class: "muted-note" }, "Tidak ada alert ditampilkan.")]));
      return;
    }
    for (const a of filtered) {
      const copyBtn = el("button", { type: "button", class: "btn-small" }, "Salin");
      copyBtn.addEventListener("click", () => copyText(a.wireshark_filter, copyBtn));
      tbody.appendChild(
        el("tr", null, [
          el("td", { class: "mono" }, a.start_utc),
          el("td", null, [el("strong", null, a.alert_id), el("div", { class: "muted-note" }, a.label)]),
          el("td", null, [el("span", { class: "status-tag " + statusTagClass(a.severity) }, a.severity.toUpperCase())]),
          el("td", { class: "mono" }, `${a.src} -> ${a.dst}`),
          el("td", { class: "mono" }, (a.attack || []).join(", ") || "-"),
          el("td", null, [
            el("div", { class: "action-row" }, [
              el("code", null, a.wireshark_filter || "-"),
              a.wireshark_filter ? copyBtn : null,
            ]),
          ]),
        ])
      );
    }
  }

  function renderTimelineHosts(detail) {
    const box = $("tl-hosts-list");
    clearEl(box);
    const hosts = detail.extract.hosts || [];
    if (!hosts.length) {
      box.appendChild(el("p", { class: "muted-note" }, "Tidak ada host tercatat di hosts.json."));
      return;
    }
    for (const h of hosts) {
      box.appendChild(
        el("div", { class: "host-item" }, [
          el("div", { class: "node-head" }, [
            el("strong", { class: "mono" }, h.ip),
            el("span", { class: "status-tag " + (h.alerts > 0 ? "tag-fail" : "tag-neutral") }, h.alerts + " alert"),
          ]),
          el("span", { class: "muted-note" }, `${h.hostname || "Tanpa hostname"}${h.role ? " | " + h.role : ""}`),
          h.mac ? el("span", { class: "muted-note mono" }, "MAC: " + h.mac) : null,
          h.user_agents && h.user_agents.length ? el("span", { class: "muted-note mono" }, "UA: " + h.user_agents[0]) : null,
        ])
      );
    }
  }

  /* ----------------------------------------------------------------------
   * DRAGGABLE POSITIONING HELPER (Pointer Events + Clamping + localStorage)
   * ---------------------------------------------------------------------- */
  function clampElementToViewport(node) {
    if (!node || !node.classList.contains("has-custom-pos") || node.hidden) return;
    const rect = node.getBoundingClientRect();
    const curLeft = parseFloat(node.style.left);
    const curTop = parseFloat(node.style.top);
    if (!Number.isFinite(curLeft) || !Number.isFinite(curTop)) return;
    const maxLeft = Math.max(8, window.innerWidth - rect.width - 8);
    const maxTop = Math.max(8, window.innerHeight - rect.height - 8);
    node.style.left = Math.min(Math.max(8, curLeft), maxLeft) + "px";
    node.style.top = Math.min(Math.max(8, curTop), maxTop) + "px";
  }

  function restoreSavedPosition(node, storageKey) {
    if (!node || !storageKey) return;
    try {
      const raw = window.localStorage ? window.localStorage.getItem(storageKey) : null;
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed.left === "number" && typeof parsed.top === "number") {
        node.style.left = parsed.left + "px";
        node.style.top = parsed.top + "px";
        node.style.right = "auto";
        node.style.bottom = "auto";
        node.classList.add("has-custom-pos");
        clampElementToViewport(node);
      }
    } catch (_err) {
      // Ignore storage access errors in restricted modes
    }
  }

  function makeDraggable(node, handle, storageKey) {
    if (!node || !handle) return;
    restoreSavedPosition(node, storageKey);

    let pointerId = null;
    let startX = 0;
    let startY = 0;
    let origLeft = 0;
    let origTop = 0;
    let dragging = false;

    handle.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0 && ev.pointerType === "mouse") return;
      if (handle !== node && ev.target.closest("button, a, input, select, textarea")) return;
      const rect = node.getBoundingClientRect();
      pointerId = ev.pointerId;
      startX = ev.clientX;
      startY = ev.clientY;
      origLeft = rect.left;
      origTop = rect.top;
      dragging = false;
      try {
        handle.setPointerCapture(pointerId);
      } catch (_err) {
        // Ignore if capture unsupported
      }
    });

    handle.addEventListener("pointermove", (ev) => {
      if (pointerId === null || ev.pointerId !== pointerId) return;
      const dx = ev.clientX - startX;
      const dy = ev.clientY - startY;
      if (!dragging && Math.hypot(dx, dy) > 6) {
        dragging = true;
        node.classList.add("is-dragging", "has-custom-pos");
        node.style.right = "auto";
        node.style.bottom = "auto";
      }
      if (!dragging) return;
      const rect = node.getBoundingClientRect();
      const maxLeft = Math.max(8, window.innerWidth - rect.width - 8);
      const maxTop = Math.max(8, window.innerHeight - rect.height - 8);
      const nextLeft = Math.min(Math.max(8, origLeft + dx), maxLeft);
      const nextTop = Math.min(Math.max(8, origTop + dy), maxTop);
      node.style.left = Math.round(nextLeft) + "px";
      node.style.top = Math.round(nextTop) + "px";
    });

    function finishDrag(ev) {
      if (pointerId === null || (ev && ev.pointerId !== pointerId)) return;
      try {
        handle.releasePointerCapture(pointerId);
      } catch (_err) {
        // Ignore
      }
      pointerId = null;
      if (dragging) {
        node.classList.remove("is-dragging");
        node.dataset.justDragged = "1";
        setTimeout(() => {
          delete node.dataset.justDragged;
        }, 120);
        try {
          if (window.localStorage && storageKey) {
            window.localStorage.setItem(
              storageKey,
              JSON.stringify({ left: parseFloat(node.style.left) || 0, top: parseFloat(node.style.top) || 0 })
            );
          }
        } catch (_err) {
          // Ignore
        }
      }
      dragging = false;
    }

    handle.addEventListener("pointerup", finishDrag);
    handle.addEventListener("pointercancel", finishDrag);
  }

  function resetAiFloatingPositions() {
    for (const [id, key] of [
      ["btn-ai-fab", "nfp_pos_ai_fab"],
      ["ai-popup", "nfp_pos_ai_popup"],
    ]) {
      const node = $(id);
      if (node) {
        node.classList.remove("has-custom-pos", "is-dragging");
        node.style.left = "";
        node.style.top = "";
        node.style.right = "";
        node.style.bottom = "";
      }
      try {
        if (window.localStorage) window.localStorage.removeItem(key);
      } catch (_err) {
        // Ignore
      }
    }
    showToast("Posisi tombol dan panel Tanya AI dikembalikan ke sudut kanan bawah.");
  }

  /* ----------------------------------------------------------------------
   * FLOATING POP-UP AI ASSISTANT + FULL ARCHIVE VIEW
   * ---------------------------------------------------------------------- */
  function openAiPopup(prefillQuery) {
    const popup = $("ai-popup");
    const fab = $("btn-ai-fab");
    if (!popup) return;
    popup.hidden = false;
    clampElementToViewport(popup);
    if (fab) fab.setAttribute("aria-expanded", "true");
    renderAskContext();
    renderAskResults();
    const input = $("popup-ask-input");
    if (input) {
      if (typeof prefillQuery === "string" && prefillQuery.trim()) {
        input.value = prefillQuery.trim();
      }
      input.focus();
    }
  }

  function closeAiPopup() {
    const popup = $("ai-popup");
    const fab = $("btn-ai-fab");
    if (!popup) return;
    popup.hidden = true;
    if (fab) fab.setAttribute("aria-expanded", "false");
  }

  function toggleAiPopup() {
    const fab = $("btn-ai-fab");
    if (fab && fab.dataset.justDragged === "1") return;
    const popup = $("ai-popup");
    if (!popup) return;
    if (popup.hidden) openAiPopup();
    else closeAiPopup();
  }

  function renderAskContext() {
    const banner = $("ask-runtime-note");
    const indicator = $("ask-case-indicator");
    const headCheck = $("ask-use-head");
    const popupCtx = $("popup-case-context");
    const popupHead = $("popup-ask-head");

    const ollamaOnline = Boolean(state.status && state.status.ollama && state.status.ollama.online);
    const modelName = isStaticMode()
      ? "Mode Pratinjau Statis"
      : ollamaOnline
        ? (state.status.ollama.active_default || state.status.ollama.models.join(", "))
        : "Aturan Luring";

    if (banner) {
      banner.textContent = isStaticMode()
        ? "Mode Pratinjau Statis (GitHub Pages): menjawab secara deterministik dari artefak terverifikasi."
        : ollamaOnline
          ? `Ollama lokal aktif (${modelName}). Setiap jawaban melewati Citation Verifier dan sesi ditulis di luar kasus.`
          : "Ollama lokal tidak aktif. Pertanyaan otomatis dijalankan pada mode deterministik Aturan Luring (off) tanpa kehilangan sitasi.";
    }

    if (state.caseDetail) {
      const closed = Boolean(state.caseDetail.integrity && state.caseDetail.integrity.closed) && !isStaticMode();
      if (indicator) indicator.textContent = `Kasus aktif: ${state.caseDetail.case_id}`;
      if (popupCtx) popupCtx.textContent = `Kasus: ${state.caseDetail.case_id} | ${modelName}`;
      if (headCheck) {
        headCheck.disabled = !closed;
        if (!closed) headCheck.checked = false;
      }
      if (popupHead) {
        popupHead.disabled = !closed;
        if (!closed) popupHead.checked = false;
      }
    } else {
      if (indicator) indicator.textContent = "Kasus aktif: belum dipilih";
      if (popupCtx) popupCtx.textContent = "Belum ada kasus aktif";
      if (headCheck) {
        headCheck.disabled = true;
        headCheck.checked = false;
      }
      if (popupHead) {
        popupHead.disabled = true;
        popupHead.checked = false;
      }
    }
  }

  async function runForensicQuestion(query, aiMode, useHead, triggerBtn, idleLabel) {
    if (!state.activeCaseId) {
      showToast("Pilih kasus forensik terlebih dahulu.");
      return;
    }
    const trimmed = String(query || "").trim();
    if (!trimmed) return;
    const head = useHead && !isStaticMode() && state.caseDetail && state.caseDetail.integrity && state.caseDetail.integrity.closed
      ? state.caseDetail.integrity.head
      : null;

    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "Memverifikasi...";
    }

    try {
      const res = await apiJson(`/api/cases/${encodeURIComponent(state.activeCaseId)}/ask`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: trimmed, ai_mode: aiMode, head }),
      });
      state.askHistory.unshift(res);
      renderAskResults();
      const verifiedN = (res.findings || []).filter((f) => f.verified === true).length;
      showToast(`Jawaban selesai (mode ${res.mode}): ${verifiedN} klaim terverifikasi.`);
    } catch (err) {
      showToast("Gagal menjalankan pertanyaan: " + err.message);
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = idleLabel;
      }
    }
  }

  async function handleAskSubmit(ev) {
    ev.preventDefault();
    await runForensicQuestion(
      $("ask-input").value,
      $("ask-ai-mode").value,
      $("ask-use-head").checked,
      $("btn-ask-submit"),
      "Analisis dengan Citation Verifier"
    );
  }

  async function handlePopupAskSubmit(ev) {
    ev.preventDefault();
    const input = $("popup-ask-input");
    const q = input.value.trim();
    if (!q) return;
    await runForensicQuestion(
      q,
      $("popup-ask-mode").value,
      $("popup-ask-head").checked,
      $("btn-popup-ask-submit"),
      "Kirim"
    );
    input.value = "";
  }

  function buildAskAnswerCard(item) {
    const verified = (item.findings || []).filter((f) => f.verified === true);
    const rejected = (item.findings || []).filter((f) => f.verified !== true);
    const inf = (item.inference && item.inference[0]) || null;

    const card = el("article", { class: "card-block ask-answer-card" });
    const modeLabel = item.mode === "static_preview"
      ? "Mode Pratinjau Statis (GitHub Pages)"
      : `Mode: ${item.mode}`;
    card.appendChild(
      el("div", { class: "card-head-row" }, [
        el("h3", { class: "block-title" }, item.query),
        el("span", { class: "status-tag " + (item.mode === "local" || item.mode === "static_preview" ? "tag-info" : "tag-warn") }, modeLabel),
      ])
    );

    const telemetry = el("div", { class: "telemetry-strip" }, [
      el("span", null, `Kasus: ${item.case_id}`),
      el("span", null, `Tool: ${item.tool_calls}`),
      el("span", null, `Terverifikasi: ${verified.length}`),
      el("span", null, `Ditolak: ${rejected.length}`),
      inf ? el("span", { class: "mono" }, `${inf.model} (${inf.eval_count || 0} tok, ${((inf.total_duration || 0) / 1e9).toFixed(2)} dtk)`) : null,
      item.trace_sha256 ? el("span", { class: "mono" }, "trace: " + shortHash(item.trace_sha256)) : null,
    ]);
    card.appendChild(telemetry);

    if (!verified.length && !rejected.length) {
      card.appendChild(el("p", { class: "muted-note" }, item.status || "Tidak ada klaim yang dapat dikonfirmasi dari bukti kasus."));
    }

    for (const f of verified) {
      card.appendChild(renderVerifiedFindingCard(f));
    }
    for (const f of rejected) {
      card.appendChild(renderRejectedFindingCard(f));
    }

    if (Array.isArray(item.trace) && item.trace.length) {
      card.appendChild(
        el("details", { class: "trace-details" }, [
          el("summary", null, `Lihat Jejak Audit (${item.trace.length} baris agent_trace.jsonl)`),
          el("pre", { class: "code-block" }, item.trace.map((r) => JSON.stringify(r)).join("\n")),
        ])
      );
    }

    return card;
  }

  function renderAskResults() {
    const mainBox = $("ask-results");
    const popupBox = $("popup-ask-results");
    if (!state.askHistory.length) return;

    if (mainBox) {
      clearEl(mainBox);
      for (const item of state.askHistory) mainBox.appendChild(buildAskAnswerCard(item));
    }
    if (popupBox) {
      clearEl(popupBox);
      for (const item of state.askHistory) popupBox.appendChild(buildAskAnswerCard(item));
    }
  }

  /* ----------------------------------------------------------------------
   * VIEW 4: Local Cases Table, Live Azure Workbench (rg-nfp-app) & Blob Vault
   * ---------------------------------------------------------------------- */
  function renderLocalCasesTable() {
    const tbody = $("local-cases-tbody");
    $("local-cases-count").textContent = `${state.cases.length} kasus ditemukan`;
    clearEl(tbody);

    const wormSelect = $("worm-source-case");
    if (wormSelect) {
      const prevVal = wormSelect.value;
      clearEl(wormSelect);
      wormSelect.appendChild(el("option", { value: "" }, "Unggah berkas PCAP baru di sebelah kanan"));
      for (const c of state.cases) {
        wormSelect.appendChild(el("option", { value: c.case_id }, `${c.label} (${c.file_name})`));
      }
      if (state.cases.some((c) => c.case_id === prevVal)) wormSelect.value = prevVal;
    }

    if (!state.cases.length) {
      tbody.appendChild(
        el("tr", null, [
          el("td", { colspan: "7", class: "muted-note" }, "Belum ada direktori kasus lokal. Klik Analisis PCAP Baru untuk memulai."),
        ])
      );
      return;
    }

    for (const c of state.cases) {
      const openBtn = el("button", { type: "button", class: "btn-small" }, c.case_id === state.activeCaseId ? "Aktif" : "Buka");
      openBtn.addEventListener("click", async () => {
        $("case-select").value = c.case_id;
        await loadCaseDetail(c.case_id);
        switchView("pipeline");
      });

      const reportLinks = el("div", { class: "action-row" });
      if (c.has_pdf) {
        reportLinks.appendChild(el("a", { href: artifactUrl(c.case_id, "report.pdf", null), target: "_blank", rel: "noopener", class: "btn-small" }, "PDF"));
      }
      if (c.has_html) {
        reportLinks.appendChild(el("a", { href: artifactUrl(c.case_id, "timeline.html", null), target: "_blank", rel: "noopener", class: "btn-small" }, "HTML"));
      }
      if (!c.has_pdf && !c.has_html) {
        reportLinks.appendChild(el("span", { class: "muted-note" }, "-"));
      }

      tbody.appendChild(
        el("tr", null, [
          el("td", null, [el("strong", null, c.label), el("div", { class: "muted-note mono" }, c.rel_path)]),
          el("td", null, [el("span", null, c.file_name), el("div", { class: "muted-note" }, `${c.packets} paket`)]),
          el("td", null, `${c.alerts_count} alert`),
          el("td", null, c.agent_mode ? `${c.verified_count} lulus / ${c.rejected_count} tolak (${c.agent_mode})` : "Belum jalan"),
          el("td", null, [el("span", { class: "status-tag " + statusTagClass(c.integrity_status) }, c.integrity_status)]),
          el("td", null, [reportLinks]),
          el("td", null, [openBtn]),
        ])
      );
    }
  }

  function extractWbLogInfo(data) {
    const raw = data && data.workbench_logs;
    if (Array.isArray(raw)) {
      return { containerGroup: "wb-arya", container: "workbench", lines: raw, error: null };
    }
    if (raw && typeof raw === "object") {
      return {
        containerGroup: raw.container_group || "wb-arya",
        container: raw.container || "workbench",
        lines: Array.isArray(raw.lines) ? raw.lines : [],
        error: raw.error || null,
      };
    }
    return { containerGroup: "wb-arya", container: "workbench", lines: [], error: null };
  }

  function summarizeActiveRules(data) {
    const raw = data && data.active_rules;
    if (Array.isArray(raw)) {
      const names = raw.map((r) => (typeof r === "string" ? r : (r.name || JSON.stringify(r))));
      return {
        shortLabel: `${raw.length} berkas di cases/_config/`,
        detailText: names.join(", "),
        ja4Entries: [],
      };
    }
    if (raw && typeof raw === "object") {
      const parts = [];
      if (raw.detectors_loaded) {
        const detKeys = raw.detectors && typeof raw.detectors === "object" ? Object.keys(raw.detectors).length : 0;
        parts.push(detKeys ? `detectors.json (${detKeys} kunci)` : "detectors.json");
      }
      if (raw.ja4_loaded) {
        parts.push(`ja4_watchlist.json (${raw.ja4_count || 0} entri)`);
      }
      return {
        shortLabel: parts.length ? parts.join(" | ") : "Belum dimuat dari cases/_config/",
        detailText: parts.join(", "),
        ja4Entries: Array.isArray(raw.ja4_entries) ? raw.ja4_entries : [],
      };
    }
    return { shortLabel: "Belum dimuat", detailText: "", ja4Entries: [] };
  }

  async function loadAzureWorkbench() {
    const body = $("azure-workbench-body");
    if (body) {
      clearEl(body);
      body.appendChild(el("p", { class: "muted-note" }, "Memuat telemetri live rg-nfp-app (job-nfp & wb-*)..."));
    }
    try {
      const data = await apiJson("/api/azure/workbench");
      state.workbenchData = data;
      renderAzureWorkbenchPanel(data);
      if (state.inspectorMode === "terminal") renderInspector();
    } catch (err) {
      state.workbenchData = {
        connected: false,
        error: err.message,
        job_executions: [],
        workbenches: [],
        workbench_logs: { container_group: "wb-arya", container: "workbench", lines: [], line_count: 0, error: err.message },
        active_rules: { detectors_loaded: false, ja4_loaded: false, ja4_count: 0, ja4_entries: [] },
      };
      renderAzureWorkbenchPanel(state.workbenchData);
      if (state.inspectorMode === "terminal") renderInspector();
    }
  }

  function renderAzureWorkbenchPanel(data) {
    const body = $("azure-workbench-body");
    if (!body) return;
    clearEl(body);

    if (!data || !data.connected) {
      body.appendChild(
        el("div", { class: "azure-offline-box" }, [
          el("strong", null, "Telemetri Azure Compute (rg-nfp-app) belum terhubung"),
          el("p", { class: "muted-note" }, (data && data.error) || "Masuk melalui tombol Hubungkan Azure (@student.its.ac.id) untuk melihat eksekusi job-nfp dan status wb-arya."),
        ])
      );
      return;
    }

    // 4 Team ACI Workbenches
    const wbs = data.workbenches || [];
    if (wbs.length) {
      const grid = el("div", { class: "workbench-grid" });
      for (const wb of wbs) {
        const st = wb.group_state || wb.container_state || wb.state || wb.status || "Unknown";
        const spec = wb.cpu && wb.memory_gb ? `${wb.location || "indonesiacentral"} | ${wb.cpu} vCPU, ${wb.memory_gb} GB` : (wb.location || "indonesiacentral");
        const tsInfo = wb.finish_time || wb.start_time || wb.last_event || "";
        grid.appendChild(
          el("div", { class: "wb-card" }, [
            el("div", { class: "node-head" }, [
              el("strong", { class: "mono" }, wb.name || "wb"),
              el("span", { class: "status-tag " + statusTagClass(st) }, st),
            ]),
            el("span", { class: "muted-note" }, spec),
            tsInfo ? el("span", { class: "muted-note mono" }, tsInfo) : null,
          ])
        );
      }
      body.appendChild(grid);
    }

    // job-nfp Executions Table
    const execs = data.job_executions || [];
    if (execs.length) {
      const table = el("table", { class: "data-table" });
      table.appendChild(
        el("thead", null, [
          el("tr", null, [
            el("th", null, "Eksekusi job-nfp"),
            el("th", null, "Status"),
            el("th", null, "Mulai UTC"),
            el("th", null, "Selesai UTC"),
          ]),
        ])
      );
      const tbody = el("tbody");
      for (const ex of execs.slice(0, 8)) {
        tbody.appendChild(
          el("tr", null, [
            el("td", { class: "mono" }, ex.name || "-"),
            el("td", null, [el("span", { class: "status-tag " + statusTagClass(ex.status) }, ex.status || "-")]),
            el("td", { class: "mono" }, ex.start_time || "-"),
            el("td", { class: "mono" }, ex.end_time || "-"),
          ])
        );
      }
      table.appendChild(tbody);
      body.appendChild(el("div", { class: "table-scroll" }, [table]));
    } else {
      body.appendChild(el("p", { class: "muted-note" }, "Belum ada riwayat eksekusi job-nfp terbaru."));
    }

    // Active _config/ Rules
    const ruleInfo = summarizeActiveRules(data);
    if (ruleInfo.detailText) {
      body.appendChild(el("p", { class: "muted-note" }, [el("strong", null, "Aturan aktif cases/_config/: "), el("code", null, ruleInfo.detailText)]));
    }
    if (ruleInfo.ja4Entries.length) {
      const chips = el("div", { class: "citation-list" });
      for (const entry of ruleInfo.ja4Entries.slice(0, 8)) {
        const label = entry.label ? `${entry.label} (${entry.ja4})` : entry.ja4;
        chips.appendChild(el("span", { class: "citation-chip" }, label));
      }
      body.appendChild(chips);
    }

    // wb-arya Container Log Tail
    const logInfo = extractWbLogInfo(data);
    if (logInfo.lines.length) {
      body.appendChild(
        el("div", { class: "terminal-window" }, [
          el("div", { class: "terminal-header" }, [
            el("span", { class: "terminal-ident" }, [
              el("img", { src: "static/logos/azure.svg", alt: "Azure ACI", width: "15", height: "15" }),
              el("span", null, `${logInfo.containerGroup}@rg-nfp-app | ${logInfo.lines.length} baris log kontainer`),
            ]),
            el("span", { class: "status-tag tag-pass" }, "LIVE LOG"),
          ]),
          el("div", { class: "terminal-body" }, [
            el("pre", { class: "term-output" }, logInfo.lines.join("\n")),
          ]),
        ])
      );
    } else if (logInfo.error) {
      body.appendChild(el("p", { class: "muted-note" }, `Log ${logInfo.containerGroup}: ${logInfo.error}`));
    }
  }

  async function loadAzureCases() {
    const body = $("azure-panel-body");
    clearEl(body);
    body.appendChild(el("p", { class: "muted-note" }, "Menghubungi Azure Blob Storage..."));

    try {
      const data = await apiJson("/api/azure/cases");
      state.azureData = data;
      clearEl(body);

      if (!data.connected) {
        const accountName = data.storage_account || "stnfpkel3ev1212";
        const box = el("div", { class: "azure-offline-box" }, [
          el("strong", null, "Azure Blob belum terhubung (mode jujur, tanpa data tiruan)"),
          el("p", { class: "muted-note" }, data.error || "Kredensial Entra ID tidak terdeteksi pada sesi lokal ini."),
          el("p", { class: "muted-note" }, [
            "Klik ",
            el("strong", null, "Hubungkan Azure (@student.its.ac.id)"),
            " di atas, atau masuk dengan Azure CLI (",
            el("code", null, "az login"),
            ") untuk mengakses storage account ",
            el("code", null, accountName),
            ".",
          ]),
          el("pre", { class: "code-block" }, "python -m nfp azure login\n# atau az login, lalu klik Periksa Koneksi Azure"),
        ]);
        body.appendChild(box);
        return;
      }

      const list = data.cases || [];
      if (!list.length) {
        body.appendChild(el("p", { class: "muted-note" }, `Terhubung ke ${data.storage_account}, namun container cases belum berisi kasus.`));
        return;
      }

      const table = el("table", { class: "data-table" });
      table.appendChild(
        el("thead", null, [
          el("tr", null, [
            el("th", null, "ID Kasus Azure"),
            el("th", null, "SHA-256 Bukti"),
            el("th", null, "Artefak Cloud"),
            el("th", null, "Aksi"),
          ]),
        ])
      );
      const tbody = el("tbody");
      for (const item of list) {
        const cid = item.case_id || item.id || "";
        const sha = item.sha256 || "";
        const impBtn = el("button", { type: "button", class: "btn-small" }, "Impor & Verifikasi");
        impBtn.addEventListener("click", () => importAzureCase(cid, sha, impBtn));
        tbody.appendChild(
          el("tr", null, [
            el("td", null, [el("strong", null, cid)]),
            el("td", { class: "mono" }, shortHash(sha)),
            el("td", null, (item.blobs || item.files || []).join(", ") || "STIX / run.json"),
            el("td", null, [impBtn]),
          ])
        );
      }
      table.appendChild(tbody);
      body.appendChild(el("div", { class: "table-scroll" }, [table]));
    } catch (err) {
      clearEl(body);
      body.appendChild(el("p", { class: "job-error-msg" }, "Gagal memeriksa Azure: " + err.message));
    }
  }

  async function importAzureCase(caseId, sha256, btn) {
    if (isStaticMode()) {
      showToast(STATIC_READONLY_MSG);
      return;
    }
    btn.disabled = true;
    btn.textContent = "Mengimpor...";
    try {
      const res = await apiJson("/api/azure/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ case_id: caseId, sha256: sha256 || null }),
      });
      showToast("Kasus Azure berhasil diimpor: " + res.case_id);
      await loadCases(res.case_id);
      switchView("pipeline");
    } catch (err) {
      showToast("Impor Azure gagal: " + err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Impor & Verifikasi";
    }
  }

  async function connectAzureInteractive() {
    if (isStaticMode()) {
      showToast(STATIC_READONLY_MSG);
      return;
    }
    const btn = $("btn-azure-connect");
    const banner = $("azure-auth-banner");
    btn.disabled = true;
    btn.textContent = "Menunggu login browser Microsoft...";
    if (banner) {
      banner.textContent = "Membuka halaman login Microsoft Entra ID (@student.its.ac.id) di browser. Selesaikan sign-in lalu kembali ke tab ini.";
      banner.hidden = false;
    }
    try {
      const res = await apiJson("/api/azure/connect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      showToast("Terhubung ke Azure Vault: " + (res.username || res.storage_account));
      await loadStatus();
      await loadAzureCases();
      await loadAzureWorkbench();
    } catch (err) {
      showToast("Login Azure belum berhasil: " + err.message);
      if (banner) {
        banner.textContent = "Gagal menghubungkan Azure: " + err.message;
        banner.hidden = false;
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "Hubungkan Azure (@student.its.ac.id)";
    }
  }

  async function logoutAzureSession() {
    if (isStaticMode()) {
      showToast(STATIC_READONLY_MSG);
      return;
    }
    const btn = $("btn-azure-logout");
    btn.disabled = true;
    try {
      await apiJson("/api/azure/logout", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      state.azureData = null;
      state.workbenchData = null;
      await loadStatus();
      await loadAzureCases();
      await loadAzureWorkbench();
      showToast("Sesi Azure lokal telah diputus.");
    } catch (err) {
      showToast("Gagal memutus sesi Azure: " + err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function handleWormUploadSubmit(ev) {
    ev.preventDefault();
    if (isStaticMode()) {
      showToast(STATIC_READONLY_MSG);
      return;
    }
    const confirmBox = $("worm-confirm");
    const statusEl = $("worm-upload-status");
    const slug = ($("worm-case-slug").value || "").trim();
    const sourceCase = $("worm-source-case").value;
    const fileInput = $("worm-pcap-file");
    const btn = $("btn-worm-upload");

    if (!confirmBox.checked) {
      showToast("Centang konfirmasi WORM 20 hari sebelum mengunggah bukti.");
      return;
    }
    if (!slug) {
      showToast("Isi nama folder kasus tujuan.");
      return;
    }
    const hasFile = Boolean(fileInput.files && fileInput.files.length > 0);
    if (!hasFile && !sourceCase) {
      showToast("Pilih kasus lokal atau unggah berkas PCAP/PCAPNG.");
      return;
    }

    btn.disabled = true;
    btn.textContent = "Mengunggah ke WORM...";
    statusEl.textContent = "Mengirim bukti ke container evidence...";
    try {
      let res;
      if (hasFile) {
        const fd = new FormData();
        fd.append("pcap", fileInput.files[0]);
        fd.append("case_slug", slug);
        fd.append("confirm_worm", "true");
        res = await apiJson("/api/azure/upload", { method: "POST", body: fd });
      } else {
        res = await apiJson("/api/azure/upload", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ case_id: sourceCase, case_slug: slug, confirm_worm: true }),
        });
      }
      statusEl.textContent = `Tersimpan di ${res.blob || slug}. Worker Azure otomatis terpicu.`;
      showToast("Bukti berhasil diunggah ke Azure WORM.");
      confirmBox.checked = false;
      await loadAzureCases();
    } catch (err) {
      statusEl.textContent = "Gagal: " + err.message;
      showToast("Upload Azure WORM gagal: " + err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Unggah Bukti ke Azure WORM";
    }
  }

  /* ----------------------------------------------------------------------
   * Native <dialog> Modal: Run Real PCAP or 1-Click Synthetic Demo Job
   * ---------------------------------------------------------------------- */
  function openRunDialog(initialTab) {
    if (isStaticMode()) {
      showToast(STATIC_READONLY_MSG);
      return;
    }
    const dlg = $("run-dialog");
    $("job-progress-panel").hidden = true;
    $("job-error-msg").hidden = true;
    $("job-done-actions").hidden = true;
    setDialogTab(initialTab || "upload");
    if (typeof dlg.showModal === "function") dlg.showModal();
    else dlg.setAttribute("open", "");
  }

  function closeRunDialog() {
    const dlg = $("run-dialog");
    if (state.jobPollTimer) {
      clearTimeout(state.jobPollTimer);
      state.jobPollTimer = null;
    }
    if (typeof dlg.close === "function" && dlg.open) dlg.close();
    else dlg.removeAttribute("open");
  }

  function setDialogTab(tab) {
    const isUpload = tab === "upload";
    $("tab-upload").classList.toggle("is-active", isUpload);
    $("tab-upload").setAttribute("aria-selected", String(isUpload));
    $("panel-upload").hidden = !isUpload;

    $("tab-demo").classList.toggle("is-active", !isUpload);
    $("tab-demo").setAttribute("aria-selected", String(!isUpload));
    $("panel-demo").hidden = isUpload;
  }

  function renderJobProgress(job) {
    const panel = $("job-progress-panel");
    const list = $("job-steps-list");
    const statusBadge = $("job-progress-status");
    const errBox = $("job-error-msg");
    const doneActions = $("job-done-actions");

    panel.hidden = false;
    $("job-progress-title").textContent = `Kasus: ${job.case_id}`;
    const labelMap = { queued: "ANTRI", running: "BERJALAN", completed: "SELESAI", failed: "GAGAL" };
    const statusText = labelMap[job.status] || String(job.status || "").toUpperCase();
    statusBadge.textContent = statusText;
    statusBadge.className = "status-tag " + statusTagClass(statusText);

    clearEl(list);
    for (const [stepKey, stepLabel] of Object.entries(STEP_LABELS)) {
      const info = (job.steps && job.steps[stepKey]) || { status: "pending", message: "Menunggu" };
      const stMap = { pending: "MENUNGGU", running: "BERJALAN", done: "SELESAI", error: "GAGAL", skipped: "DILEWATI" };
      const stText = stMap[info.status] || info.status;
      list.appendChild(
        el("li", { class: "job-step-item" }, [
          el("div", null, [
            el("strong", null, stepLabel),
            el("div", { class: "muted-note" }, info.message || ""),
          ]),
          el("span", { class: "status-tag " + statusTagClass(stText) }, stText),
        ])
      );
    }

    if (job.error) {
      errBox.textContent = job.error;
      errBox.hidden = false;
    } else {
      errBox.hidden = true;
    }
    doneActions.hidden = job.status !== "completed";
  }

  async function pollJob(jobId) {
    try {
      const job = await apiJson("/api/jobs/" + encodeURIComponent(jobId));
      renderJobProgress(job);
      if (job.status === "completed") {
        state.activeJobId = job.case_id;
        showToast("Pipeline selesai untuk kasus " + job.case_id);
        await loadCases(job.case_id);
        return;
      }
      if (job.status === "failed") {
        showToast("Pipeline gagal: " + (job.error || "kesalahan tidak diketahui"));
        return;
      }
      state.jobPollTimer = setTimeout(() => pollJob(jobId), 450);
    } catch (err) {
      $("job-error-msg").textContent = "Gagal memantau status job: " + err.message;
      $("job-error-msg").hidden = false;
    }
  }

  async function handleUploadSubmit(ev) {
    ev.preventDefault();
    const form = $("upload-form");
    const fileInput = $("upload-pcap");
    if (!fileInput.files || !fileInput.files.length) {
      showToast("Pilih berkas .pcap atau .pcapng terlebih dahulu.");
      return;
    }
    const fd = new FormData(form);
    const btn = $("btn-submit-upload");
    btn.disabled = true;
    btn.textContent = "Mengunggah...";
    try {
      const job = await apiJson("/api/cases/run", { method: "POST", body: fd });
      renderJobProgress(job);
      pollJob(job.job_id);
    } catch (err) {
      $("job-progress-panel").hidden = false;
      $("job-error-msg").textContent = err.message;
      $("job-error-msg").hidden = false;
    } finally {
      btn.disabled = false;
      btn.textContent = "Mulai Pipeline Forensik";
    }
  }

  async function handleDemoSubmit(ev) {
    ev.preventDefault();
    const btn = $("btn-submit-demo");
    btn.disabled = true;
    btn.textContent = "Memulai demo...";
    try {
      const payload = {
        demo_synthetic: true,
        case_name: $("demo-case-name").value.trim() || "demo-studio",
        ai_mode: $("demo-ai-mode").value,
      };
      const job = await apiJson("/api/cases/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      renderJobProgress(job);
      pollJob(job.job_id);
    } catch (err) {
      $("job-progress-panel").hidden = false;
      $("job-error-msg").textContent = err.message;
      $("job-error-msg").hidden = false;
    } finally {
      btn.disabled = false;
      btn.textContent = "Buat & Jalankan Kasus Sintetis";
    }
  }

  /* ----------------------------------------------------------------------
   * VS CODE-STYLE DOCKED BOTTOM LIVE TERMINAL DRAWER (SSE + REAL PTY)
   * ---------------------------------------------------------------------- */
  const TERM_QUICK_COMMANDS = {
    local_nfp: [
      { label: "nfp azure status", cmd: "nfp azure status" },
      { label: "nfp verify", cmd: "nfp verify" },
      { label: "validate rules", cmd: "validate rules" },
      { label: "eval synthetic", cmd: "eval synthetic" },
      { label: "help", cmd: "help" },
    ],
    azure_wb: [
      { label: "wb status", cmd: "wb status" },
      { label: "wb cases", cmd: "wb cases" },
      { label: "zeek --version", cmd: "zeek --version" },
      { label: "tshark --version | head -n 2", cmd: "tshark --version | head -n 2" },
    ],
    cloud_logs: [],
  };

  function setTerminalStatusBadge(text, stateCls) {
    const pill = $("term-status-pill");
    const toggleBtn = $("btn-toggle-terminal");
    if (pill) {
      pill.textContent = text;
      pill.className = "vscode-term-status" + (stateCls ? " " + stateCls : "");
    }
    if (toggleBtn) {
      toggleBtn.classList.toggle("is-streaming", stateCls === "is-live");
    }
  }

  function appendTerminalLine(text, kind) {
    const out = $("vscode-term-output");
    if (!out || !text) return;
    const cls = "term-line" + (kind && kind !== "stdout" ? " term-line-" + kind : "");
    const lines = String(text).replace(/\r\n/g, "\n").split("\n");
    for (let i = 0; i < lines.length; i += 1) {
      const ln = lines[i];
      if (i === lines.length - 1 && ln === "") continue;
      out.appendChild(el("div", { class: cls }, ln || " "));
    }
    while (out.childNodes.length > 600) {
      out.removeChild(out.firstChild);
    }
    out.scrollTop = out.scrollHeight;
  }

  function clearTerminalOutput() {
    const out = $("vscode-term-output");
    if (out) clearEl(out);
  }

  function closeTerminalSse() {
    if (state.terminal.eventSource) {
      try {
        state.terminal.eventSource.close();
      } catch (_err) {
        // Ignore
      }
      state.terminal.eventSource = null;
    }
  }

  function renderTerminalControlsForTab(tab) {
    document.querySelectorAll(".vscode-term-tab[data-term-tab]").forEach((btn) => {
      const active = btn.dataset.termTab === tab;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", String(active));
    });

    const isAzureWb = tab === "azure_wb";
    const isCloudLogs = tab === "cloud_logs";
    $("btn-term-wb-start").hidden = !isAzureWb;
    $("btn-term-wb-stop").hidden = !isAzureWb;
    $("btn-term-autorun").hidden = isAzureWb;

    const prompt = $("vscode-term-prompt");
    const input = $("vscode-term-input");
    const form = $("vscode-term-form");
    if (prompt) {
      prompt.textContent = isAzureWb ? "wb-arya$" : (isCloudLogs ? "azure-log>" : "nfp$");
    }
    if (input) {
      input.disabled = isCloudLogs || isStaticMode();
      input.placeholder = isStaticMode()
        ? "Mode pratinjau statis (log nyata terarsip, read-only)"
        : (isAzureWb
          ? "Ketik perintah bash pada container wb-arya (mis. wb cases, ls -la) lalu Enter..."
          : (isCloudLogs
            ? "Mode Cloud Job Logs bersifat read-only (klik Auto-Run untuk muat ulang)"
            : "Ketik perintah aman nfp (mis. help, nfp verify, nfp azure status) lalu Enter..."));
    }
    if (form) {
      const sendBtn = $("btn-term-send");
      if (sendBtn) sendBtn.disabled = isCloudLogs || isStaticMode();
    }

    const chips = $("vscode-term-chips");
    if (chips) {
      clearEl(chips);
      const list = TERM_QUICK_COMMANDS[tab] || [];
      chips.hidden = list.length === 0 || isStaticMode();
      for (const item of list) {
        const chipBtn = el("button", { type: "button", class: "term-quick-chip" }, item.label);
        chipBtn.addEventListener("click", () => {
          $("vscode-term-input").value = item.cmd;
          handleTerminalInputSend(item.cmd);
        });
        chips.appendChild(chipBtn);
      }
    }
  }

  function playStaticTerminalArchive(tab) {
    clearTerminalOutput();
    setTerminalStatusBadge("PRATINJAU STATIS", "");
    appendTerminalLine("[INFO] Mode Pratinjau Statis (GitHub Pages): menampilkan log nyata terarsip dari artefak kasus Kelompok 3.\n", "info");
    const detail = state.caseDetail;
    const tv = detail && detail.terminal_views ? detail.terminal_views : null;
    if (tab === "cloud_logs" || tab === "azure_wb") {
      if (detail && detail.azure_meta && Array.isArray(detail.azure_meta.run_log) && detail.azure_meta.run_log.length) {
        appendTerminalLine(`=== azure/run.log (${detail.case_id}) ===\n`, "azure");
        for (const line of detail.azure_meta.run_log) appendTerminalLine(line + "\n", "stdout");
      } else if (tv && tv.azure && Array.isArray(tv.azure.output_lines)) {
        appendTerminalLine(`$ ${tv.azure.azure_cmd}\n`, "cmd");
        for (const line of tv.azure.output_lines) appendTerminalLine(line + "\n", "azure");
      } else {
        appendTerminalLine("[AZURE] Tidak ada azure/run.log pada kasus terpilih. Pilih kasus azure-* untuk melihat log worker job-nfp.\n", "azure");
      }
    } else if (tv) {
      const nodeKey = state.selectedNode && tv[state.selectedNode] ? state.selectedNode : "protect";
      const view = tv[nodeKey];
      appendTerminalLine(`$ ${view.local_cmd}\n`, "cmd");
      for (const line of view.output_lines || []) appendTerminalLine(line + "\n", "stdout");
      appendTerminalLine("\n[INFO] Jalankan `python -m nfp web` di lokal untuk eksekusi subprocess nyata dan koneksi PTY wb-arya.\n", "info");
    } else {
      appendTerminalLine("[INFO] Pilih kasus di atas untuk melihat rekaman log nyata.\n", "info");
    }
  }

  async function startTerminalSession(tab, opts) {
    const targetTab = tab || state.terminal.tab || "local_nfp";
    const options = opts || {};
    const seq = ++state.terminal.reqSeq;
    state.terminal.tab = targetTab;
    renderTerminalControlsForTab(targetTab);

    if (isStaticMode()) {
      playStaticTerminalArchive(targetTab);
      return;
    }

    closeTerminalSse();
    const prevId = state.terminal.sessionId;
    if (prevId) {
      state.terminal.sessionId = null;
      await apiJson("/api/terminal/stop", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: prevId, stop_azure_aci: false }),
      }).catch(() => {});
      if (seq !== state.terminal.reqSeq) return;
    }

    clearTerminalOutput();
    setTerminalStatusBadge("MENGHUBUNGKAN", "is-live");

    const payload = {
      mode: targetTab,
      case_id: state.activeCaseId || null,
      action: options.action || "full_audit",
      workbench: "wb-arya",
      ai_mode: ($("quick-ai-mode") && $("quick-ai-mode").value) || "off",
      auto_start: options.autoStart !== undefined ? Boolean(options.autoStart) : (targetTab === "azure_wb" ? Boolean(options.explicitConnect) : true),
      auto_commands: true,
    };

    try {
      const res = await apiJson("/api/terminal/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (seq !== state.terminal.reqSeq) {
        if (res && res.session_id) {
          apiJson("/api/terminal/stop", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ session_id: res.session_id, stop_azure_aci: false }),
          }).catch(() => {});
        }
        return;
      }
      state.terminal.sessionId = res.session_id;
      state.terminal.hasRunOnce[targetTab] = true;
      connectTerminalSse(res.session_id, targetTab);
    } catch (err) {
      if (seq !== state.terminal.reqSeq) return;
      setTerminalStatusBadge("GAGAL", "is-err");
      appendTerminalLine(`[ERR] Gagal memulai sesi terminal (${targetTab}): ${err.message}\n`, "err");
    }
  }

  function connectTerminalSse(sessionId, tab) {
    closeTerminalSse();
    const url = `/api/terminal/stream?session_id=${encodeURIComponent(sessionId)}`;
    const es = new EventSource(url);
    state.terminal.eventSource = es;

    es.addEventListener("chunk", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        appendTerminalLine(d.text || "", d.kind || "stdout");
      } catch (_err) {
        appendTerminalLine(ev.data + "\n", "stdout");
      }
    });

    es.addEventListener("status", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        const st = String(d.status || "").toLowerCase();
        state.terminal.status = st;
        if (st === "connected") setTerminalStatusBadge("TERHUBUNG PTY", "is-live");
        else if (st === "running" || st === "starting") setTerminalStatusBadge("MENGALIR", "is-live");
        else if (st === "ready") setTerminalStatusBadge("SIAP INTERAKTIF", "is-live");
        else if (st === "done") setTerminalStatusBadge("SELESAI", "");
        else if (st === "error") setTerminalStatusBadge("GALAT", "is-err");
        else setTerminalStatusBadge(st.toUpperCase() || "SIAP", "");
      } catch (_err) {
        // Ignore
      }
    });

    es.addEventListener("done", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        const st = String(d.status || "done").toLowerCase();
        setTerminalStatusBadge(st === "error" ? "GALAT" : "SELESAI", st === "error" ? "is-err" : "");
      } catch (_err) {
        setTerminalStatusBadge("SELESAI", "");
      }
      closeTerminalSse();
      if (tab === "azure_wb" || tab === "cloud_logs") {
        loadAzureWorkbench();
      }
    });

    es.onerror = () => {
      if (state.terminal.eventSource === es) {
        closeTerminalSse();
        if (state.terminal.status === "running" || state.terminal.status === "starting" || state.terminal.status === "connected") {
          setTerminalStatusBadge("TERPUTUS", "is-err");
        }
      }
    };
  }

  async function handleTerminalInputSend(rawCmd) {
    if (isStaticMode()) {
      showToast(STATIC_READONLY_MSG);
      return;
    }
    const text = String(rawCmd || "").trim();
    if (!text) return;
    if (text.toLowerCase() === "clear" && state.terminal.tab === "local_nfp") {
      clearTerminalOutput();
      return;
    }
    if (!state.terminal.sessionId) {
      appendTerminalLine("[INFO] Memulai sesi terminal terlebih dahulu...\n", "info");
      await startTerminalSession(state.terminal.tab, { autoStart: true, explicitConnect: state.terminal.tab === "azure_wb" });
      await new Promise((r) => setTimeout(r, 350));
    }
    if (!state.terminal.sessionId) return;
    if (state.terminal.tab === "azure_wb") {
      appendTerminalLine(`wb-arya$ ${text}\n`, "cmd");
    }
    try {
      await apiJson("/api/terminal/input", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: state.terminal.sessionId, data: text + "\n" }),
      });
    } catch (err) {
      appendTerminalLine(`[ERR] ${err.message}\n`, "err");
    }
  }

  async function stopAzureWorkbenchFromTerminal() {
    if (isStaticMode()) {
      showToast(STATIC_READONLY_MSG);
      return;
    }
    const btn = $("btn-term-wb-stop");
    if (btn) btn.disabled = true;
    appendTerminalLine("[AZURE] Mengirim perintah stop ke wb-arya agar biaya komputasi kembali $0...\n", "azure");
    try {
      const res = await apiJson("/api/terminal/stop", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          session_id: state.terminal.sessionId,
          stop_azure_aci: true,
          workbench: "wb-arya",
        }),
      });
      closeTerminalSse();
      state.terminal.sessionId = null;
      setTerminalStatusBadge("WB BERHENTI ($0)", "");
      appendTerminalLine("[OK] Sesi ditutup dan permintaan stop wb-arya telah dikirim ke Azure ARM.\n", "ok");
      if (res.aci_result && res.aci_result.error) {
        appendTerminalLine(`[INFO] Catatan ARM: ${res.aci_result.error}\n`, "info");
      }
      await loadAzureWorkbench();
    } catch (err) {
      appendTerminalLine(`[ERR] Gagal menghentikan wb-arya: ${err.message}\n`, "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function openBottomTerminal(tab, opts) {
    const drawer = $("vscode-terminal-drawer");
    const btn = $("btn-toggle-terminal");
    if (!drawer) return;
    const targetTab = tab || state.terminal.tab || "local_nfp";
    const options = opts || {};

    drawer.hidden = false;
    state.terminal.open = true;
    document.body.classList.add("has-terminal-open");
    document.documentElement.style.setProperty("--term-drawer-h", state.terminal.height + "px");
    if (btn) {
      btn.classList.add("is-open");
      btn.setAttribute("aria-expanded", "true");
    }

    const tabChanged = state.terminal.tab !== targetTab;
    state.terminal.tab = targetTab;
    renderTerminalControlsForTab(targetTab);

    if (options.autoRun || tabChanged || !state.terminal.hasRunOnce[targetTab]) {
      startTerminalSession(targetTab, options);
    }
  }

  function closeBottomTerminal() {
    const drawer = $("vscode-terminal-drawer");
    const btn = $("btn-toggle-terminal");
    if (!drawer) return;
    drawer.hidden = true;
    state.terminal.open = false;
    document.body.classList.remove("has-terminal-open");
    if (btn) {
      btn.classList.remove("is-open");
      btn.setAttribute("aria-expanded", "false");
    }
  }

  function toggleBottomTerminal() {
    if (state.terminal.open) closeBottomTerminal();
    else openBottomTerminal(state.terminal.tab || "local_nfp", { autoRun: !state.terminal.hasRunOnce[state.terminal.tab || "local_nfp"] });
  }

  function setupTerminalResize() {
    const handle = $("term-resize-handle");
    const drawer = $("vscode-terminal-drawer");
    if (!handle || !drawer) return;

    let pointerId = null;
    let startY = 0;
    let startH = 310;

    handle.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0 && ev.pointerType === "mouse") return;
      pointerId = ev.pointerId;
      startY = ev.clientY;
      startH = drawer.getBoundingClientRect().height;
      drawer.classList.add("is-resizing");
      drawer.classList.remove("is-maximized");
      state.terminal.maximized = false;
      try {
        handle.setPointerCapture(pointerId);
      } catch (_err) {
        // Ignore
      }
    });

    handle.addEventListener("pointermove", (ev) => {
      if (pointerId === null || ev.pointerId !== pointerId) return;
      const dy = startY - ev.clientY;
      const maxH = Math.round(window.innerHeight * 0.8);
      const nextH = Math.min(Math.max(190, Math.round(startH + dy)), maxH);
      state.terminal.height = nextH;
      drawer.style.height = nextH + "px";
      document.documentElement.style.setProperty("--term-drawer-h", nextH + "px");
    });

    function endResize(ev) {
      if (pointerId === null || (ev && ev.pointerId !== pointerId)) return;
      try {
        handle.releasePointerCapture(pointerId);
      } catch (_err) {
        // Ignore
      }
      pointerId = null;
      drawer.classList.remove("is-resizing");
    }

    handle.addEventListener("pointerup", endResize);
    handle.addEventListener("pointercancel", endResize);
  }

  /* ----------------------------------------------------------------------
   * Event Wiring & Bootstrap
   * ---------------------------------------------------------------------- */
  function bindEvents() {
    document.querySelectorAll("[data-view]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    // Direct Pop-Up Trigger from Nav "Tanya AI" & Mobile Nav "Tanya AI"
    document.querySelectorAll('[data-open-popup="true"]').forEach((btn) => {
      btn.addEventListener("click", () => openAiPopup());
    });

    document.querySelectorAll("[data-inspector-mode]").forEach((btn) => {
      btn.addEventListener("click", () => setInspectorMode(btn.dataset.inspectorMode));
    });

    $("case-select").addEventListener("change", (e) => {
      if (e.target.value) loadCaseDetail(e.target.value);
    });

    document.querySelectorAll(".filter-chip[data-owner]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.ownerFilter = btn.dataset.owner;
        applyOwnerFilter();
      });
    });

    document.querySelectorAll(".flow-node[data-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedNode = btn.dataset.node;
        applyNodeSelection();
        renderInspector();
      });
    });

    $("btn-zoom-in").addEventListener("click", () => {
      const curPct = Math.round(state.zoom * 100);
      const next = ZOOM_STEPS.find((s) => s > curPct) || ZOOM_STEPS[ZOOM_STEPS.length - 1];
      state.zoom = next / 100;
      applyZoom();
    });
    $("btn-zoom-out").addEventListener("click", () => {
      const curPct = Math.round(state.zoom * 100);
      const prevSteps = ZOOM_STEPS.filter((s) => s < curPct);
      const prev = prevSteps.length ? prevSteps[prevSteps.length - 1] : ZOOM_STEPS[0];
      state.zoom = prev / 100;
      applyZoom();
    });
    $("btn-zoom-reset").addEventListener("click", () => {
      state.zoom = 1;
      applyZoom();
    });
    $("btn-zoom-fit").addEventListener("click", fitCanvas);

    // Top runtime pill shortcuts
    $("pill-ollama").addEventListener("click", () => openAiPopup());
    $("pill-azure").addEventListener("click", () => {
      switchView("azure");
      const connectBtn = $("btn-azure-connect");
      if (connectBtn) connectBtn.focus();
    });

    // Guided 4-step workflow actions
    $("gstep-1").addEventListener("click", () => {
      if (!state.activeCaseId) openRunDialog("upload");
      else {
        $("case-select").focus();
        showToast("Pilih kasus di pemilih atas atau klik Analisis PCAP Baru untuk mengunggah PCAP.");
      }
    });
    $("gstep-2").addEventListener("click", () => {
      if (!state.activeCaseId) openRunDialog("demo");
      else runLiveVerify($("btn-canvas-verify"));
    });
    $("gstep-3").addEventListener("click", () => {
      switchView(state.view === "pipeline" ? "timeline" : "pipeline");
    });
    $("gstep-4").addEventListener("click", () => {
      if (state.caseDetail && state.caseDetail.report && state.caseDetail.report.has_pdf) {
        window.open(artifactUrl(state.caseDetail.case_id, "report.pdf", state.caseDetail.report.pdf_url), "_blank", "noopener");
      }
      openAiPopup();
    });

    // Floating AI Forensic Assistant Pop-Up (Draggable + Reset Position)
    $("btn-ai-fab").addEventListener("click", toggleAiPopup);
    $("btn-ai-close").addEventListener("click", closeAiPopup);
    $("btn-ai-reset-pos").addEventListener("click", resetAiFloatingPositions);
    $("btn-ai-expand").addEventListener("click", () => {
      $("ai-popup").classList.toggle("is-expanded");
      clampElementToViewport($("ai-popup"));
    });
    $("btn-ai-archive").addEventListener("click", () => {
      closeAiPopup();
      switchView("ask");
    });
    $("btn-ask-back-pipeline").addEventListener("click", () => switchView("pipeline"));

    // VS Code-Style Docked Bottom Live Terminal Drawer
    $("btn-toggle-terminal").addEventListener("click", toggleBottomTerminal);
    $("btn-term-close").addEventListener("click", closeBottomTerminal);
    $("btn-term-clear").addEventListener("click", clearTerminalOutput);
    $("btn-term-autorun").addEventListener("click", () => {
      startTerminalSession(state.terminal.tab, { autoRun: true });
    });
    $("btn-term-wb-start").addEventListener("click", () => {
      startTerminalSession("azure_wb", { autoRun: true, autoStart: true, explicitConnect: true });
    });
    $("btn-term-wb-stop").addEventListener("click", stopAzureWorkbenchFromTerminal);
    $("btn-term-max").addEventListener("click", () => {
      const drawer = $("vscode-terminal-drawer");
      if (!drawer) return;
      state.terminal.maximized = !state.terminal.maximized;
      drawer.classList.toggle("is-maximized", state.terminal.maximized);
      if (!state.terminal.maximized) {
        drawer.style.height = state.terminal.height + "px";
      } else {
        drawer.style.height = "";
      }
    });
    document.querySelectorAll(".vscode-term-tab[data-term-tab]").forEach((tabBtn) => {
      tabBtn.addEventListener("click", () => {
        const nextTab = tabBtn.dataset.termTab;
        if (nextTab === "azure_wb") {
          openBottomTerminal("azure_wb", { autoRun: true, autoStart: false });
        } else {
          openBottomTerminal(nextTab, { autoRun: true });
        }
      });
    });
    $("vscode-term-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = $("vscode-term-input");
      const val = inp.value;
      inp.value = "";
      handleTerminalInputSend(val);
    });

    document.querySelectorAll("[data-popup-prompt]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("popup-ask-input").value = btn.dataset.popupPrompt;
        $("popup-ask-input").focus();
      });
    });
    $("popup-ask-form").addEventListener("submit", handlePopupAskSubmit);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if ($("ai-popup") && !$("ai-popup").hidden) {
          closeAiPopup();
          $("btn-ai-fab").focus();
        } else if (state.terminal.open && $("vscode-terminal-drawer") && $("vscode-terminal-drawer").contains(document.activeElement)) {
          closeBottomTerminal();
          $("btn-toggle-terminal").focus();
        }
      }
    });

    $("btn-open-run").addEventListener("click", () => openRunDialog("upload"));
    $("btn-canvas-run").addEventListener("click", () => openRunDialog("upload"));
    $("btn-catalog-run").addEventListener("click", () => openRunDialog("upload"));
    $("btn-empty-upload").addEventListener("click", () => openRunDialog("upload"));
    $("btn-empty-demo").addEventListener("click", () => openRunDialog("demo"));

    $("btn-top-refresh").addEventListener("click", async () => {
      await loadStatus();
      await loadCases(state.activeCaseId);
      if (state.view === "azure") {
        await loadAzureCases();
        await loadAzureWorkbench();
      }
      showToast("Data studio diperbarui.");
    });

    $("btn-canvas-verify").addEventListener("click", () => runLiveVerify($("btn-canvas-verify")));

    // Timeline filters
    ["tl-severity", "tl-type", "tl-host"].forEach((id) => {
      $(id).addEventListener("change", applyTimelineFilters);
    });
    $("tl-search").addEventListener("input", applyTimelineFilters);

    // Full Ask archive view
    document.querySelectorAll(".prompt-chip[data-prompt]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("ask-input").value = btn.dataset.prompt;
        $("ask-input").focus();
      });
    });
    $("ask-form").addEventListener("submit", handleAskSubmit);

    // Azure, Workbench & Catalog view
    $("btn-refresh-catalog").addEventListener("click", () => loadCases(state.activeCaseId));
    $("btn-refresh-azure").addEventListener("click", loadAzureCases);
    $("btn-refresh-workbench").addEventListener("click", loadAzureWorkbench);
    $("btn-azure-connect").addEventListener("click", connectAzureInteractive);
    $("btn-azure-logout").addEventListener("click", logoutAzureSession);
    $("azure-worm-form").addEventListener("submit", handleWormUploadSubmit);

    // Dialog events
    $("btn-close-dialog").addEventListener("click", closeRunDialog);
    $("btn-cancel-upload").addEventListener("click", closeRunDialog);
    $("btn-cancel-demo").addEventListener("click", closeRunDialog);
    $("tab-upload").addEventListener("click", () => setDialogTab("upload"));
    $("tab-demo").addEventListener("click", () => setDialogTab("demo"));
    $("upload-form").addEventListener("submit", handleUploadSubmit);
    $("demo-form").addEventListener("submit", handleDemoSubmit);
    $("btn-open-new-case").addEventListener("click", () => {
      closeRunDialog();
      switchView("pipeline");
    });

    $("run-dialog").addEventListener("click", (e) => {
      if (e.target === $("run-dialog")) closeRunDialog();
    });

    window.addEventListener("resize", () => {
      scheduleEdgeRecompute();
      clampElementToViewport($("btn-ai-fab"));
      clampElementToViewport($("ai-popup"));
    });
  }

  async function init() {
    if (isStaticMode()) {
      const sb = $("static-mode-banner");
      if (sb) sb.hidden = false;
    }
    bindEvents();
    makeDraggable($("btn-ai-fab"), $("btn-ai-fab"), "nfp_pos_ai_fab");
    makeDraggable($("ai-popup"), $("ai-popup-drag-handle"), "nfp_pos_ai_popup");
    setupTerminalResize();
    renderTerminalControlsForTab("local_nfp");
    setupCanvasObservers();
    fitCanvas();
    scheduleEdgeRecompute();
    await loadStatus();
    await loadCases();
    fitCanvas();
    scheduleEdgeRecompute();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
