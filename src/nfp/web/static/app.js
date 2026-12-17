/* Network Forensics Studio (Kelompok 3)
 * Pure vanilla JS, zero external CDNs, DOM-safe text rendering against attacker PCAP strings.
 */
(function () {
  "use strict";

  const state = {
    view: "pipeline",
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
    activeJobId: null,
    jobPollTimer: null,
    toastTimer: null,
  };

  const NODE_META = {
    collect: { step: "Modul 1", title: "Collect (Akuisisi Bukti)" },
    protect: { step: "Modul 2", title: "Protect (Chain of Custody RFC 3227)" },
    extract: { step: "Modul 3", title: "Extract (Zeek, Host, HTTP, SQLite)" },
    detect: { step: "Modul 4", title: "Detect (Deteksi Deterministik)" },
    agent: { step: "Lapisan 5b", title: "Forensic Triage & Citation Verifier" },
    quarantine: { step: "Audit Lapisan 5b", title: "Karantina Klaim Ditolak" },
    report: { step: "Modul 5", title: "Report (HTML & PDF Luring)" },
    azure: { step: "Cloud Vault", title: "Azure Blob & Bukti STIX" },
  };

  const STEP_LABELS = {
    collect: "1. Collect (Validasi PCAP & Manifest)",
    protect: "2. Protect (Rantai SHA-256 Custody)",
    extract: "3. Extract (Zeek, Host & SQLite)",
    detect: "4. Detect (Rule Deterministik)",
    agent: "5b. Triage & Citation Verifier",
    report: "5. Report (HTML & PDF Luring)",
  };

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

  function showToast(message) {
    const toast = $("toast");
    const live = $("live-status");
    toast.textContent = message;
    toast.hidden = false;
    live.textContent = message;
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      toast.hidden = true;
    }, 3400);
  }

  async function apiJson(url, options) {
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

  function statusTagClass(status) {
    const s = String(status || "").toUpperCase();
    if (["LULUS", "PASS", "DONE", "SELESAI", "TERVERIFIKASI", "PDF & HTML", "STIX / TSR"].includes(s)) {
      return "tag-pass";
    }
    if (["GAGAL", "FAIL", "ERROR", "CRITICAL", "HIGH", "DITOLAK"].includes(s)) {
      return "tag-fail";
    }
    if (["WARN", "WARNING", "MEDIUM", "PERLU CEK", "SEBAGIAN", "LURING", "BELUM TERCATAT"].includes(s)) {
      return "tag-warn";
    }
    if (["ALERT", "RUNNING", "BERJALAN", "INFO", "LOCAL"].includes(s)) {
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
    document.querySelectorAll(".rail-btn[data-view]").forEach((btn) => {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle("is-active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
    document.querySelectorAll(".view-pill[data-view]").forEach((btn) => {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    });

    if (viewName === "pipeline") {
      requestAnimationFrame(drawCanvasWires);
    } else if (viewName === "timeline") {
      renderTimelineView();
    } else if (viewName === "ask") {
      renderAskContext();
    } else if (viewName === "azure") {
      renderLocalCasesTable();
      if (!state.azureData) loadAzureCases();
    }
  }

  /* ----------------------------------------------------------------------
   * SVG Cubic Bezier Wires for the Interactive Pipeline Canvas (Ref 2, 3, 4)
   * ---------------------------------------------------------------------- */
  function svgEl(tag, attrs) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  function cubicH(x1, y1, x2, y2) {
    const dx = Math.max(28, Math.abs(x2 - x1) * 0.45);
    return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
  }

  function drawCanvasWires() {
    const svg = $("canvas-wires");
    if (!svg) return;
    clearEl(svg);

    const wires = [
      // Main left-to-right deterministic pipeline (1220x484 canvas)
      { d: cubicH(194, 178, 234, 178), cls: "wire-path" },
      { d: cubicH(416, 178, 456, 178), cls: "wire-path" },
      { d: cubicH(638, 178, 678, 178), cls: "wire-path" },
      // Explicit Citation Verifier branching across 140px open corridor (Ref 4)
      { d: cubicH(874, 162, 1014, 85), cls: "wire-path-pass" },
      { d: cubicH(874, 194, 1014, 261), cls: "wire-path-reject" },
      // Cross-cutting Protect hash audit feeds
      { d: "M 107 248 L 107 356", cls: "wire-path-audit" },
      { d: "M 325 248 L 325 356", cls: "wire-path-audit" },
      { d: "M 547 248 L 547 356", cls: "wire-path-audit" },
      { d: "M 776 250 L 776 314 L 590 314 L 590 356", cls: "wire-path-audit" },
      // Protect -> Azure Vault horizontal sync corridor (zero crossed wires)
      { d: "M 638 408 L 678 408", cls: "wire-path-audit" },
    ];

    for (const w of wires) {
      svg.appendChild(svgEl("path", { d: w.d, class: w.cls }));
    }

    // Centered branch badges inside 140px open corridor (874..1014) with >=18px clearance
    const passPill = svgEl("g", {});
    passPill.appendChild(svgEl("rect", { x: 900, y: 82, width: 88, height: 20, rx: 10, class: "wire-pill-bg-pass" }));
    const passText = svgEl("text", { x: 944, y: 95.5, class: "wire-pill-text" });
    passText.textContent = "Terverifikasi";
    passPill.appendChild(passText);
    svg.appendChild(passPill);

    const rejPill = svgEl("g", {});
    rejPill.appendChild(svgEl("rect", { x: 910, y: 236, width: 68, height: 20, rx: 10, class: "wire-pill-bg-reject" }));
    const rejText = svgEl("text", { x: 944, y: 249.5, class: "wire-pill-text" });
    rejText.textContent = "Ditolak";
    rejPill.appendChild(rejText);
    svg.appendChild(rejPill);
  }

  function applyZoom() {
    const world = $("canvas-world");
    const readout = $("btn-zoom-reset");
    if (!world) return;
    const pct = Math.round(state.zoom * 100);
    world.setAttribute("data-zoom", String(pct));
    readout.textContent = pct + "%";
  }

  /* ----------------------------------------------------------------------
   * Data Loading: Runtime Status + Cases List + Active Case Detail
   * ---------------------------------------------------------------------- */
  async function loadStatus() {
    try {
      const data = await apiJson("/api/status");
      state.status = data;
      const ollamaPill = $("pill-ollama");
      const azurePill = $("pill-azure");

      if (data.ollama && data.ollama.online) {
        const modelName = data.ollama.active_default || (data.ollama.models[0] || "aktif");
        ollamaPill.textContent = "Ollama: " + modelName;
        ollamaPill.classList.add("is-online");
      } else {
        ollamaPill.textContent = "AI: Aturan Luring";
        ollamaPill.classList.remove("is-online");
      }

      if (data.azure && data.azure.connected) {
        azurePill.textContent = "Azure: Terhubung";
        azurePill.classList.add("is-online");
      } else {
        azurePill.textContent = "Azure: Luring";
        azurePill.classList.remove("is-online");
      }
      if (data.azure && data.azure.storage_account) {
        $("azure-account-name").textContent = data.azure.storage_account;
      }
      renderAskContext();
    } catch (err) {
      $("pill-ollama").textContent = "Status: gagal";
      $("pill-azure").textContent = "Azure: gagal";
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
      renderCanvasNodes(detail);
      renderScrubber(detail);
      renderInspector();
      if (state.view === "timeline") renderTimelineView();
      if (state.view === "ask") renderAskContext();
      drawCanvasWires();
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
    $("sum-packets").textContent = "0 paket";
    $("sum-integrity").textContent = "-";
    $("sum-head").textContent = "-";
    $("sum-alerts").textContent = "0 alert";
    $("sum-hosts").textContent = "0 host";
    $("sum-agent").textContent = "Belum jalan";
    $("sum-agent-mode").textContent = "Siapkan kasus untuk memulai";
    const body = $("inspector-body");
    clearEl(body);
    body.appendChild(
      el("div", { class: "inspector-card" }, [
        el("h4", null, "Belum ada kasus aktif"),
        el("p", { class: "muted-note" }, "Klik Analisis PCAP Baru untuk mengunggah rekaman paket nyata atau menjalankan kasus sintetis."),
      ])
    );
    renderScrubber(null);
  }

  function renderSummaryStrip(detail) {
    const m = detail.manifest || {};
    $("sum-file").textContent = m.file || detail.case_id;
    $("sum-packets").textContent = `${m.packets || 0} paket${m.format ? " (" + m.format + ")" : ""}`;

    const integ = detail.integrity || {};
    $("sum-integrity").textContent = `${integ.status || "-"} (${integ.entries || 0} entri)`;
    $("sum-head").textContent = integ.head ? "head " + shortHash(integ.head) : "belum disegel";

    $("sum-alerts").textContent = `${detail.alerts.length} alert`;
    $("sum-hosts").textContent = `${detail.extract.hosts.length} host, ${Object.values(detail.extract.zeek_counts || {}).reduce((a, b) => a + b, 0)} baris Zeek`;

    const ag = detail.agent || {};
    if (ag.available) {
      if (ag.handoff_error) {
        $("sum-agent").textContent = "Klaim ditahan (gagal handoff)";
        $("sum-agent-mode").textContent = `Mode: ${ag.mode || "-"} (verifikasi handoff gagal)`;
      } else {
        $("sum-agent").textContent = `${ag.verified_count} lulus, ${ag.rejected_count} ditolak`;
        $("sum-agent-mode").textContent = `Mode: ${ag.mode || "-"} (handoff terverifikasi)`;
      }
    } else {
      $("sum-agent").textContent = "Belum dijalankan";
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
    // Update explicit Quarantine branch node (Ref 4)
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
   * Persistent Bottom UTC Timeline Scrubber (Ref 1 Signature Motif)
   * ---------------------------------------------------------------------- */
  function renderScrubber(detail) {
    const rangeEl = $("scrubber-range");
    const trackEl = $("scrubber-track");
    const activeEl = $("scrubber-active");
    clearEl(trackEl);

    if (!detail || !detail.alerts || detail.alerts.length === 0) {
      rangeEl.textContent = detail && detail.manifest.first_utc
        ? `${detail.manifest.first_utc} s.d. ${detail.manifest.last_utc}`
        : "Tidak ada rentang waktu";
      trackEl.appendChild(el("span", { class: "muted-note" }, "Belum ada alert pada kasus ini."));
      activeEl.textContent = "Tidak ada penanda kejadian";
      return;
    }

    const alerts = detail.alerts;
    rangeEl.textContent = `${alerts[0].start_utc} s.d. ${alerts[alerts.length - 1].end_utc}`;

    for (const alert of alerts) {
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
        `${alert.alert_id} (${timeShort || "UTC"})`
      );
      trackEl.appendChild(pin);
    }

    const current = alerts.find((a) => a.alert_id === state.selectedAlertId) || alerts[0];
    activeEl.textContent = `${current.alert_id}: ${current.label} (${current.src} ke ${current.dst})`;
  }

  /* ----------------------------------------------------------------------
   * Right Inspector Panel (Real Module Artifacts + Contextual Actions)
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
    const meta = NODE_META[nodeId] || { step: "Modul", title: nodeId };
    $("inspector-step").textContent = meta.step;
    $("inspector-title").textContent = meta.title;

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

    if (nodeId === "collect") renderInspectorCollect(body, detail);
    else if (nodeId === "protect") renderInspectorProtect(body, detail);
    else if (nodeId === "extract") renderInspectorExtract(body, detail);
    else if (nodeId === "detect") renderInspectorDetect(body, detail);
    else if (nodeId === "agent") renderInspectorAgent(body, detail, false);
    else if (nodeId === "quarantine") renderInspectorAgent(body, detail, true);
    else if (nodeId === "report") renderInspectorReport(body, detail);
    else if (nodeId === "azure") renderInspectorAzure(body, detail);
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
    const zeekRows = Object.entries(ext.zeek_counts || {}).map(([name, count]) => [name + ".log", count + " baris", true]);
    if (!zeekRows.length) zeekRows.push(["Log Zeek", "Belum ada berkas log"]);
    body.appendChild(kvCard("Ringkasan Ekstraksi Zeek", [["Mesin", ext.engine || "-"], ...zeekRows]));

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
      body.appendChild(card);
    }
  }

  function renderInspectorAgent(body, detail, quarantineOnly) {
    const ag = detail.agent || {};
    const triageBtn = el("button", { type: "button", class: "btn-primary" }, "Jalankan Triase Ulang");
    triageBtn.addEventListener("click", () => runLiveTriage(triageBtn));

    const askBtn = el("button", { type: "button", class: "btn-outline" }, "Buka Tanya Jawab AI");
    askBtn.addEventListener("click", () => switchView("ask"));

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
      const verified = f.verified === true;
      const card = el("div", { class: "inspector-card claim-card" + (verified ? "" : " quarantine-card") });
      card.appendChild(
        el("div", { class: "node-head" }, [
          el("h4", null, verified ? `${f.alert_id || "Temuan"}: ${f.tactic || "Sintesis"}` : "Klaim Ditolak Verifier"),
          el("span", { class: "status-tag " + (verified ? "tag-pass" : "tag-fail") }, verified ? "TERVERIFIKASI" : "DITOLAK"),
        ])
      );
      card.appendChild(el("p", { class: "muted-note" }, f.claim || "TIDAK TERVERIFIKASI"));
      if (!verified && f.reason) {
        card.appendChild(el("p", { class: "muted-note" }, "Alasan penolakan: " + f.reason));
      }
      if (verified && Array.isArray(f.citations) && f.citations.length) {
        const cites = el("div", { class: "citation-list" });
        for (const c of f.citations) cites.appendChild(el("span", { class: "citation-chip" }, c));
        card.appendChild(cites);
      }
      if (verified && f.filter) {
        const btn = el("button", { type: "button", class: "btn-small" }, "Salin Filter");
        btn.addEventListener("click", () => copyText(f.filter, btn));
        card.appendChild(el("div", { class: "filter-box" }, [el("code", null, f.filter), btn]));
      }
      body.appendChild(card);
    }

    if (!quarantineOnly && ag.trace && ag.trace.length) {
      const traceCard = el("div", { class: "inspector-card" }, [
        el("h4", null, `Jejak Audit Tool (${ag.trace.length} baris)`),
        el("pre", { class: "code-block" }, ag.trace.map((r) => JSON.stringify(r)).join("\n")),
      ]);
      body.appendChild(traceCard);
    }
  }

  function renderInspectorReport(body, detail) {
    const rep = detail.report || {};
    const actions = [];
    if (rep.pdf_url) {
      actions.push(el("a", { href: rep.pdf_url, target: "_blank", rel: "noopener", class: "btn-primary" }, "Buka report.pdf"));
    }
    if (rep.html_url) {
      actions.push(el("a", { href: rep.html_url, target: "_blank", rel: "noopener", class: "btn-outline" }, "Buka timeline.html"));
    }

    body.appendChild(
      kvCard(
        "Laporan Investigasi Luring",
        [
          ["timeline.html", rep.has_html ? "Tersedia" : "Belum dibuat"],
          ["report.pdf", rep.has_pdf ? "Tersedia" : "Belum dibuat"],
        ],
        actions.length
          ? [el("div", { class: "action-row" }, actions)]
          : [el("p", { class: "muted-note" }, ["Jalankan ", el("code", null, "nfp report"), " atau buat kasus baru untuk menghasilkan PDF dan HTML."])]
      )
    );

    const encId = encodeURIComponent(detail.case_id);
    const jsonCard = el("div", { class: "inspector-card" }, [el("h4", null, "Unduh Artefak JSON / Custody")]);
    const links = el("div", { class: "action-row" });
    for (const file of ["manifest.json", "alerts.json", "agent_findings.json", "custody.jsonl", "hosts.json"]) {
      links.appendChild(
        el("a", { href: `/api/cases/${encId}/artifact/${file}`, target: "_blank", rel: "noopener", class: "btn-small" }, file)
      );
    }
    jsonCard.appendChild(links);
    body.appendChild(jsonCard);
  }

  function renderInspectorAzure(body, detail) {
    const az = detail.azure_meta;
    const openBtn = el("button", { type: "button", class: "btn-primary" }, "Buka Katalog Azure");
    openBtn.addEventListener("click", () => switchView("azure"));

    if (!az) {
      body.appendChild(
        el("div", { class: "inspector-card" }, [
          el("h4", null, "Kasus Lokal"),
          el("p", { class: "muted-note" }, "Kasus ini belum memiliki bundel STIX 2.1 atau stempel waktu RFC 3161 (.tsr) dari Azure Worker. Buka tab Azure & Kasus untuk memeriksa storage account stnfpkel3ev1212."),
          el("div", { class: "action-row" }, [openBtn]),
        ])
      );
      return;
    }

    const rows = [
      ["STIX 2.1", az.has_stix ? az.stix_files.join(", ") : "Tidak ada"],
      ["Timestamp RFC 3161 (.tsr)", az.has_tsr ? az.tsr_files.join(", ") : "Tidak ada"],
      ["Objek STIX", az.stix_summary ? az.stix_summary.object_count : 0],
    ];
    body.appendChild(kvCard("Metadata Azure Vault", rows, [el("div", { class: "action-row" }, [openBtn])]));
  }

  /* ----------------------------------------------------------------------
   * Live Actions: Verify Chain & Re-Run Triage
   * ---------------------------------------------------------------------- */
  async function runLiveVerify(triggerBtn) {
    if (!state.activeCaseId) return;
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

    if (detail.report.pdf_url) {
      linksBox.appendChild(el("a", { href: detail.report.pdf_url, target: "_blank", rel: "noopener", class: "btn-primary" }, "Buka report.pdf"));
    }
    if (detail.report.html_url) {
      linksBox.appendChild(el("a", { href: detail.report.html_url, target: "_blank", rel: "noopener", class: "btn-outline" }, "Buka timeline.html"));
    }

    // Populate filter dropdowns while preserving current selection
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

    // Swimlanes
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

    // Detailed Table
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
   * VIEW 3: Live Forensic Q&A (`nfp ask`)
   * ---------------------------------------------------------------------- */
  function renderAskContext() {
    const banner = $("ask-runtime-note");
    const indicator = $("ask-case-indicator");
    const headCheck = $("ask-use-head");

    if (state.status && state.status.ollama && state.status.ollama.online) {
      banner.textContent = `Ollama lokal aktif (${state.status.ollama.active_default || state.status.ollama.models.join(", ")}). Setiap jawaban melewati Citation Verifier dan sesi ditulis di luar kasus.`;
    } else {
      banner.textContent = "Ollama lokal tidak aktif. Pertanyaan otomatis dijalankan pada mode deterministik Aturan Luring (off) tanpa kehilangan sitasi.";
    }

    if (state.caseDetail) {
      const closed = state.caseDetail.integrity && state.caseDetail.integrity.closed;
      indicator.textContent = `Kasus aktif: ${state.caseDetail.case_id}`;
      headCheck.disabled = !closed;
      if (!closed) headCheck.checked = false;
    } else {
      indicator.textContent = "Kasus aktif: belum dipilih";
      headCheck.disabled = true;
      headCheck.checked = false;
    }
  }

  async function handleAskSubmit(ev) {
    ev.preventDefault();
    if (!state.activeCaseId) {
      showToast("Pilih kasus forensik terlebih dahulu.");
      return;
    }
    const query = $("ask-input").value.trim();
    if (!query) return;
    const aiMode = $("ask-ai-mode").value;
    const useHead = $("ask-use-head").checked;
    const head = useHead && state.caseDetail && state.caseDetail.integrity && state.caseDetail.integrity.closed
      ? state.caseDetail.integrity.head
      : null;

    const btn = $("btn-ask-submit");
    btn.disabled = true;
    btn.textContent = "Memverifikasi bukti...";

    try {
      const res = await apiJson(`/api/cases/${encodeURIComponent(state.activeCaseId)}/ask`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query, ai_mode: aiMode, head }),
      });
      state.askHistory.unshift(res);
      renderAskResults();
      showToast(`Jawaban selesai (mode ${res.mode}): ${(res.findings || []).filter((f) => f.verified).length} klaim terverifikasi.`);
    } catch (err) {
      showToast("Gagal menjalankan pertanyaan: " + err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Analisis dengan Citation Verifier";
    }
  }

  function renderAskResults() {
    const container = $("ask-results");
    clearEl(container);
    if (!state.askHistory.length) return;

    for (const item of state.askHistory) {
      const verified = (item.findings || []).filter((f) => f.verified === true);
      const rejected = (item.findings || []).filter((f) => f.verified !== true);
      const inf = (item.inference && item.inference[0]) || null;

      const card = el("article", { class: "card-block ask-answer-card" });
      card.appendChild(
        el("div", { class: "card-head-row" }, [
          el("h3", { class: "block-title" }, item.query),
          el("span", { class: "status-tag " + (item.mode === "local" ? "tag-info" : "tag-warn") }, `Mode: ${item.mode}`),
        ])
      );

      const telemetry = el("div", { class: "telemetry-strip" }, [
        el("span", null, `Kasus: ${item.case_id}`),
        el("span", null, `Status: ${item.status}`),
        el("span", null, `Tool: ${item.tool_calls}`),
        el("span", null, `Terverifikasi: ${verified.length}`),
        el("span", null, `Ditolak: ${rejected.length}`),
        inf ? el("span", { class: "mono" }, `Model: ${inf.model} (${inf.eval_count || 0} tok, ${((inf.total_duration || 0) / 1e9).toFixed(2)} dtk)`) : null,
        item.trace_sha256 ? el("span", { class: "mono" }, "trace: " + shortHash(item.trace_sha256)) : null,
      ]);
      card.appendChild(telemetry);

      if (!verified.length && !rejected.length) {
        card.appendChild(el("p", { class: "muted-note" }, item.status || "Tidak ada klaim yang dapat dikonfirmasi dari bukti kasus."));
      }

      for (const f of verified) {
        const box = el("div", { class: "inspector-card" });
        box.appendChild(
          el("div", { class: "node-head" }, [
            el("strong", null, `${f.alert_id || "Temuan"} (${f.tactic || "Sintesis"})`),
            el("span", { class: "status-tag tag-pass" }, "TERVERIFIKASI"),
          ])
        );
        box.appendChild(el("p", { class: "muted-note" }, f.claim));
        if (Array.isArray(f.citations) && f.citations.length) {
          const cites = el("div", { class: "citation-list" });
          for (const c of f.citations) cites.appendChild(el("span", { class: "citation-chip" }, c));
          box.appendChild(cites);
        }
        if (f.filter) {
          const btn = el("button", { type: "button", class: "btn-small" }, "Salin Filter");
          btn.addEventListener("click", () => copyText(f.filter, btn));
          box.appendChild(el("div", { class: "filter-box" }, [el("code", null, f.filter), btn]));
        }
        card.appendChild(box);
      }

      for (const f of rejected) {
        card.appendChild(
          el("div", { class: "inspector-card quarantine-card" }, [
            el("div", { class: "node-head" }, [
              el("strong", null, "Klaim Ditolak Verifier"),
              el("span", { class: "status-tag tag-fail" }, "TIDAK TERVERIFIKASI"),
            ]),
            el("p", { class: "muted-note" }, f.reason || "Sitasi tidak konsisten dengan bukti sumber."),
          ])
        );
      }

      container.appendChild(card);
    }
  }

  /* ----------------------------------------------------------------------
   * VIEW 4: Local Cases Table & Live Azure Blob Vault
   * ---------------------------------------------------------------------- */
  function renderLocalCasesTable() {
    const tbody = $("local-cases-tbody");
    $("local-cases-count").textContent = `${state.cases.length} kasus ditemukan`;
    clearEl(tbody);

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
      const encId = encodeURIComponent(c.case_id);
      if (c.has_pdf) {
        reportLinks.appendChild(el("a", { href: `/api/cases/${encId}/artifact/report.pdf`, target: "_blank", rel: "noopener", class: "btn-small" }, "PDF"));
      }
      if (c.has_html) {
        reportLinks.appendChild(el("a", { href: `/api/cases/${encId}/artifact/timeline.html`, target: "_blank", rel: "noopener", class: "btn-small" }, "HTML"));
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
            "Masuk dengan Azure CLI (",
            el("code", null, "az login"),
            ") atau gunakan Managed Identity (",
            el("code", null, "AZURE_CLIENT_ID"),
            ") untuk mengakses storage account ",
            el("code", null, accountName),
            ".",
          ]),
          el("pre", { class: "code-block" }, "az login\n# lalu klik Periksa Koneksi Azure di atas"),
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
            el("td", null, el("strong", null, cid)),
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

  /* ----------------------------------------------------------------------
   * Native <dialog> Modal: Run Real PCAP or 1-Click Synthetic Demo Job
   * ---------------------------------------------------------------------- */
  function openRunDialog(initialTab) {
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
    const labelMap = {
      queued: "ANTRI",
      running: "BERJALAN",
      completed: "SELESAI",
      failed: "GAGAL",
    };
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
   * Event Wiring & Bootstrap
   * ---------------------------------------------------------------------- */
  function bindEvents() {
    document.querySelectorAll("[data-view]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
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
      state.zoom = Math.min(1.2, Math.round((state.zoom + 0.1) * 10) / 10);
      applyZoom();
    });
    $("btn-zoom-out").addEventListener("click", () => {
      state.zoom = Math.max(0.7, Math.round((state.zoom - 0.1) * 10) / 10);
      applyZoom();
    });
    $("btn-zoom-reset").addEventListener("click", () => {
      state.zoom = 1;
      applyZoom();
    });

    $("btn-open-run").addEventListener("click", () => openRunDialog("upload"));
    $("rail-btn-run").addEventListener("click", () => openRunDialog("upload"));
    $("btn-canvas-run").addEventListener("click", () => openRunDialog("upload"));
    $("btn-catalog-run").addEventListener("click", () => openRunDialog("upload"));
    $("btn-empty-upload").addEventListener("click", () => openRunDialog("upload"));
    $("btn-empty-demo").addEventListener("click", () => openRunDialog("demo"));

    $("rail-btn-refresh").addEventListener("click", async () => {
      await loadStatus();
      await loadCases(state.activeCaseId);
      showToast("Data studio diperbarui.");
    });

    $("btn-canvas-verify").addEventListener("click", () => runLiveVerify($("btn-canvas-verify")));

    // Timeline filters
    ["tl-severity", "tl-type", "tl-host"].forEach((id) => {
      $(id).addEventListener("change", applyTimelineFilters);
    });
    $("tl-search").addEventListener("input", applyTimelineFilters);

    // Ask AI view
    document.querySelectorAll(".prompt-chip[data-prompt]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $("ask-input").value = btn.dataset.prompt;
        $("ask-input").focus();
      });
    });
    $("ask-form").addEventListener("submit", handleAskSubmit);

    // Azure & Catalog view
    $("btn-refresh-catalog").addEventListener("click", () => loadCases(state.activeCaseId));
    $("btn-refresh-azure").addEventListener("click", loadAzureCases);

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

    // Click backdrop to close native dialog
    $("run-dialog").addEventListener("click", (e) => {
      if (e.target === $("run-dialog")) closeRunDialog();
    });
  }

  async function init() {
    bindEvents();
    drawCanvasWires();
    await loadStatus();
    await loadCases();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
