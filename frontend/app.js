(() => {
  "use strict";

  const state = {
    data: null,
    selectedIp: null,
    hoveredIp: null,
    radarNodes: [],
    sweepAngle: 0,
    lightBannerDismissed: false,
    ws: null,
    reconnectTimer: null,
  };

  // DOM References
  const el = {
    wsDot: document.getElementById("ws-dot"),
    modeBadge: document.getElementById("mode-badge"),
    apIsoBadge: document.getElementById("ap-iso-badge"),
    metricIface: document.getElementById("metric-iface"),
    metricGw: document.getElementById("metric-gw"),
    metricCount: document.getElementById("metric-count"),
    defensePill: document.getElementById("defense-pill"),
    defenseLabel: document.getElementById("defense-label"),
    scanBtn: document.getElementById("scan-btn"),
    scanSpinner: document.getElementById("scan-spinner"),
    scanBtnText: document.getElementById("scan-btn-text"),
    lightBanner: document.getElementById("light-mode-banner"),
    lightReason: document.getElementById("light-mode-reason"),
    proGuideBtn: document.getElementById("pro-guide-btn"),
    dismissLightBanner: document.getElementById("dismiss-light-banner"),
    mitmBanner: document.getElementById("mitm-banner"),
    mitmBannerMsg: document.getElementById("mitm-banner-msg"),
    mitmAckBtn: document.getElementById("mitm-ack-btn"),
    mitmResetBtn: document.getElementById("mitm-reset-btn"),
    radarSubnet: document.getElementById("radar-subnet"),
    radarStage: document.getElementById("radar-stage"),
    radarCanvas: document.getElementById("radar-canvas"),
    radarTooltip: document.getElementById("radar-tooltip"),
    footerLocalIp: document.getElementById("footer-local-ip"),
    footerGwMac: document.getElementById("footer-gw-mac"),
    footerLastScan: document.getElementById("footer-last-scan"),
    tableCountLabel: document.getElementById("table-count-label"),
    searchInput: document.getElementById("search-input"),
    statusFilter: document.getElementById("status-filter"),
    deviceTbody: document.getElementById("device-tbody"),
    drawerBackdrop: document.getElementById("drawer-backdrop"),
    sideDrawer: document.getElementById("side-drawer"),
    drawerTitle: document.getElementById("drawer-title"),
    drawerBody: document.getElementById("drawer-body"),
    drawerClose: document.getElementById("drawer-close"),
    toastStack: document.getElementById("toast-stack"),
  };

  function ensureQuarantineControls() {
    if (document.getElementById("iso-mode") || !el.statusFilter?.parentElement) return;

    const wrap = document.createElement("div");
    wrap.style.cssText = "display:inline-flex; align-items:center; gap:8px; margin-left:6px;";
    wrap.innerHTML = `
      <select id="iso-mode" title="Isolation Mode" style="background:#0d131a; color:#e6edf3; border:1px solid rgba(255,42,42,0.45); border-radius:6px; padding:5px 8px; font-size:11px; font-family:'JetBrains Mono', monospace; cursor:pointer;">
        <option value="standard">ISO: STANDARD</option>
        <option value="stealth">ISO: STEALTH</option>
      </select>
      <label title="Send spoofed IPv6 RA alongside ARP" style="display:inline-flex; align-items:center; gap:4px; font-size:11px; font-family:'JetBrains Mono', monospace; color:#e6edf3; cursor:pointer; user-select:none;">
        <input type="checkbox" id="iso-ipv6" style="accent-color:#FF2A2A; cursor:pointer;" />
        IPv6 RA
      </label>
    `;
    el.statusFilter.parentElement.appendChild(wrap);
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&" + "amp;")
      .replace(/</g, "&" + "lt;")
      .replace(/>/g, "&" + "gt;")
      .replace(/"/g, "&" + "quot;")
      .replace(/'/g, "&" + "#039;");
  }

  function formatTime(iso) {
    if (!iso) return "--";
    try {
      const d = new Date(iso);
      return d.toLocaleTimeString([], { hour12: false });
    } catch {
      return "--";
    }
  }

  function showToast(title, message, severity = "info") {
    const node = document.createElement("div");
    node.className = `toast ${severity}`;
    node.innerHTML = `<div class="toast-title">${escapeHtml(title)}</div><div class="toast-msg">${escapeHtml(message)}</div>`;
    el.toastStack.appendChild(node);
    setTimeout(() => {
      node.style.opacity = "0";
      node.style.transition = "opacity 0.25s ease";
      setTimeout(() => node.remove(), 260);
    }, 5000);
  }

  function openDrawer(title, htmlContent) {
    el.drawerTitle.textContent = title;
    el.drawerBody.innerHTML = htmlContent;
    el.drawerBackdrop.classList.remove("hidden");
    el.sideDrawer.classList.remove("hidden");
  }

  function closeDrawer() {
    el.drawerBackdrop.classList.add("hidden");
    el.sideDrawer.classList.add("hidden");
  }

  function hashAngle(seed) {
    let h = 2166136261;
    for (let i = 0; i < seed.length; i++) {
      h ^= seed.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (((h >>> 0) % 3600) / 3600) * Math.PI * 2;
  }

  function setScanningUI(isScanning) {
    el.scanBtn.disabled = isScanning;
    el.scanSpinner.classList.toggle("hidden", !isScanning);
    el.scanBtnText.textContent = isScanning ? "SCANNING" : "SCAN NOW";
  }

  function renderState(data) {
    state.data = data;
    const caps = data.capabilities || {};
    const net = data.network || {};
    const devices = data.devices || [];

    const isPro = caps.mode === "pro";
    el.modeBadge.textContent = isPro ? "PRO MODE" : "LIGHT MODE";
    el.modeBadge.className = `badge mode-badge ${isPro ? "pro" : "light"}`;
    el.modeBadge.title = caps.reason || "";

    if (!isPro && !state.lightBannerDismissed) {
      el.lightReason.textContent = caps.reason || "Running in Light Mode fallback.";
      el.lightBanner.classList.remove("hidden");
    } else {
      el.lightBanner.classList.add("hidden");
    }

    el.apIsoBadge.classList.toggle("hidden", !data.ap_isolation_likely);

    el.metricIface.textContent = net.interface || "--";
    el.metricGw.textContent = net.gateway_ip ? `${net.gateway_ip}` : "--";
    el.metricCount.textContent = String(devices.length);

    const defStatus = data.defense_status || "SECURE";
    el.defenseLabel.textContent = defStatus;
    el.defensePill.className =
      defStatus === "MITM ALERT"
        ? "defense-pill critical"
        : defStatus === "WARNING"
          ? "defense-pill warning"
          : "defense-pill secure";

    if (defStatus === "MITM ALERT") {
      const latestCrit = (data.alerts || []).find((a) => a.severity === "critical");
      el.mitmBannerMsg.textContent = latestCrit
        ? latestCrit.message
        : "Gateway MAC integrity anomaly detected.";
      el.mitmBanner.classList.remove("hidden");
    } else {
      el.mitmBanner.classList.add("hidden");
    }

    el.radarSubnet.textContent = net.subnet || "0.0.0.0/24";
    el.footerLocalIp.textContent = net.local_ip || "--";
    el.footerGwMac.textContent = net.gateway_mac || "--";
    el.footerLastScan.textContent = formatTime(data.last_scan);

    setScanningUI(Boolean(data.scanning));
    renderTable();
  }

  function getFilteredDevices() {
    if (!state.data || !state.data.devices) return [];
    const q = el.searchInput.value.trim().toLowerCase();
    const filter = el.statusFilter.value;

    return state.data.devices.filter((d) => {
      if (filter === "trusted" && !d.trusted) return false;
      if (filter === "unknown" && d.trusted) return false;
      if (!q) return true;
      const hay = `${d.display_name} ${d.hostname} ${d.ip} ${d.mac} ${d.vendor}`.toLowerCase();
      return hay.includes(q);
    });
  }

  function renderTable() {
    const devices = getFilteredDevices();
    const total = state.data?.devices?.length || 0;
    const isolatedSet = new Set(state.data?.isolated_ips || []);
    el.tableCountLabel.textContent = `${devices.length} / ${total} ONLINE`;

    if (devices.length === 0) {
      el.deviceTbody.innerHTML = `<tr><td colspan="5" class="empty-row mono">No matching hosts found.</td></tr>`;
      return;
    }

    el.deviceTbody.innerHTML = devices
      .map((d) => {
        const isSelected = state.selectedIp === d.ip;
        const isIsolated = isolatedSet.has(d.ip);
        const roleTag = d.is_gateway
          ? `<span class="role-tag">GATEWAY</span>`
          : d.is_local
            ? `<span class="role-tag">THIS PC</span>`
            : "";

        const vendorHtml = d.is_randomized_mac
          ? `<span class="vendor-random">Randomized MAC (Mobile)</span>`
          : `<span class="vendor-text">${escapeHtml(d.vendor)}</span>`;

        const statusClass = isIsolated ? "critical" : d.trusted ? "trusted" : "unknown";
        const statusLabel = isIsolated ? "Isolated" : d.trusted ? "Trusted" : "Unknown";
        const statusStyle = isIsolated
          ? `style="color:#FF2A2A; border-color:#FF2A2A;"`
          : "";
        const dotStyle = isIsolated ? `style="background:#FF2A2A;"` : "";

        const trustDisabled = d.is_local || d.is_gateway || d.mac === "UNKNOWN";
        const trustBtnLabel = d.trusted ? "UNTRUST" : "TRUST";
        const isolateDisabled = d.is_local || d.is_gateway || d.mac === "UNKNOWN";
        const isolateStyle = isIsolated
          ? "border:1px solid #FF2A2A; background:#FF2A2A; color:#090B0E; font-weight:700;"
          : "border:1px solid #FF2A2A; color:#FF2A2A; background:transparent;";

        return `
          <tr data-ip="${escapeHtml(d.ip)}" class="${isSelected ? "selected" : ""}">
            <td>
              <div class="device-name-cell">
                <div class="device-primary">
                  <span>${escapeHtml(d.display_name)}</span>
                  ${roleTag}
                </div>
                ${d.hostname && d.hostname !== d.display_name ? `<div class="device-sub">${escapeHtml(d.hostname)}</div>` : ""}
              </div>
            </td>
            <td class="mono">${escapeHtml(d.ip)}</td>
            <td>
              <div class="mac-cell">
                <span class="mono">${escapeHtml(d.mac)}</span>
                ${vendorHtml}
              </div>
            </td>
            <td>
              <span class="status-pill ${statusClass}" ${statusStyle}>
                <i class="dot ${statusClass}" ${dotStyle}></i>${statusLabel}
              </span>
            </td>
            <td class="col-actions">
              <div class="row-actions">
                <button class="btn btn-sm" data-action="trust" data-mac="${escapeHtml(d.mac)}" data-next="${!d.trusted}" ${trustDisabled ? "disabled" : ""}>
                  ${trustBtnLabel}
                </button>
                <button class="btn btn-sm" data-action="portscan" data-ip="${escapeHtml(d.ip)}" data-name="${escapeHtml(d.display_name)}">
                  PORT CHECK
                </button>
                <button class="btn btn-sm" data-action="isolate" data-ip="${escapeHtml(d.ip)}" data-mac="${escapeHtml(d.mac)}" data-isolated="${isIsolated}" style="${isolateStyle}" ${isolateDisabled ? "disabled" : ""}>
                  ${isIsolated ? "RESTORE" : "ISOLATE"}
                </button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  async function triggerScan() {
    setScanningUI(true);
    try {
      const res = await fetch("/api/scan", { method: "POST" });
      if (res.ok) {
        const snap = await res.json();
        renderState(snap);
      }
    } catch {
      showToast("Scan Error", "Unable to reach NetScope backend.", "critical");
      setScanningUI(false);
    }
  }

  async function toggleTrust(mac, nextTrusted) {
    try {
      const res = await fetch(`/api/devices/${encodeURIComponent(mac)}/trust`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ trusted: nextTrusted }),
      });
      if (!res.ok) throw new Error("Failed");
      const data = await res.json();
      if (data.state) renderState(data.state);
      showToast(
        nextTrusted ? "Device Trusted" : "Trust Removed",
        `${mac} marked as ${nextTrusted ? "Trusted" : "Unknown"}.`,
        "info"
      );
    } catch {
      showToast("Update Failed", `Could not update trust state for ${mac}.`, "warning");
    }
  }

  async function toggleIsolate(ip, mac, isCurrentlyIsolated) {
    const net = state.data?.network || {};
    const gatewayIp = net.gateway_ip;
    const gatewayMac = net.gateway_mac;

    if (!isCurrentlyIsolated && (!gatewayIp || !gatewayMac)) {
      showToast("Gateway Missing", "Gateway IP/MAC belum terdeteksi. Coba SCAN NOW dulu.", "warning");
      return;
    }

    const mode = document.getElementById("iso-mode")?.value || "standard";
    const ipv6Ra = Boolean(document.getElementById("iso-ipv6")?.checked);

    try {
      if (isCurrentlyIsolated) {
        const res = await fetch(`/api/quarantine/stop?ip=${encodeURIComponent(ip)}`, {
          method: "POST",
        });
        const data = await res.json();
        if (data.ok) {
          showToast("Device Restored", `Koneksi ${ip} dikembalikan normal.`, "info");
        } else {
          showToast("Restore Failed", data.error || "Gagal restore target.", "warning");
        }
      } else {
        const res = await fetch("/api/quarantine/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ip,
            mac,
            gateway_ip: gatewayIp,
            gateway_mac: gatewayMac,
            mode,
            ipv6_ra: ipv6Ra,
          }),
        });
        const data = await res.json();
        if (data.ok) {
          const modeLabel = `${mode.toUpperCase()}${ipv6Ra ? " + IPv6 RA" : ""}`;
          showToast("Device Isolated", `${ip} diisolasi (${modeLabel}).`, "critical");
        } else {
          showToast("Isolate Failed", data.error || "Pastikan Npcap aktif & jalanin via start_admin.bat.", "warning");
        }
      }
    } catch {
      showToast("Quarantine Error", `Gagal menghubungi backend untuk ${ip}.`, "critical");
    }
  }

  async function runPortCheck(ip, displayName) {
    openDrawer(
      `PORT CHECK // ${ip}`,
      `<div class="port-card mono">
         <div>TARGET: <strong>${escapeHtml(displayName)}</strong> (${escapeHtml(ip)})</div>
         <div class="muted" style="margin-top:6px;">Probing 10 common TCP service ports...</div>
       </div>`
    );

    try {
      const res = await fetch(`/api/portscan/${encodeURIComponent(ip)}`);
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || "Port check failed");
      }
      const data = await res.json();
      const portsHtml =
        data.open_ports.length > 0
          ? data.open_ports
              .map(
                (p) => `
                <div class="port-row">
                  <span>PORT ${p.port} / TCP <span class="muted">(${escapeHtml(p.service)})</span></span>
                  <span class="port-open">OPEN</span>
                </div>`
              )
              .join("")
          : `<div class="muted mono" style="padding:12px 0;">No open common ports detected.</div>`;

      el.drawerBody.innerHTML = `
        <div class="port-card mono">
          <div>TARGET: <strong>${escapeHtml(displayName)}</strong> (${escapeHtml(data.ip)})</div>
          <div class="muted" style="margin-top:4px;">SCANNED: ${data.scanned_ports} common ports in ${data.duration_ms} ms</div>
        </div>
        <div class="port-card">
          ${portsHtml}
        </div>
      `;
    } catch (err) {
      el.drawerBody.innerHTML = `<div class="alert-card critical mono">${escapeHtml(err.message)}</div>`;
    }
  }

  function openAlertsDrawer() {
    const alerts = state.data?.alerts || [];
    const baseline = state.data?.baseline_gateway_mac || "Not established";
    const itemsHtml =
      alerts.length > 0
        ? alerts
            .map(
              (a) => `
              <div class="alert-card ${escapeHtml(a.severity)}">
                <div class="alert-card-head">
                  <span>${escapeHtml(a.title)}</span>
                  <span class="muted">${formatTime(a.timestamp)}</span>
                </div>
                <div>${escapeHtml(a.message)}</div>
              </div>`
            )
            .join("")
        : `<div class="port-card mono muted">No security alerts recorded this session.</div>`;

    openDrawer(
      "DEFENSE & INTEGRITY LOG",
      `
        <div class="port-card mono">
          <div>STATUS: <strong>${escapeHtml(state.data?.defense_status || "SECURE")}</strong></div>
          <div class="muted" style="margin-top:4px;">BASELINE GW MAC: ${escapeHtml(baseline)}</div>
          <div style="margin-top:10px; display:flex; gap:8px;">
            <button class="btn btn-sm" id="drawer-ack-btn">ACKNOWLEDGE ALL</button>
            <button class="btn btn-sm btn-ghost" id="drawer-reset-btn">RESET BASELINE</button>
          </div>
        </div>
        ${itemsHtml}
      `
    );

    const ackBtn = document.getElementById("drawer-ack-btn");
    const resetBtn = document.getElementById("drawer-reset-btn");
    if (ackBtn) ackBtn.onclick = () => acknowledgeAlerts(false);
    if (resetBtn) resetBtn.onclick = () => acknowledgeAlerts(true);
  }

  async function acknowledgeAlerts(resetBaseline) {
    try {
      const res = await fetch("/api/defender/acknowledge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reset_baseline: resetBaseline }),
      });
      if (res.ok) {
        const snap = await res.json();
        renderState(snap);
        if (!el.sideDrawer.classList.contains("hidden") && el.drawerTitle.textContent.includes("DEFENSE")) {
          openAlertsDrawer();
        }
        showToast("Defense Updated", resetBaseline ? "Gateway baseline reset." : "Alerts acknowledged.", "info");
      }
    } catch {
      showToast("Error", "Could not update defense status.", "warning");
    }
  }

  function openProGuideDrawer() {
    openDrawer(
      "ENABLE PRO MODE (ADMIN + NPCAP)",
      `
        <div class="port-card">
          <div class="mono" style="margin-bottom:8px; color:var(--trusted);">WHY PRO MODE?</div>
          <p class="muted">Pro Mode enables direct Scapy Layer-2 ARP discovery for faster, more accurate device detection and gateway integrity monitoring.</p>
        </div>
        <div class="port-card">
          <ol class="guide-list">
            <li>Download and install <strong>Npcap</strong> from <a href="https://npcap.com/#download" target="_blank" style="color:var(--info);">npcap.com</a> (enable <em>WinPcap API-compatible Mode</em> during setup).</li>
            <li>Close this NetScope window (or Quit from the System Tray).</li>
            <li>Double-click <code class="mono">start_admin.bat</code> in your NetScope folder and approve the Windows UAC prompt.</li>
          </ol>
        </div>
      `
    );
  }

  function resizeCanvas() {
    const rect = el.radarStage.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    el.radarCanvas.width = Math.max(1, Math.floor(rect.width * dpr));
    el.radarCanvas.height = Math.max(1, Math.floor(rect.height * dpr));
  }

  function drawRadar() {
    const canvas = el.radarCanvas;
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.width / dpr;
    const h = canvas.height / dpr;

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    const cx = w / 2;
    const cy = h / 2;
    const maxR = Math.max(40, Math.min(w, h) * 0.43);

    ctx.strokeStyle = "rgba(0, 229, 160, 0.14)";
    ctx.lineWidth = 1;
    for (let i = 1; i <= 4; i++) {
      ctx.beginPath();
      ctx.arc(cx, cy, (maxR / 4) * i, 0, Math.PI * 2);
      ctx.stroke();
    }

    ctx.strokeStyle = "rgba(0, 229, 160, 0.1)";
    ctx.beginPath();
    ctx.moveTo(cx - maxR, cy);
    ctx.lineTo(cx + maxR, cy);
    ctx.moveTo(cx, cy - maxR);
    ctx.lineTo(cx, cy + maxR);
    ctx.stroke();

    state.sweepAngle = (state.sweepAngle + 0.016) % (Math.PI * 2);
    const sweepSpan = 0.65;
    for (let i = 0; i < 18; i++) {
      const a0 = state.sweepAngle - (sweepSpan * (i + 1)) / 18;
      const a1 = state.sweepAngle - (sweepSpan * i) / 18;
      const alpha = (1 - i / 18) * 0.16;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, maxR, a0, a1);
      ctx.closePath();
      ctx.fillStyle = `rgba(0, 229, 160, ${alpha.toFixed(3)})`;
      ctx.fill();
    }

    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(cx + Math.cos(state.sweepAngle) * maxR, cy + Math.sin(state.sweepAngle) * maxR);
    ctx.strokeStyle = "rgba(0, 229, 160, 0.7)";
    ctx.lineWidth = 1.5;
    ctx.stroke();

    const devices = state.data?.devices || [];
    const nodes = [];
    const nonGw = devices.filter((d) => !d.is_gateway);
    const alertIps = new Set(
      (state.data?.alerts || [])
        .filter((a) => a.severity === "critical" && !a.acknowledged && a.ip)
        .map((a) => a.ip)
    );
    const isolatedIps = new Set(state.data?.isolated_ips || []);

    devices.forEach((d) => {
      let x = cx;
      let y = cy;
      if (!d.is_gateway) {
        const idx = nonGw.indexOf(d);
        const angle = hashAngle(d.mac !== "UNKNOWN" ? d.mac : d.ip);
        const ringFactor = d.is_local ? 0.34 : 0.48 + (idx % 4) * 0.13;
        const r = maxR * Math.min(0.92, ringFactor);
        x = cx + Math.cos(angle) * r;
        y = cy + Math.sin(angle) * r;
      }

      const isCrit = alertIps.has(d.ip) || isolatedIps.has(d.ip);
      const color = isCrit ? "#FF2A2A" : d.trusted ? "#00E5A0" : "#F5FF00";
      nodes.push({ x, y, r: d.is_gateway ? 7 : 5.5, color, device: d });
    });

    state.radarNodes = nodes;

    ctx.strokeStyle = "rgba(255, 255, 255, 0.045)";
    ctx.lineWidth = 1;
    nodes.forEach((n) => {
      if (!n.device.is_gateway) {
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(n.x, n.y);
        ctx.stroke();
      }
    });

    nodes.forEach((n) => {
      const isSelected = state.selectedIp === n.device.ip;
      const isHovered = state.hoveredIp === n.device.ip;

      if (isSelected || isHovered) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + 6, 0, Math.PI * 2);
        ctx.strokeStyle = n.color;
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }

      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r + 3, 0, Math.PI * 2);
      ctx.fillStyle = n.color + "28";
      ctx.fill();

      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = n.color;
      ctx.fill();

      if (n.device.is_gateway || isSelected) {
        ctx.font = "600 10px 'JetBrains Mono', monospace";
        ctx.fillStyle = "#E6EDF3";
        ctx.textAlign = "center";
        const lbl = n.device.is_gateway ? "GW" : n.device.ip;
        ctx.fillText(lbl, n.x, n.y - n.r - 7);
      }
    });

    ctx.restore();
    requestAnimationFrame(drawRadar);
  }

  function findRadarNode(clientX, clientY) {
    const rect = el.radarCanvas.getBoundingClientRect();
    const x = clientX - rect.left;
    const y = clientY - rect.top;
    for (let i = state.radarNodes.length - 1; i >= 0; i--) {
      const n = state.radarNodes[i];
      const dist = Math.hypot(x - n.x, y - n.y);
      if (dist <= n.r + 8) return { node: n, x, y };
    }
    return null;
  }

  function connectWS() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws`);
    state.ws = ws;

    ws.onopen = () => {
      el.wsDot.classList.add("online");
      if (state.reconnectTimer) {
        clearTimeout(state.reconnectTimer);
        state.reconnectTimer = null;
      }
    };

    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === "state" && msg.data) {
          renderState(msg.data);
        } else if (msg.type === "scan_status") {
          setScanningUI(Boolean(msg.scanning));
        } else if (msg.type === "alert" && msg.alert) {
          showToast(msg.alert.title, msg.alert.message, msg.alert.severity);
        }
      } catch {
        // ignore pong or malformed messages
      }
    };

    ws.onclose = () => {
      el.wsDot.classList.remove("online");
      state.reconnectTimer = setTimeout(connectWS, 2500);
    };

    ws.onerror = () => {
      ws.close();
    };
  }

  el.scanBtn.addEventListener("click", triggerScan);
  el.searchInput.addEventListener("input", renderTable);
  el.statusFilter.addEventListener("change", renderTable);
  el.defensePill.addEventListener("click", openAlertsDrawer);
  el.proGuideBtn.addEventListener("click", openProGuideDrawer);
  el.dismissLightBanner.addEventListener("click", () => {
    state.lightBannerDismissed = true;
    el.lightBanner.classList.add("hidden");
  });
  el.mitmAckBtn.addEventListener("click", () => acknowledgeAlerts(false));
  el.mitmResetBtn.addEventListener("click", () => acknowledgeAlerts(true));
  el.drawerClose.addEventListener("click", closeDrawer);
  el.drawerBackdrop.addEventListener("click", closeDrawer);

  el.deviceTbody.addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-action]");
    if (btn) {
      const action = btn.dataset.action;
      if (action === "trust") {
        toggleTrust(btn.dataset.mac, btn.dataset.next === "true");
      } else if (action === "portscan") {
        runPortCheck(btn.dataset.ip, btn.dataset.name);
      } else if (action === "isolate") {
        toggleIsolate(btn.dataset.ip, btn.dataset.mac, btn.dataset.isolated === "true");
      }
      return;
    }
    const row = evt.target.closest("tr[data-ip]");
    if (row) {
      state.selectedIp = row.dataset.ip;
      renderTable();
    }
  });

  el.radarCanvas.addEventListener("mousemove", (evt) => {
    const hit = findRadarNode(evt.clientX, evt.clientY);
    if (hit) {
      state.hoveredIp = hit.node.device.ip;
      el.radarCanvas.style.cursor = "pointer";
      const d = hit.node.device;
      el.radarTooltip.innerHTML = `
        <div><strong>${escapeHtml(d.display_name)}</strong></div>
        <div class="muted">${escapeHtml(d.ip)} · ${escapeHtml(d.mac)}</div>
        <div class="muted">${escapeHtml(d.vendor)}</div>
      `;
      el.radarTooltip.style.left = `${Math.min(el.radarStage.clientWidth - 210, hit.x + 14)}px`;
      el.radarTooltip.style.top = `${Math.max(8, hit.y - 16)}px`;
      el.radarTooltip.classList.remove("hidden");
    } else {
      state.hoveredIp = null;
      el.radarCanvas.style.cursor = "crosshair";
      el.radarTooltip.classList.add("hidden");
    }
  });

  el.radarCanvas.addEventListener("mouseleave", () => {
    state.hoveredIp = null;
    el.radarTooltip.classList.add("hidden");
  });

  el.radarCanvas.addEventListener("click", (evt) => {
    const hit = findRadarNode(evt.clientX, evt.clientY);
    if (hit) {
      state.selectedIp = hit.node.device.ip;
      renderTable();
      const row = el.deviceTbody.querySelector(`tr[data-ip="${CSS.escape(state.selectedIp)}"]`);
      if (row) row.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  });

  window.addEventListener("resize", resizeCanvas);

  ensureQuarantineControls();
  resizeCanvas();
  requestAnimationFrame(drawRadar);
  fetch("/api/state")
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      if (data) renderState(data);
    })
    .catch(() => {});
  connectWS();
})();