const state = {
  device: null,
  window: 3600,
  tunnel: "",      // "" = all tunnels, otherwise scope to one tunnel
  selected: null,  // tunnel shown in the detail chart
  tz: localStorage.getItem("tz") || "local",  // IANA zone or "local"
  devices: [],
  charts: { overview: null, compare: null, detail: null },
};

const singleMode = () => state.tunnel !== "";

const $ = (id) => document.getElementById(id);

if (typeof Chart === "undefined") {
  $("poll-error").classList.remove("hidden");
  $("poll-error").textContent =
    "Chart library failed to load (vendor/chart.umd.min.js) — graphs disabled.";
}

const fmtBps = (bps) => {
  if (bps == null) return "—";
  if (bps >= 1e9) return (bps / 1e9).toFixed(2) + " Gbps";
  if (bps >= 1e6) return (bps / 1e6).toFixed(2) + " Mbps";
  if (bps >= 1e3) return (bps / 1e3).toFixed(1) + " Kbps";
  return Math.round(bps) + " bps";
};

const fmtBytes = (b) => {
  if (b == null) return "—";
  if (b >= 1e12) return (b / 1e12).toFixed(2) + " TB";
  if (b >= 1e9) return (b / 1e9).toFixed(2) + " GB";
  if (b >= 1e6) return (b / 1e6).toFixed(2) + " MB";
  if (b >= 1e3) return (b / 1e3).toFixed(1) + " KB";
  return b + " B";
};

const windowLabel = () =>
  document.querySelector(`#window option[value="${state.window}"]`)?.textContent ?? "";

const tzOptions = () =>
  state.tz === "local" ? {} : { timeZone: state.tz };

const fmtTime = (ts) => {
  try {
    return new Date(ts * 1000).toLocaleTimeString([], tzOptions());
  } catch {
    state.tz = "local";  // stale/invalid stored zone
    return new Date(ts * 1000).toLocaleTimeString();
  }
};

const fmtDateTime = (ts) => {
  try {
    return new Date(ts * 1000).toLocaleString([], tzOptions());
  } catch {
    return new Date(ts * 1000).toLocaleString();
  }
};

const tzLabel = () =>
  state.tz === "local"
    ? `${Intl.DateTimeFormat().resolvedOptions().timeZone} (browser)`
    : state.tz;

function initTimezoneSelect() {
  const sel = $("tz");
  const zones =
    typeof Intl.supportedValuesOf === "function"
      ? Intl.supportedValuesOf("timeZone")
      : ["UTC", "America/New_York", "America/Chicago", "America/Denver",
         "America/Los_Angeles", "Europe/London", "Europe/Paris",
         "Asia/Tokyo", "Australia/Sydney"];
  const local = document.createElement("option");
  local.value = "local";
  local.textContent = `Browser local (${Intl.DateTimeFormat().resolvedOptions().timeZone})`;
  sel.appendChild(local);
  if (!zones.includes("UTC")) zones.unshift("UTC");
  for (const z of zones) {
    const opt = document.createElement("option");
    opt.value = z;
    opt.textContent = z;
    sel.appendChild(opt);
  }
  if (![...sel.options].some((o) => o.value === state.tz)) state.tz = "local";
  sel.value = state.tz;
}

const fmtDuration = (secs) => {
  if (secs >= 86400) return (secs / 86400).toFixed(1) + " days";
  if (secs >= 3600) return (secs / 3600).toFixed(1) + " h";
  if (secs >= 60) return Math.round(secs / 60) + " min";
  return Math.round(secs) + " s";
};

// Charts can only plot collected samples; when they cover less than the
// selected window (server recently started, or downtime gaps), say so.
function updateCoverage(points) {
  const el = $("coverage");
  if (!points.length) {
    el.textContent = "— no samples collected yet";
    return;
  }
  const span = points[points.length - 1].ts - points[0].ts;
  if (span < state.window * 0.9) {
    const since = fmtTime(points[0].ts);
    el.textContent =
      `— only ${fmtDuration(span)} of data so far (collecting since ${since})`;
  } else {
    el.textContent = "";
  }
}

const qs = () => `device=${state.device}&window=${state.window}`;

const reportQS = () =>
  qs() + (state.tunnel ? `&tunnel=${encodeURIComponent(state.tunnel)}` : "");

async function getJSON(url, opts) {
  const resp = await fetch(url, opts);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || `${url}: HTTP ${resp.status}`);
  return data;
}

/* ---------- devices ---------- */

async function loadDevices() {
  state.devices = await getJSON("/api/devices");
  const sel = $("device");
  const prev = state.device;
  sel.innerHTML = "";
  for (const d of state.devices) {
    const opt = document.createElement("option");
    opt.value = d.id;
    opt.textContent = d.name;
    sel.appendChild(opt);
  }
  if (!state.devices.some((d) => d.id === prev)) {
    state.device = state.devices.length ? state.devices[0].id : null;
    state.selected = null;
  }
  if (state.device != null) sel.value = state.device;
  renderDeviceTable();
  updateHeader();
}

function updateHeader() {
  const d = state.devices.find((x) => x.id === state.device);
  $("source").textContent = !d
    ? "No FortiGates configured — use Manage FortiGates to add one"
    : d.demo
      ? "Demo mode — simulated tunnels (add a real FortiGate under Manage FortiGates)"
      : `Polling ${d.host}:${d.port} via SNMP ${d.version}`;
  const err = $("poll-error");
  err.classList.toggle("hidden", !d?.error);
  err.textContent = d?.error ? ` Poll error: ${d.error}` : "";
  const tz = state.tz === "local"
    ? Intl.DateTimeFormat().resolvedOptions().timeZone
    : state.tz;
  $("csv").href = `/api/report.csv?${reportQS()}&tz=${encodeURIComponent(tz)}`;
}

function populateTunnelSelect(tunnels) {
  const sel = $("tunnel");
  const names = tunnels.map((t) => t.name);
  const want = ["", ...names];
  const have = [...sel.options].map((o) => o.value);
  if (JSON.stringify(want) !== JSON.stringify(have)) {
    sel.innerHTML = "";
    const all = document.createElement("option");
    all.value = "";
    all.textContent = "All tunnels";
    sel.appendChild(all);
    for (const n of names) {
      const opt = document.createElement("option");
      opt.value = n;
      opt.textContent = n;
      sel.appendChild(opt);
    }
  }
  if (state.tunnel && !names.includes(state.tunnel)) state.tunnel = "";
  sel.value = state.tunnel;
}

function renderDeviceTable() {
  const tbody = document.querySelector("#devices tbody");
  tbody.innerHTML = "";
  for (const d of state.devices) {
    const tr = document.createElement("tr");
    const status = d.error
      ? `<span class="badge down" title="${d.error}">ERROR</span>`
      : `<span class="badge up">OK</span>`;
    const actions = d.demo
      ? '<span class="muted">built-in</span>'
      : `<button class="btn small secondary" data-act="test" data-id="${d.id}">Test</button>
         <button class="btn small secondary" data-act="edit" data-id="${d.id}">Edit</button>
         <button class="btn small danger" data-act="delete" data-id="${d.id}">Delete</button>`;
    const snmp = d.demo
      ? "—"
      : d.version === "3"
        ? `v3 (${d.sec_name ?? "?"}, ${d.auth_protocol}/${d.priv_protocol})`
        : "v2c";
    tr.innerHTML = `
      <td>${d.name}</td>
      <td>${d.host}</td>
      <td>${d.port ?? "—"}</td>
      <td>${snmp}</td>
      <td>${status}</td>
      <td class="actions">${actions}</td>`;
    tbody.appendChild(tr);
  }
}

function formMessage(text, ok) {
  const el = $("form-msg");
  el.textContent = text;
  el.className = ok ? "ok" : "error-text";
}

const SECRET_INPUTS = ["f-community", "f-auth-key", "f-priv-key"];

function syncVersionFields() {
  const v3 = $("f-version").value === "3";
  $("v3-fields").classList.toggle("hidden", !v3);
  $("v2c-fields").classList.toggle("hidden", v3);
}

function setSecretPlaceholders(editing) {
  const text = editing ? "leave blank to keep stored value" : "";
  for (const id of SECRET_INPUTS) $(id).placeholder = text;
  if (!editing) $("f-community").placeholder = "read-only community string";
}

function resetForm() {
  $("device-form").reset();
  $("f-id").value = "";
  $("f-port").value = 161;
  $("f-version").value = "2c";
  syncVersionFields();
  setSecretPlaceholders(false);
  $("form-title").textContent = "Add a FortiGate";
  $("f-save").textContent = "Add FortiGate";
  $("f-cancel").classList.add("hidden");
  formMessage("", true);
}

function fillForm(d) {
  $("f-id").value = d.id;
  $("f-name").value = d.name;
  $("f-host").value = d.host;
  $("f-port").value = d.port ?? 161;
  $("f-version").value = d.version ?? "2c";
  $("f-sec-name").value = d.sec_name ?? "";
  $("f-auth-protocol").value = d.auth_protocol ?? "sha";
  $("f-priv-protocol").value = d.priv_protocol ?? "aes";
  for (const id of SECRET_INPUTS) $(id).value = "";
  syncVersionFields();
  setSecretPlaceholders(true);
  $("form-title").textContent = `Edit ${d.name}`;
  $("f-save").textContent = "Save changes";
  $("f-cancel").classList.remove("hidden");
  formMessage("", true);
}

function formBody() {
  return {
    id: $("f-id").value || undefined,
    name: $("f-name").value.trim(),
    host: $("f-host").value.trim(),
    port: parseInt($("f-port").value, 10) || 161,
    version: $("f-version").value,
    community: $("f-community").value.trim(),
    sec_name: $("f-sec-name").value.trim(),
    auth_protocol: $("f-auth-protocol").value,
    auth_key: $("f-auth-key").value.trim(),
    priv_protocol: $("f-priv-protocol").value,
    priv_key: $("f-priv-key").value.trim(),
  };
}

async function saveDevice(ev) {
  ev.preventDefault();
  const body = formBody();
  const editing = !!body.id;
  try {
    await getJSON(editing ? `/api/devices/${body.id}` : "/api/devices", {
      method: editing ? "PUT" : "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    resetForm();
    formMessage(editing ? "Saved." : "FortiGate added — polling started.", true);
    await loadDevices();
  } catch (err) {
    formMessage(err.message, false);
  }
}

async function testDevice(body) {
  formMessage("Testing…", true);
  try {
    const res = await getJSON("/api/devices/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    formMessage(
      res.ok ? `Connected — ${res.tunnels} IPsec tunnel(s) found.` : res.error,
      res.ok
    );
  } catch (err) {
    formMessage(err.message, false);
  }
}

async function deviceTableClick(ev) {
  const btn = ev.target.closest("button[data-act]");
  if (!btn) return;
  const d = state.devices.find((x) => x.id === Number(btn.dataset.id));
  if (!d) return;
  if (btn.dataset.act === "edit") fillForm(d);
  // Blank secrets -> the server falls back to the stored ones.
  if (btn.dataset.act === "test")
    testDevice({ ...d, id: d.id, community: "", auth_key: "", priv_key: "" });
  if (btn.dataset.act === "delete") {
    if (!confirm(`Delete "${d.name}" and all of its collected samples?`)) return;
    try {
      await getJSON(`/api/devices/${d.id}`, { method: "DELETE" });
      await loadDevices();
      refreshDashboard();
    } catch (err) {
      formMessage(err.message, false);
    }
  }
}

/* ---------- charts ---------- */

const COLORS = { in: "#1d6fd1", out: "#d92231", inPeak: "#9ec5ef", outPeak: "#f0a9af" };

function lineChart(canvasId, existing, labels, inData, outData) {
  if (existing) {
    existing.data.labels = labels;
    existing.data.datasets[0].data = inData;
    existing.data.datasets[1].data = outData;
    existing.update("none");
    return existing;
  }
  return new Chart($(canvasId), {
    type: "line",
    data: {
      labels,
      datasets: [
        { label: "Inbound (Mbps)", data: inData, borderColor: COLORS.in,
          backgroundColor: "rgba(29,111,209,0.12)", fill: true,
          pointRadius: 0, tension: 0.25, borderWidth: 2 },
        { label: "Outbound (Mbps)", data: outData, borderColor: COLORS.out,
          backgroundColor: "rgba(217,34,49,0.10)", fill: true,
          pointRadius: 0, tension: 0.25, borderWidth: 2 },
      ],
    },
    options: {
      animation: false,
      maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      scales: {
        y: { beginAtZero: true, title: { display: true, text: "Mbps" } },
        x: { ticks: { maxTicksLimit: 8 } },
      },
    },
  });
}

async function refreshOverviewChart() {
  const data = await getJSON(`/api/overview?${qs()}`);
  updateCoverage(data);
  state.charts.overview = lineChart(
    "overview-chart",
    state.charts.overview,
    data.map((p) => fmtTime(p.ts)),
    data.map((p) => p.in_bps / 1e6),
    data.map((p) => p.out_bps / 1e6)
  );
}

function refreshCompareChart(report) {
  const labels = report.map((r) => r.tunnel);
  const datasets = [
    { label: "Avg In", data: report.map((r) => r.avg_in_bps / 1e6), backgroundColor: COLORS.in },
    { label: "Peak In", data: report.map((r) => r.peak_in_bps / 1e6), backgroundColor: COLORS.inPeak },
    { label: "Avg Out", data: report.map((r) => r.avg_out_bps / 1e6), backgroundColor: COLORS.out },
    { label: "Peak Out", data: report.map((r) => r.peak_out_bps / 1e6), backgroundColor: COLORS.outPeak },
  ];
  if (state.charts.compare) {
    state.charts.compare.data.labels = labels;
    datasets.forEach((ds, i) => (state.charts.compare.data.datasets[i].data = ds.data));
    state.charts.compare.update("none");
    return;
  }
  state.charts.compare = new Chart($("compare-chart"), {
    type: "bar",
    data: { labels, datasets },
    options: {
      animation: false,
      maintainAspectRatio: false,
      scales: {
        y: { beginAtZero: true, title: { display: true, text: "Mbps" } },
        x: { ticks: { maxTicksLimit: 10, autoSkip: false } },
      },
    },
  });
}

async function refreshDetailChart() {
  if (!state.selected) {
    $("detail-title").textContent = "Tunnel detail — select a tunnel above";
    return;
  }
  const history = await getJSON(
    `/api/history?tunnel=${encodeURIComponent(state.selected)}&${qs()}`
  );
  if (singleMode()) updateCoverage(history);
  $("detail-title").textContent =
    `Tunnel detail — ${state.selected} (last ${windowLabel()})`;
  state.charts.detail = lineChart(
    "detail-chart",
    state.charts.detail,
    history.map((p) => fmtTime(p.ts)),
    history.map((p) => p.in_bps / 1e6),
    history.map((p) => p.out_bps / 1e6)
  );
}

/* ---------- report table ---------- */

async function refreshTable() {
  const [allTunnels, report] = await Promise.all([
    getJSON(`/api/tunnels?device=${state.device}`),
    getJSON(`/api/report?${reportQS()}`),
  ]);
  populateTunnelSelect(allTunnels);
  const tunnels = singleMode()
    ? allTunnels.filter((t) => t.name === state.tunnel)
    : allTunnels;
  const byName = Object.fromEntries(report.tunnels.map((r) => [r.tunnel, r]));
  const tbody = document.querySelector("#report tbody");
  tbody.innerHTML = "";

  for (const t of tunnels) {
    const r = byName[t.name] ?? {};
    const tr = document.createElement("tr");
    tr.classList.toggle("selected", t.name === state.selected);
    tr.innerHTML = `
      <td>${t.name}</td>
      <td><span class="badge ${t.status}">${t.status.toUpperCase()}</span></td>
      <td>${fmtBps(t.in_bps)} / ${fmtBps(t.out_bps)}</td>
      <td>${fmtBps(r.avg_in_bps)}</td>
      <td>${fmtBps(r.peak_in_bps)}</td>
      <td>${fmtBps(r.avg_out_bps)}</td>
      <td>${fmtBps(r.peak_out_bps)}</td>
      <td>${fmtBytes(r.total_in_bytes)} / ${fmtBytes(r.total_out_bytes)}</td>
      <td>${r.availability != null ? (r.availability * 100).toFixed(1) + "%" : "—"}</td>`;
    tr.addEventListener("click", () => {
      state.selected = t.name;
      refreshDetailChart();
      refreshTable();
    });
    tbody.appendChild(tr);
  }
  $("window-label").textContent = `— last ${windowLabel()}`;
  if (!singleMode()) refreshCompareChart(report.tunnels);
}

/* ---------- PDF export ---------- */

function chartImage(chart) {
  // Composite the transparent chart canvas onto white for the PDF.
  const c = document.createElement("canvas");
  c.width = chart.canvas.width;
  c.height = chart.canvas.height;
  const ctx = c.getContext("2d");
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, c.width, c.height);
  ctx.drawImage(chart.canvas, 0, 0);
  return { data: c.toDataURL("image/png"), ratio: c.height / c.width };
}

async function exportPDF() {
  const btn = $("pdf");
  btn.disabled = true;
  btn.textContent = "Generating…";
  try {
    if (!window.jspdf?.jsPDF) {
      throw new Error("PDF library failed to load (vendor/jspdf.umd.min.js)");
    }
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ unit: "mm", format: "a4" });
    const pageW = doc.internal.pageSize.getWidth();
    const pageH = doc.internal.pageSize.getHeight();
    const margin = 14;
    const usable = pageW - margin * 2;

    const report = await getJSON(`/api/report?${reportQS()}`);
    const device = state.devices.find((d) => d.id === state.device);
    const scope = singleMode() ? `Tunnel: ${state.tunnel}` : "All tunnels";

    doc.setFontSize(16);
    doc.text("IPsec Tunnel Bandwidth Report", margin, 18);
    doc.setFontSize(10);
    doc.setTextColor(90);
    doc.text(
      [
        `FortiGate: ${device?.name ?? "?"} (${device?.host ?? "?"})`,
        scope,
        `Window: last ${windowLabel()}    Generated: ${fmtDateTime(Date.now() / 1000)}`,
        `Times shown in ${tzLabel()}`,
      ],
      margin, 25
    );
    doc.setTextColor(0);

    doc.autoTable({
      startY: 44,
      margin: { left: margin, right: margin },
      styles: { fontSize: 8, cellPadding: 1.8 },
      headStyles: { fillColor: [32, 48, 63] },
      head: [["Tunnel", "Avg In", "Peak In", "Avg Out", "Peak Out",
              "Total In", "Total Out", "Avail."]],
      body: report.tunnels.map((r) => [
        r.tunnel,
        fmtBps(r.avg_in_bps), fmtBps(r.peak_in_bps),
        fmtBps(r.avg_out_bps), fmtBps(r.peak_out_bps),
        fmtBytes(r.total_in_bytes), fmtBytes(r.total_out_bytes),
        (r.availability * 100).toFixed(1) + "%",
      ]),
    });

    let y = doc.lastAutoTable.finalY + 10;
    const addChart = (chart, heading) => {
      if (!chart) return;
      const img = chartImage(chart);
      const h = usable * img.ratio;
      if (y + h + 8 > pageH - margin) {
        doc.addPage();
        y = margin;
      }
      doc.setFontSize(11);
      doc.text(heading, margin, y);
      y += 3;
      doc.addImage(img.data, "PNG", margin, y, usable, h);
      y += h + 10;
    };

    if (singleMode()) {
      addChart(state.charts.detail, `Bandwidth — ${state.tunnel}`);
    } else {
      addChart(state.charts.overview, "Total bandwidth — all tunnels");
      addChart(state.charts.compare, "Tunnel comparison — avg & peak");
      if (state.selected) {
        addChart(state.charts.detail, `Tunnel detail — ${state.selected}`);
      }
    }

    const scopeName = singleMode() ? `${device?.name}-${state.tunnel}` : device?.name;
    const safe = String(scopeName).replace(/[^A-Za-z0-9_-]+/g, "-");
    doc.save(`${safe}-tunnel-report.pdf`);
  } catch (err) {
    console.error(err);
    alert(`PDF export failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Export PDF";
  }
}

/* ---------- refresh / navigation ---------- */

async function refreshDashboard() {
  if (state.device == null) return;
  const single = singleMode();
  $("chart-grid").classList.toggle("hidden", single);
  $("table-hint").classList.toggle("hidden", single);
  if (single) state.selected = state.tunnel;
  const jobs = [refreshTable(), refreshDetailChart()];
  if (!single) jobs.push(refreshOverviewChart());
  await Promise.all(jobs);
}

async function refreshAll() {
  try {
    await loadDevices();
    await refreshDashboard();
  } catch (err) {
    console.error(err);
  }
}

function destroyCharts() {
  for (const key of Object.keys(state.charts)) {
    state.charts[key]?.destroy();
    state.charts[key] = null;
  }
}

$("device").addEventListener("change", (e) => {
  state.device = Number(e.target.value);
  state.tunnel = "";
  state.selected = null;
  destroyCharts();
  updateHeader();
  refreshDashboard();
});

$("tunnel").addEventListener("change", (e) => {
  state.tunnel = e.target.value;
  state.selected = state.tunnel || null;
  destroyCharts();
  updateHeader();
  refreshDashboard();
});

$("pdf").addEventListener("click", exportPDF);

$("window").addEventListener("change", (e) => {
  state.window = parseInt(e.target.value, 10);
  updateHeader();
  refreshDashboard();
});

$("tz").addEventListener("change", (e) => {
  state.tz = e.target.value;
  localStorage.setItem("tz", state.tz);
  updateHeader();
  refreshDashboard();
});

$("nav-toggle").addEventListener("click", () => {
  const settings = $("view-settings").classList.toggle("hidden");
  $("view-dashboard").classList.toggle("hidden", !settings);
  $("nav-toggle").textContent = settings ? "Manage FortiGates" : "Back to dashboard";
  if (!settings) resetForm();
});

$("device-form").addEventListener("submit", saveDevice);
$("f-cancel").addEventListener("click", resetForm);
$("f-test").addEventListener("click", () => testDevice(formBody()));
$("f-version").addEventListener("change", syncVersionFields);
document.querySelector("#devices tbody").addEventListener("click", deviceTableClick);

syncVersionFields();
initTimezoneSelect();
refreshAll();
setInterval(refreshAll, 10000);
