import init, {
  demo_psg_bytes,
  inspect_edf,
  deidentify_edf,
  waveform_epoch,
} from "./pkg/edfshield_wasm.js";

let rawBytes = null;
let rawFilename = "demo_psg.edf";
let deidResult = null;
let epochStart = 0;
let totalDuration = 60;

const $ = (id) => document.getElementById(id);

async function boot() {
  await init();

  const dropzone = $("dropzone");
  const fileInput = $("file-input");

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", async (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    const file = e.dataTransfer.files[0];
    if (file) await loadFile(file);
  });
  fileInput.addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (file) await loadFile(file);
  });

  $("btn-demo").addEventListener("click", () => {
    rawBytes = demo_psg_bytes();
    rawFilename = "demo_psg.edf";
    deidResult = null;
    epochStart = 0;
    runInspect();
  });

  $("btn-deid").addEventListener("click", runDeid);
  $("btn-dl-edf").addEventListener("click", () => {
    if (!deidResult) return;
    downloadBlob(
      new Blob([deidResult.edf_bytes], { type: "application/octet-stream" }),
      `${$("subject-code").value.trim() || "clean"}.edf`
    );
  });
  $("btn-dl-csv").addEventListener("click", () => {
    if (!deidResult) return;
    downloadBlob(new Blob([deidResult.audit_csv], { type: "text/csv" }), "irb_mapping.csv");
  });
  $("btn-dl-json").addEventListener("click", () => {
    if (!deidResult) return;
    downloadBlob(
      new Blob([deidResult.report_json], { type: "application/json" }),
      "audit.json"
    );
  });

  $("btn-prev").addEventListener("click", () => {
    epochStart = Math.max(0, epochStart - 30);
    renderWaveform();
  });
  $("btn-next").addEventListener("click", () => {
    epochStart = Math.min(Math.max(0, totalDuration - 30), epochStart + 30);
    renderWaveform();
  });
}

async function loadFile(file) {
  rawFilename = file.name;
  rawBytes = new Uint8Array(await file.arrayBuffer());
  deidResult = null;
  epochStart = 0;
  runInspect();
}

function runInspect() {
  if (!rawBytes) return;
  const extra = $("extra-terms").value || "";
  const report = JSON.parse(inspect_edf(rawBytes, extra));
  totalDuration = report.qc.duration_seconds || 60;

  $("header-diff").textContent = [
    `File        : ${rawFilename} (${report.total_bytes.toLocaleString()} bytes)`,
    `SHA-256     : ${report.input_sha256.slice(0, 16)}...`,
    `Patient ID  : ${report.header.patient_id}`,
    `Recording ID: ${report.header.recording_id}`,
    `Start Date  : ${report.header.start_date} ${report.header.start_time}`,
    `TAL PII Hits: ${report.tal_findings_total} ${JSON.stringify(report.tal_findings_by_category)}`,
  ].join("\n");

  renderQcTable(report.qc);
  $("btn-deid").disabled = false;
  $("btn-dl-edf").disabled = true;
  $("btn-dl-csv").disabled = true;
  $("btn-dl-json").disabled = true;
  renderWaveform();
}

function runDeid() {
  if (!rawBytes) return;
  const shiftRaw = $("date-shift").value.trim();
  const cfg = {
    subject_code: $("subject-code").value.trim() || "SUBJ-001",
    extra_terms: ($("extra-terms").value || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    date_shift_days: shiftRaw ? Number.parseInt(shiftRaw, 10) : null,
    keep_start_time: false,
  };
  deidResult = deidentify_edf(rawBytes, rawFilename, JSON.stringify(cfg));
  const rep = JSON.parse(deidResult.report_json);

  $("header-diff").textContent = [
    `[BEFORE] Patient   : ${rep.original_header.patient_id}`,
    `[AFTER ] Patient   : ${rep.scrubbed_header.patient_id}`,
    `[BEFORE] Recording : ${rep.original_header.recording_id}`,
    `[AFTER ] Recording : ${rep.scrubbed_header.recording_id}`,
    `[BEFORE] StartDate : ${rep.original_header.start_date} ${rep.original_header.start_time}`,
    `[AFTER ] StartDate : ${rep.scrubbed_header.start_date} ${rep.scrubbed_header.start_time}`,
    `TAL Redactions     : ${rep.tal_findings_total} (${rep.tal_records_modified} records, ${rep.tal_fallback_count} fallbacks)`,
    `Byte Invariance    : ${rep.input_bytes} == ${rep.output_bytes} bytes`,
  ].join("\n");

  $("btn-dl-edf").disabled = false;
  $("btn-dl-csv").disabled = false;
  $("btn-dl-json").disabled = false;
}

function renderQcTable(qc) {
  const fmtPct = (v) => (v == null ? "N/A" : `${(v * 100).toFixed(1)}%`);
  const rows = qc.channels
    .map(
      (c) => `<tr>
        <td>${c.label}</td>
        <td>${c.sample_rate_hz.toFixed(1)} Hz</td>
        <td>${(c.flatline_ratio * 100).toFixed(2)}%</td>
        <td>${(c.clipping_ratio * 100).toFixed(2)}%</td>
        <td>${fmtPct(c.mains_50hz_ratio)} / ${fmtPct(c.mains_60hz_ratio)}</td>
        <td><span class="badge ${c.status}">${c.status}</span></td>
      </tr>`
    )
    .join("");
  $("qc-table").innerHTML = `
    <p>Overall: <span class="badge ${qc.overall_status}">${qc.overall_status}</span> (${qc.duration_seconds.toFixed(1)}s)</p>
    <table>
      <thead><tr><th>Channel</th><th>Rate</th><th>Flatline</th><th>Clipping</th><th>50/60Hz</th><th>QC</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
}

function renderWaveform() {
  if (!rawBytes) return;
  const canvas = $("wave-canvas");
  const ctx = canvas.getContext("2d");
  const epoch = JSON.parse(waveform_epoch(rawBytes, epochStart, 30, 550));

  $("epoch-label").textContent = `${epoch.start_sec.toFixed(0)}s – ${(epoch.start_sec + epoch.duration_sec).toFixed(0)}s`;
  $("btn-prev").disabled = epochStart <= 0;
  $("btn-next").disabled = epochStart + 30 >= totalDuration;

  ctx.clearRect(0, 0, canvas.width, canvas.height);
  const n = epoch.channels.length;
  if (n === 0) return;
  const laneH = canvas.height / n;
  const colors = ["#38bdf8", "#a78bfa", "#f43f5e", "#34d399", "#fbbf24"];

  epoch.channels.forEach((ch, idx) => {
    const top = idx * laneH;
    const mid = top + laneH * 0.5;
    const env = ch.envelope_min_max;
    let minV = Infinity;
    let maxV = -Infinity;
    for (let i = 0; i < env.length; i++) {
      if (env[i] < minV) minV = env[i];
      if (env[i] > maxV) maxV = env[i];
    }
    const span = Math.max(maxV - minV, 1e-6);

    ctx.strokeStyle = "#1e293b";
    ctx.beginPath();
    ctx.moveTo(0, top);
    ctx.lineTo(canvas.width, top);
    ctx.stroke();

    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px monospace";
    ctx.fillText(`${ch.label} (${ch.physical_dimension})`, 10, top + 16);

    ctx.strokeStyle = colors[idx % colors.length];
    ctx.lineWidth = 1.25;
    ctx.beginPath();
    const bins = env.length / 2;
    const xOffset = 140;
    const plotW = canvas.width - xOffset - 12;
    for (let b = 0; b < bins; b++) {
      const x = xOffset + (b / Math.max(bins - 1, 1)) * plotW;
      const lo = env[b * 2];
      const hi = env[b * 2 + 1];
      const yLo = mid - ((lo - (minV + maxV) / 2) / span) * (laneH * 0.72);
      const yHi = mid - ((hi - (minV + maxV) / 2) / span) * (laneH * 0.72);
      ctx.moveTo(x, yLo);
      ctx.lineTo(x, yHi);
    }
    ctx.stroke();
  });
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

boot().catch((err) => {
  $("header-diff").textContent = `WASM 尚未建置或載入失敗：${err}\n請先執行 ./scripts/build-web.sh`;
});
