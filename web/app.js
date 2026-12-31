import init, {
  demo_psg_bytes,
  inspect_edf,
  deidentify_edf,
  waveform_epoch,
} from "./pkg/edfshield_wasm.js";

const CHANNEL_COLORS = ["#38bdf8", "#a78bfa", "#f43f5e", "#34d399", "#fbbf24", "#fb7185"];

let fileQueue = [];
let activeIdx = -1;
let epochStart = 0;
let epochDuration = 30;
let hiddenChannels = new Set();

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function getActiveItem() {
  return activeIdx >= 0 && activeIdx < fileQueue.length ? fileQueue[activeIdx] : null;
}

function deriveBatchSubjectCode(baseInput, index, total) {
  const trimmed = (baseInput || "").trim() || "SUBJ-001";
  if (total <= 1) return trimmed;
  const prefix = trimmed.replace(/[-_\d]+$/, "") || "SUBJ";
  return `${prefix}-${String(index + 1).padStart(3, "0")}`;
}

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
    if (e.dataTransfer.files.length > 0) {
      await loadFiles(Array.from(e.dataTransfer.files));
    }
  });
  fileInput.addEventListener("change", async (e) => {
    if (e.target.files.length > 0) {
      await loadFiles(Array.from(e.target.files));
    }
  });

  $("btn-demo").addEventListener("click", () => {
    const bytes = demo_psg_bytes();
    loadRawEntries([{ name: "demo_psg.edf", bytes }]);
  });

  $("btn-deid").addEventListener("click", () => {
    const item = getActiveItem();
    if (!item) return;
    deidentifyItem(activeIdx);
    renderAll();
  });

  $("btn-deid-all").addEventListener("click", () => {
    for (let i = 0; i < fileQueue.length; i++) {
      deidentifyItem(i);
    }
    renderAll();
  });

  $("btn-dl-edf").addEventListener("click", () => {
    const item = getActiveItem();
    if (!item || !item.deidOutput) return;
    downloadItemEdf(item);
  });

  $("btn-dl-csv").addEventListener("click", () => {
    const item = getActiveItem();
    if (!item || !item.deidOutput) return;
    downloadBlob(new Blob([item.deidOutput.audit_csv], { type: "text/csv" }), "irb_mapping.csv");
  });

  $("btn-dl-batch-csv").addEventListener("click", () => {
    const processed = fileQueue.filter((it) => it.deidOutput);
    if (processed.length === 0) return;
    const merged = mergeAuditCsvs(processed.map((it) => it.deidOutput.audit_csv));
    downloadBlob(new Blob([merged], { type: "text/csv" }), "batch_irb_mapping.csv");
  });

  $("btn-dl-json").addEventListener("click", () => {
    const item = getActiveItem();
    if (!item || !item.deidOutput) return;
    downloadBlob(
      new Blob([item.deidOutput.report_json], { type: "application/json" }),
      `${item.subjectCode}_audit.json`
    );
  });

  $("epoch-duration").addEventListener("change", (e) => {
    epochDuration = Number.parseInt(e.target.value, 10) || 30;
    renderWaveform();
  });

  $("chk-tal-overlay").addEventListener("change", () => {
    renderWaveform();
  });

  $("btn-prev").addEventListener("click", () => {
    epochStart = Math.max(0, epochStart - epochDuration);
    renderWaveform();
  });
  $("btn-next").addEventListener("click", () => {
    const item = getActiveItem();
    const totalDur = item?.inspectReport?.qc?.duration_seconds || 60;
    epochStart = Math.min(Math.max(0, totalDur - epochDuration), epochStart + epochDuration);
    renderWaveform();
  });
}

async function loadFiles(files) {
  const entries = [];
  for (const file of files) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    entries.push({ name: file.name, bytes });
  }
  loadRawEntries(entries);
}

function loadRawEntries(entries) {
  const extra = $("extra-terms").value || "";
  const baseCode = $("subject-code").value;
  fileQueue = entries.map((entry, idx) => {
    const report = JSON.parse(inspect_edf(entry.bytes, extra));
    return {
      name: entry.name,
      bytes: entry.bytes,
      subjectCode: deriveBatchSubjectCode(baseCode, idx, entries.length),
      inspectReport: report,
      deidOutput: null,
      deidReport: null,
    };
  });
  activeIdx = fileQueue.length > 0 ? 0 : -1;
  epochStart = 0;
  hiddenChannels = new Set();
  renderAll();
}

function deidentifyItem(index) {
  const item = fileQueue[index];
  if (!item) return;

  if (fileQueue.length === 1) {
    item.subjectCode = $("subject-code").value.trim() || "SUBJ-001";
  } else {
    item.subjectCode = deriveBatchSubjectCode($("subject-code").value, index, fileQueue.length);
  }

  const shiftRaw = $("date-shift").value.trim();
  const cfg = {
    subject_code: item.subjectCode,
    extra_terms: ($("extra-terms").value || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    date_shift_days: shiftRaw ? Number.parseInt(shiftRaw, 10) : null,
    keep_start_time: false,
  };

  item.deidOutput = deidentify_edf(item.bytes, item.name, JSON.stringify(cfg));
  item.deidReport = JSON.parse(item.deidOutput.report_json);
}

function renderAll() {
  const item = getActiveItem();
  renderBatchQueue();

  if (!item) {
    $("header-diff").textContent = "尚未載入檔案";
    $("qc-table").textContent = "尚未載入檔案";
    $("tal-table").textContent = "尚未載入檔案";
    $("tal-count").textContent = "0";
    $("btn-deid").disabled = true;
    $("btn-dl-edf").disabled = true;
    $("btn-dl-csv").disabled = true;
    $("btn-dl-json").disabled = true;
    return;
  }

  const report = item.inspectReport;
  if (item.deidReport) {
    const rep = item.deidReport;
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
  } else {
    $("header-diff").textContent = [
      `File        : ${item.name} (${report.total_bytes.toLocaleString()} bytes)`,
      `SHA-256     : ${report.input_sha256.slice(0, 16)}...`,
      `Patient ID  : ${report.header.patient_id}`,
      `Recording ID: ${report.header.recording_id}`,
      `Start Date  : ${report.header.start_date} ${report.header.start_time}`,
      `TAL PII Hits: ${report.tal_findings_total} ${JSON.stringify(report.tal_findings_by_category)}`,
    ].join("\n");
  }

  $("btn-deid").disabled = false;
  $("btn-dl-edf").disabled = !item.deidOutput;
  $("btn-dl-csv").disabled = !item.deidOutput;
  $("btn-dl-json").disabled = !item.deidOutput;

  renderQcTable(report.qc);
  renderTalFindings(report.tal_findings || [], report.header.record_duration || 1.0);
  renderChannelToggles(report.qc.channels || []);
  renderWaveform();
}

function renderBatchQueue() {
  const section = $("batch-section");
  if (fileQueue.length === 0) {
    section.classList.add("hidden");
    return;
  }
  section.classList.remove("hidden");
  $("batch-count").textContent = String(fileQueue.length);
  $("btn-deid-all").disabled = fileQueue.length === 0;
  $("btn-dl-batch-csv").disabled = !fileQueue.some((it) => it.deidOutput);

  const rows = fileQueue
    .map((it, idx) => {
      const qcStatus = it.inspectReport.qc.overall_status;
      const done = Boolean(it.deidOutput);
      const cls = idx === activeIdx ? "clickable active-row" : "clickable";
      return `<tr class="${cls}" data-idx="${idx}">
        <td>${escapeHtml(it.name)}</td>
        <td><code>${escapeHtml(it.subjectCode)}</code></td>
        <td>${it.inspectReport.tal_findings_total}</td>
        <td><span class="badge ${qcStatus}">${qcStatus}</span></td>
        <td>${done ? '<span class="badge PASS">已完成</span>' : "待處理"}</td>
        <td>${
          done
            ? `<button class="btn small" data-dl-idx="${idx}">下載</button>`
            : ""
        }</td>
      </tr>`;
    })
    .join("");

  $("batch-table").innerHTML = `
    <table>
      <thead><tr><th>檔案名稱</th><th>受試者代號</th><th>TAL 個資數</th><th>QC</th><th>狀態</th><th>操作</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;

  $("batch-table").querySelectorAll("tr[data-idx]").forEach((tr) => {
    tr.addEventListener("click", (e) => {
      if (e.target.closest("button[data-dl-idx]")) return;
      activeIdx = Number.parseInt(tr.dataset.idx, 10);
      epochStart = 0;
      hiddenChannels = new Set();
      renderAll();
    });
  });

  $("batch-table").querySelectorAll("button[data-dl-idx]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const idx = Number.parseInt(btn.dataset.dlIdx, 10);
      const target = fileQueue[idx];
      if (target && target.deidOutput) downloadItemEdf(target);
    });
  });
}

function renderQcTable(qc) {
  const fmtPct = (v) => (v == null ? "N/A" : `${(v * 100).toFixed(1)}%`);
  const rows = qc.channels
    .map(
      (c) => `<tr>
        <td>${escapeHtml(c.label)}</td>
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

function renderTalFindings(findings, recordDuration) {
  $("tal-count").textContent = String(findings.length);
  if (findings.length === 0) {
    $("tal-table").innerHTML = "<p class=\"hint\">未偵測到 TAL 軌道個資。</p>";
    return;
  }
  const rows = findings
    .map((f) => {
      const onsetSec = parseOnsetSec(f.onset, f.record_index, recordDuration);
      return `<tr>
        <td>#${f.record_index}</td>
        <td>${onsetSec.toFixed(1)}s</td>
        <td><span class="badge PII">${escapeHtml(f.category)}</span></td>
        <td>${f.used_equal_byte_fallback ? "等長 * 遮蔽" : "可讀標籤遮蔽"}</td>
        <td><button class="btn small" data-jump-sec="${onsetSec}">定位波形</button></td>
      </tr>`;
    })
    .join("");
  $("tal-table").innerHTML = `
    <table>
      <thead><tr><th>Record</th><th>時間點</th><th>個資類別</th><th>遮蔽模式</th><th>操作</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;

  $("tal-table").querySelectorAll("button[data-jump-sec]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sec = Number.parseFloat(btn.dataset.jumpSec) || 0;
      const item = getActiveItem();
      const totalDur = item?.inspectReport?.qc?.duration_seconds || 60;
      epochStart = Math.max(0, Math.min(Math.max(0, totalDur - epochDuration), Math.floor(sec / epochDuration) * epochDuration));
      renderWaveform();
    });
  });
}

function renderChannelToggles(channels) {
  const container = $("channel-toggles");
  container.innerHTML = channels
    .map((ch, idx) => {
      const off = hiddenChannels.has(ch.label);
      const color = CHANNEL_COLORS[idx % CHANNEL_COLORS.length];
      return `<button type="button" class="ch-pill ${off ? "off" : ""}" data-ch="${escapeHtml(ch.label)}">
        <span class="ch-dot" style="background:${color}"></span>
        ${escapeHtml(ch.label)}
      </button>`;
    })
    .join("");

  container.querySelectorAll("button[data-ch]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const label = btn.dataset.ch;
      if (hiddenChannels.has(label)) {
        hiddenChannels.delete(label);
      } else {
        hiddenChannels.add(label);
      }
      renderChannelToggles(channels);
      renderWaveform();
    });
  });
}

function renderWaveform() {
  const item = getActiveItem();
  if (!item) return;

  const totalDur = item.inspectReport.qc.duration_seconds || 60;
  const canvas = $("wave-canvas");
  const ctx = canvas.getContext("2d");
  const epoch = JSON.parse(waveform_epoch(item.bytes, epochStart, epochDuration, 550));

  $("epoch-label").textContent = `${epoch.start_sec.toFixed(0)}s – ${(epoch.start_sec + epoch.duration_sec).toFixed(0)}s`;
  $("btn-prev").disabled = epochStart <= 0;
  $("btn-next").disabled = epochStart + epochDuration >= totalDur;

  ctx.clearRect(0, 0, canvas.width, canvas.height);

  const visibleChannels = epoch.channels
    .map((ch, origIdx) => ({ ch, origIdx }))
    .filter(({ ch }) => !hiddenChannels.has(ch.label));

  const n = visibleChannels.length;
  if (n === 0) {
    ctx.fillStyle = "#94a3b8";
    ctx.font = "14px sans-serif";
    ctx.fillText("請至少開啟一個頻道以預覽波形", 24, 40);
    return;
  }

  const laneH = canvas.height / n;
  const xOffset = 140;
  const plotW = canvas.width - xOffset - 12;

  visibleChannels.forEach(({ ch, origIdx }, idx) => {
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

    ctx.strokeStyle = CHANNEL_COLORS[origIdx % CHANNEL_COLORS.length];
    ctx.lineWidth = 1.25;
    ctx.beginPath();
    const bins = env.length / 2;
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

  // Overlay TAL PII event markers within the visible epoch window
  if ($("chk-tal-overlay").checked) {
    const findings = item.inspectReport.tal_findings || [];
    const recDur = item.inspectReport.header.record_duration || 1.0;
    const seenSec = new Set();
    ctx.save();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = "rgba(251, 191, 36, 0.75)";
    ctx.fillStyle = "#fbbf24";
    ctx.font = "11px monospace";

    for (const f of findings) {
      const sec = parseOnsetSec(f.onset, f.record_index, recDur);
      if (sec < epoch.start_sec || sec > epoch.start_sec + epoch.duration_sec) continue;
      const key = sec.toFixed(2);
      if (seenSec.has(key)) continue;
      seenSec.add(key);

      const ratio = (sec - epoch.start_sec) / Math.max(epoch.duration_sec, 1e-6);
      const x = xOffset + ratio * plotW;
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, canvas.height);
      ctx.stroke();
      ctx.fillText(`TAL ${sec.toFixed(0)}s`, Math.min(x + 4, canvas.width - 70), 14);
    }
    ctx.restore();
  }
}

function parseOnsetSec(onset, recordIndex, recordDuration) {
  const cleaned = String(onset || "").split("\x15")[0];
  const parsed = Number.parseFloat(cleaned);
  return Number.isFinite(parsed) ? parsed : recordIndex * recordDuration;
}

function mergeAuditCsvs(csvList) {
  const header = csvList[0].split("\n")[0];
  const bodyRows = [];
  for (const csv of csvList) {
    const lines = csv.split("\n").slice(1).filter((l) => l.trim().length > 0);
    bodyRows.push(...lines);
  }
  return [header, ...bodyRows].join("\n") + "\n";
}

function downloadItemEdf(item) {
  const ext = item.name.toLowerCase().endsWith(".bdf") ? "bdf" : "edf";
  downloadBlob(
    new Blob([item.deidOutput.edf_bytes], { type: "application/octet-stream" }),
    `${item.subjectCode || "clean"}.${ext}`
  );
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
