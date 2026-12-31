import { createZipBlob } from "./zip.js";

const CHANNEL_COLORS = ["#38bdf8", "#a78bfa", "#f43f5e", "#34d399", "#fbbf24", "#fb7185"];
const DEFAULT_QC_THRESHOLDS = {
  flatline_warn: 0.03,
  flatline_fail: 0.15,
  clipping_warn: 0.01,
  clipping_fail: 0.05,
  mains_noise_warn: 0.15,
  mains_noise_fail: 0.35,
};

let fileQueue = [];
let activeIdx = -1;
let epochStart = 0;
let epochDuration = 30;
let hiddenChannels = new Set();
let customPiiRules = { extra_terms: [], custom_regexes: [], sourceName: null };
let isBusy = false;
let waveformReqSeq = 0;

const $ = (id) => document.getElementById(id);

class WasmWorkerClient {
  constructor() {
    this.worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
    this.nextId = 1;
    this.pending = new Map();
    this.worker.addEventListener("message", (event) => {
      const { id, ok, result, error } = event.data || {};
      const entry = this.pending.get(id);
      if (!entry) return;
      this.pending.delete(id);
      if (ok) {
        entry.resolve(result);
      } else {
        entry.reject(new Error(error || "Worker error"));
      }
    });
    this.worker.addEventListener("error", (err) => {
      const msg = err.message || "Web Worker 載入失敗";
      for (const [, entry] of this.pending) {
        entry.reject(new Error(msg));
      }
      this.pending.clear();
    });
  }

  call(cmd, payload = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.worker.postMessage({ id, cmd, payload });
    });
  }
}

let wasmClient = null;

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

function parsePctInput(id, fallbackRatio) {
  const raw = Number.parseFloat($(id).value);
  if (!Number.isFinite(raw)) return fallbackRatio;
  return Math.min(1, Math.max(0, raw / 100));
}

function getQcThresholds() {
  return {
    flatline_warn: parsePctInput("qc-flatline-warn", DEFAULT_QC_THRESHOLDS.flatline_warn),
    flatline_fail: parsePctInput("qc-flatline-fail", DEFAULT_QC_THRESHOLDS.flatline_fail),
    clipping_warn: parsePctInput("qc-clipping-warn", DEFAULT_QC_THRESHOLDS.clipping_warn),
    clipping_fail: parsePctInput("qc-clipping-fail", DEFAULT_QC_THRESHOLDS.clipping_fail),
    mains_noise_warn: parsePctInput("qc-mains-warn", DEFAULT_QC_THRESHOLDS.mains_noise_warn),
    mains_noise_fail: parsePctInput("qc-mains-fail", DEFAULT_QC_THRESHOLDS.mains_noise_fail),
  };
}

function getMergedExtraTerms() {
  const inputTerms = ($("extra-terms").value || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return Array.from(new Set([...inputTerms, ...(customPiiRules.extra_terms || [])]));
}

function getInspectOptionsJson() {
  return JSON.stringify({
    extra_terms: getMergedExtraTerms(),
    custom_regexes: customPiiRules.custom_regexes || [],
    qc_thresholds: getQcThresholds(),
  });
}

function setProgress(text, pct) {
  const bar = $("progress-bar");
  if (!text) {
    bar.classList.add("hidden");
    return;
  }
  bar.classList.remove("hidden");
  $("progress-text").textContent = text;
  const clamped = Math.max(0, Math.min(100, Math.round(pct)));
  $("progress-pct").textContent = `${clamped}%`;
  $("progress-fill").style.width = `${clamped}%`;
}

async function runBusyTask(label, fn) {
  if (isBusy) return;
  isBusy = true;
  setProgress(label, 5);
  renderActionStates();
  try {
    await fn();
  } catch (err) {
    $("header-diff").textContent = `處理發生錯誤：${err instanceof Error ? err.message : String(err)}`;
  } finally {
    isBusy = false;
    setProgress(null, 0);
    renderActionStates();
  }
}

async function boot() {
  wasmClient = new WasmWorkerClient();
  await wasmClient.call("init");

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

  $("btn-demo").addEventListener("click", async () => {
    await runBusyTask("正在產生示範 PSG (EDF+)...", async () => {
      const { bytes } = await wasmClient.call("demo_psg");
      await loadRawEntries([{ name: "demo_psg.edf", bytes }]);
    });
  });

  $("btn-demo-bdf").addEventListener("click", async () => {
    await runBusyTask("正在產生示範 BioSemi BDF+...", async () => {
      const { bytes } = await wasmClient.call("demo_bdf");
      $("subject-code").value = "TW-EEG-001";
      $("extra-terms").value = "林美玲";
      await loadRawEntries([{ name: "demo_eeg.bdf", bytes }]);
    });
  });

  $("pii-rules-input").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      customPiiRules = {
        extra_terms: Array.isArray(parsed.extra_terms) ? parsed.extra_terms.map(String) : [],
        custom_regexes: Array.isArray(parsed.custom_regexes) ? parsed.custom_regexes : [],
        sourceName: file.name,
      };
      $("pii-rules-status").textContent = `已載入 ${file.name}（${customPiiRules.extra_terms.length} 關鍵字、${customPiiRules.custom_regexes.length} Regex）`;
      $("btn-clear-rules").disabled = false;
    } catch (err) {
      $("pii-rules-status").textContent = `規則檔解析失敗：${err instanceof Error ? err.message : String(err)}`;
    }
  });

  $("btn-clear-rules").addEventListener("click", () => {
    customPiiRules = { extra_terms: [], custom_regexes: [], sourceName: null };
    $("pii-rules-input").value = "";
    $("pii-rules-status").textContent = "尚未載入自訂規則檔";
    $("btn-clear-rules").disabled = true;
  });

  $("btn-reset-qc").addEventListener("click", () => {
    $("qc-flatline-warn").value = "3";
    $("qc-flatline-fail").value = "15";
    $("qc-clipping-warn").value = "1";
    $("qc-clipping-fail").value = "5";
    $("qc-mains-warn").value = "15";
    $("qc-mains-fail").value = "35";
  });

  $("btn-recheck").addEventListener("click", async () => {
    if (fileQueue.length === 0) return;
    await runBusyTask("正在以新設定重新掃描...", async () => {
      const optionsJson = getInspectOptionsJson();
      for (let i = 0; i < fileQueue.length; i++) {
        setProgress(`正在重新掃描 (${i + 1}/${fileQueue.length})：${fileQueue[i].name}`, ((i + 1) / fileQueue.length) * 100);
        const { report } = await wasmClient.call("inspect", {
          bytes: fileQueue[i].bytes,
          optionsJson,
        });
        fileQueue[i].inspectReport = report;
      }
      await renderAll();
    });
  });

  $("btn-deid").addEventListener("click", async () => {
    const item = getActiveItem();
    if (!item) return;
    await runBusyTask(`正在去識別化：${item.name}`, async () => {
      await deidentifyItem(activeIdx);
      setProgress(`正在自動執行零殘留驗證：${item.name}`, 85);
      await verifyItem(activeIdx);
      await renderAll();
    });
  });

  $("btn-verify").addEventListener("click", async () => {
    const item = getActiveItem();
    if (!item) return;
    await runBusyTask(`正在執行零殘留驗證：${item.name}`, async () => {
      await verifyItem(activeIdx);
      await renderAll();
    });
  });

  $("btn-deid-all").addEventListener("click", async () => {
    if (fileQueue.length === 0) return;
    await runBusyTask("正在批次去識別化...", async () => {
      for (let i = 0; i < fileQueue.length; i++) {
        setProgress(
          `正在批次去識別化 (${i + 1}/${fileQueue.length})：${fileQueue[i].name}`,
          ((i + 0.5) / fileQueue.length) * 100
        );
        await deidentifyItem(i);
        await verifyItem(i);
      }
      await renderAll();
    });
  });

  $("btn-verify-all").addEventListener("click", async () => {
    if (fileQueue.length === 0) return;
    await runBusyTask("正在批次執行零殘留驗證...", async () => {
      for (let i = 0; i < fileQueue.length; i++) {
        setProgress(
          `正在驗證 (${i + 1}/${fileQueue.length})：${fileQueue[i].name}`,
          ((i + 1) / fileQueue.length) * 100
        );
        await verifyItem(i);
      }
      await renderAll();
    });
  });

  $("btn-dl-edf").addEventListener("click", () => {
    const item = getActiveItem();
    if (!item || !item.deidOutput) return;
    downloadItemEdf(item);
  });

  $("btn-dl-csv").addEventListener("click", () => {
    const item = getActiveItem();
    if (!item || !item.deidOutput) return;
    downloadBlob(new Blob([item.deidOutput.auditCsv], { type: "text/csv" }), "irb_mapping.csv");
  });

  $("btn-dl-batch-csv").addEventListener("click", () => {
    const processed = fileQueue.filter((it) => it.deidOutput);
    if (processed.length === 0) return;
    const merged = mergeAuditCsvs(processed.map((it) => it.deidOutput.auditCsv));
    downloadBlob(new Blob([merged], { type: "text/csv" }), "batch_irb_mapping.csv");
  });

  $("btn-dl-batch-zip").addEventListener("click", () => {
    const processed = fileQueue.filter((it) => it.deidOutput);
    if (processed.length === 0) return;
    const entries = [];
    const seenNames = new Map();
    for (const it of processed) {
      const baseName = it.deidOutput.outputFilename || `${it.subjectCode}.edf`;
      const count = (seenNames.get(baseName) || 0) + 1;
      seenNames.set(baseName, count);
      const uniqueName =
        count === 1 ? baseName : baseName.replace(/(\.[^.]+)$/, `_${count}$1`);
      entries.push({ name: uniqueName, data: it.deidOutput.edfBytes });
    }
    const mergedCsv = mergeAuditCsvs(processed.map((it) => it.deidOutput.auditCsv));
    entries.push({ name: "batch_irb_mapping.csv", data: mergedCsv });
    const auditReports = processed.map((it) => it.deidReport);
    entries.push({
      name: "batch_audit.json",
      data: JSON.stringify(auditReports, null, 2),
    });
    const zipBlob = createZipBlob(entries);
    downloadBlob(zipBlob, "edfshield_batch.zip");
  });

  $("btn-dl-json").addEventListener("click", () => {
    const item = getActiveItem();
    if (!item || !item.deidOutput) return;
    downloadBlob(
      new Blob([item.deidOutput.reportJson], { type: "application/json" }),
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
  await runBusyTask(`正在讀取 ${files.length} 個檔案...`, async () => {
    const entries = [];
    for (let i = 0; i < files.length; i++) {
      setProgress(`正在讀取 (${i + 1}/${files.length})：${files[i].name}`, ((i + 1) / files.length) * 35);
      const bytes = new Uint8Array(await files[i].arrayBuffer());
      entries.push({ name: files[i].name, bytes });
    }
    await loadRawEntries(entries);
  });
}

async function loadRawEntries(entries) {
  const optionsJson = getInspectOptionsJson();
  const baseCode = $("subject-code").value;
  const nextQueue = [];
  for (let i = 0; i < entries.length; i++) {
    setProgress(
      `正在掃描 (${i + 1}/${entries.length})：${entries[i].name}`,
      35 + ((i + 1) / entries.length) * 65
    );
    const { report } = await wasmClient.call("inspect", {
      bytes: entries[i].bytes,
      optionsJson,
    });
    nextQueue.push({
      name: entries[i].name,
      bytes: entries[i].bytes,
      subjectCode: deriveBatchSubjectCode(baseCode, i, entries.length),
      inspectReport: report,
      deidOutput: null,
      deidReport: null,
      verifyReport: null,
      verifyTarget: null,
    });
  }
  fileQueue = nextQueue;
  activeIdx = fileQueue.length > 0 ? 0 : -1;
  epochStart = 0;
  hiddenChannels = new Set();
  await renderAll();
}

async function deidentifyItem(index) {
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
    extra_terms: getMergedExtraTerms(),
    custom_regexes: customPiiRules.custom_regexes || [],
    date_shift_days: shiftRaw ? Number.parseInt(shiftRaw, 10) : null,
    keep_start_time: false,
    qc_thresholds: getQcThresholds(),
  };

  const result = await wasmClient.call("deidentify", {
    bytes: item.bytes,
    sourceFilename: item.name,
    configJson: JSON.stringify(cfg),
  });
  item.deidOutput = result;
  item.deidReport = JSON.parse(result.reportJson);
  item.verifyReport = null;
  item.verifyTarget = null;
}

async function verifyItem(index) {
  const item = fileQueue[index];
  if (!item) return;

  const useDeid = Boolean(item.deidOutput);
  const targetBytes = useDeid ? item.deidOutput.edfBytes : item.bytes;
  const cfg = {
    extra_terms: getMergedExtraTerms(),
    expected_sha256: useDeid ? item.deidReport.output_sha256 : null,
    expected_subject_code: useDeid ? item.subjectCode : null,
    allow_non_zero_start_time: false,
  };

  const { report } = await wasmClient.call("verify", {
    bytes: targetBytes,
    configJson: JSON.stringify(cfg),
  });
  item.verifyReport = report;
  item.verifyTarget = useDeid ? "去識別化輸出檔" : "原始載入檔";
}

function renderActionStates() {
  const item = getActiveItem();
  const hasAny = fileQueue.length > 0;
  const hasProcessed = fileQueue.some((it) => it.deidOutput);

  $("btn-demo").disabled = isBusy;
  $("btn-demo-bdf").disabled = isBusy;
  $("btn-recheck").disabled = isBusy || !hasAny;
  $("btn-deid").disabled = isBusy || !item;
  $("btn-verify").disabled = isBusy || !item;
  $("btn-dl-edf").disabled = isBusy || !item?.deidOutput;
  $("btn-dl-csv").disabled = isBusy || !item?.deidOutput;
  $("btn-dl-json").disabled = isBusy || !item?.deidOutput;
  $("btn-deid-all").disabled = isBusy || !hasAny;
  $("btn-verify-all").disabled = isBusy || !hasAny;
  $("btn-dl-batch-csv").disabled = isBusy || !hasProcessed;
  $("btn-dl-batch-zip").disabled = isBusy || !hasProcessed;
}

async function renderAll() {
  const item = getActiveItem();
  renderBatchQueue();
  renderActionStates();

  if (!item) {
    $("header-diff").textContent = "尚未載入檔案";
    $("qc-table").textContent = "尚未載入檔案";
    $("tal-table").textContent = "尚未載入檔案";
    $("tal-count").textContent = "0";
    $("verify-section").classList.add("hidden");
    return;
  }

  const report = item.inspectReport;
  const fmtLabel = `${report.header.format === "BDF" ? "BDF" : "EDF"}${report.header.is_edf_plus ? "+" : ""}`;
  if (item.deidReport) {
    const rep = item.deidReport;
    $("header-diff").textContent = [
      `Format             : ${fmtLabel} -> ${item.deidOutput.outputFilename}`,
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
      `File        : ${item.name} (${fmtLabel}, ${report.total_bytes.toLocaleString()} bytes)`,
      `SHA-256     : ${report.input_sha256.slice(0, 16)}...`,
      `Patient ID  : ${report.header.patient_id}`,
      `Recording ID: ${report.header.recording_id}`,
      `Start Date  : ${report.header.start_date} ${report.header.start_time}`,
      `TAL PII Hits: ${report.tal_findings_total} ${JSON.stringify(report.tal_findings_by_category)}`,
    ].join("\n");
  }

  renderVerifyPanel(item);
  renderQcTable(report.qc);
  renderTalFindings(report.tal_findings || [], report.header.record_duration || 1.0);
  renderChannelToggles(report.qc.channels || []);
  await renderWaveform();
}

function renderVerifyPanel(item) {
  const section = $("verify-section");
  if (!item.verifyReport) {
    section.classList.add("hidden");
    return;
  }
  section.classList.remove("hidden");
  const vr = item.verifyReport;
  $("verify-target-hint").textContent = `檢驗對象：${item.verifyTarget || ""}`;
  const statusBadge = vr.passed
    ? '<span class="badge PASS">PASS 零殘留通過</span>'
    : '<span class="badge FAIL">FAIL 發現異常</span>';

  let issuesHtml = '<p class="hint">標頭格式、TAL 零殘留與 SHA-256 完整性皆通過驗證。</p>';
  if (vr.issues && vr.issues.length > 0) {
    const rows = vr.issues
      .map(
        (iss) => `<tr>
          <td><span class="badge FAIL">${escapeHtml(iss.kind)}</span></td>
          <td><code>${escapeHtml(iss.field)}</code></td>
          <td>${escapeHtml(iss.message)}</td>
        </tr>`
      )
      .join("");
    issuesHtml = `<table>
      <thead><tr><th>類型</th><th>欄位</th><th>說明</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
  }

  $("verify-result").innerHTML = `
    <div class="verify-summary">
      ${statusBadge}
      <span>TAL 殘留數：<strong>${vr.tal_findings_total}</strong></span>
      <span>SHA-256：<code>${escapeHtml(vr.sha256.slice(0, 16))}...</code></span>
    </div>
    ${issuesHtml}`;
}

function renderBatchQueue() {
  const section = $("batch-section");
  if (fileQueue.length === 0) {
    section.classList.add("hidden");
    return;
  }
  section.classList.remove("hidden");
  $("batch-count").textContent = String(fileQueue.length);

  const rows = fileQueue
    .map((it, idx) => {
      const qcStatus = it.inspectReport.qc.overall_status;
      const done = Boolean(it.deidOutput);
      const verifyCell = it.verifyReport
        ? it.verifyReport.passed
          ? '<span class="badge PASS">PASS</span>'
          : '<span class="badge FAIL">FAIL</span>'
        : '<span class="hint">—</span>';
      const cls = idx === activeIdx ? "clickable active-row" : "clickable";
      return `<tr class="${cls}" data-idx="${idx}">
        <td>${escapeHtml(it.name)}</td>
        <td><code>${escapeHtml(it.subjectCode)}</code></td>
        <td>${it.inspectReport.tal_findings_total}</td>
        <td><span class="badge ${qcStatus}">${qcStatus}</span></td>
        <td>${done ? '<span class="badge PASS">已完成</span>' : "待處理"}</td>
        <td>${verifyCell}</td>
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
      <thead><tr><th>檔案名稱</th><th>受試者代號</th><th>TAL 個資數</th><th>QC</th><th>去識別</th><th>驗證</th><th>操作</th></tr></thead>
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
    $("tal-table").innerHTML = '<p class="hint">未偵測到 TAL 軌道個資。</p>';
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
      epochStart = Math.max(
        0,
        Math.min(
          Math.max(0, totalDur - epochDuration),
          Math.floor(sec / epochDuration) * epochDuration
        )
      );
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

async function renderWaveform() {
  const item = getActiveItem();
  if (!item) return;

  const seq = ++waveformReqSeq;
  const totalDur = item.inspectReport.qc.duration_seconds || 60;
  const canvas = $("wave-canvas");
  const ctx = canvas.getContext("2d");

  const { epoch } = await wasmClient.call("waveform", {
    bytes: item.bytes,
    startSec: epochStart,
    durationSec: epochDuration,
    targetBins: 550,
  });
  if (seq !== waveformReqSeq) return;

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
  const fallbackExt = item.name.toLowerCase().endsWith(".bdf") ? "bdf" : "edf";
  const filename =
    item.deidOutput.outputFilename || `${item.subjectCode || "clean"}.${fallbackExt}`;
  downloadBlob(
    new Blob([item.deidOutput.edfBytes], { type: "application/octet-stream" }),
    filename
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
