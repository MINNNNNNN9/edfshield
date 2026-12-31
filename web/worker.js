import init, {
  demo_bdf_bytes,
  demo_psg_bytes,
  deidentify_edf,
  inspect_edf_with_options,
  verify_edf,
  waveform_epoch,
} from "./pkg/edfshield_wasm.js";

let initPromise = null;

function ensureInit() {
  if (!initPromise) {
    initPromise = init();
  }
  return initPromise;
}

self.addEventListener("message", async (event) => {
  const { id, cmd, payload } = event.data || {};
  try {
    await ensureInit();

    if (cmd === "init") {
      self.postMessage({ id, ok: true, result: { ready: true } });
      return;
    }

    if (cmd === "demo_psg") {
      const bytes = demo_psg_bytes();
      self.postMessage({ id, ok: true, result: { bytes } }, [bytes.buffer]);
      return;
    }

    if (cmd === "demo_bdf") {
      const bytes = demo_bdf_bytes();
      self.postMessage({ id, ok: true, result: { bytes } }, [bytes.buffer]);
      return;
    }

    if (cmd === "inspect") {
      const reportJson = inspect_edf_with_options(
        payload.bytes,
        payload.optionsJson || "{}"
      );
      self.postMessage({
        id,
        ok: true,
        result: { report: JSON.parse(reportJson) },
      });
      return;
    }

    if (cmd === "deidentify") {
      const output = deidentify_edf(
        payload.bytes,
        payload.sourceFilename,
        payload.configJson
      );
      const edfBytes = output.edf_bytes;
      const reportJson = output.report_json;
      const auditCsv = output.audit_csv;
      const outputFilename = output.output_filename;
      if (typeof output.free === "function") {
        output.free();
      }
      self.postMessage(
        {
          id,
          ok: true,
          result: { edfBytes, reportJson, auditCsv, outputFilename },
        },
        [edfBytes.buffer]
      );
      return;
    }

    if (cmd === "verify") {
      const reportJson = verify_edf(payload.bytes, payload.configJson || "{}");
      self.postMessage({
        id,
        ok: true,
        result: { report: JSON.parse(reportJson) },
      });
      return;
    }

    if (cmd === "waveform") {
      const epochJson = waveform_epoch(
        payload.bytes,
        payload.startSec,
        payload.durationSec,
        payload.targetBins
      );
      self.postMessage({
        id,
        ok: true,
        result: { epoch: JSON.parse(epochJson) },
      });
      return;
    }

    throw new Error(`Unknown worker command: ${cmd}`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    self.postMessage({ id, ok: false, error: message });
  }
});
