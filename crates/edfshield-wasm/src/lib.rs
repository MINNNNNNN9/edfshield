use std::io::Cursor;

use edfshield_core::{
    deidentify_stream, extract_waveform_epoch, format_audit_csv, generate_demo_psg, inspect_stream,
    verify_stream, DeidConfig, VerifyConfig,
};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct DeidOutput {
    edf_bytes: Vec<u8>,
    report_json: String,
    audit_csv: String,
}

#[wasm_bindgen]
impl DeidOutput {
    #[wasm_bindgen(getter)]
    pub fn edf_bytes(&self) -> Vec<u8> {
        self.edf_bytes.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn report_json(&self) -> String {
        self.report_json.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn audit_csv(&self) -> String {
        self.audit_csv.clone()
    }
}

/// Generate the built-in 60-second synthetic PSG EDF+ demo file.
#[wasm_bindgen]
pub fn demo_psg_bytes() -> Vec<u8> {
    generate_demo_psg()
}

/// Inspect an EDF/EDF+ byte buffer and return JSON (`InspectReport`).
#[wasm_bindgen]
pub fn inspect_edf(bytes: &[u8], extra_terms_csv: &str) -> Result<String, JsValue> {
    let extra_terms: Vec<String> = extra_terms_csv
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let report = inspect_stream(Cursor::new(bytes), &extra_terms)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// De-identify an EDF/EDF+ byte buffer and return clean bytes + JSON report + IRB CSV.
#[wasm_bindgen]
pub fn deidentify_edf(
    bytes: &[u8],
    source_filename: &str,
    config_json: &str,
) -> Result<DeidOutput, JsValue> {
    let config: DeidConfig =
        serde_json::from_str(config_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let mut out = Vec::with_capacity(bytes.len());
    let report = deidentify_stream(Cursor::new(bytes), &mut out, &config)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let report_json =
        serde_json::to_string_pretty(&report).map_err(|e| JsValue::from_str(&e.to_string()))?;
    let out_name = format!("{}.edf", config.subject_code);
    let audit_csv = format_audit_csv(&[(source_filename.to_string(), out_name, report)]);

    Ok(DeidOutput {
        edf_bytes: out,
        report_json,
        audit_csv,
    })
}

/// Verify a de-identified EDF/EDF+ byte buffer and return JSON (`VerifyReport`).
#[wasm_bindgen]
pub fn verify_edf(bytes: &[u8], config_json: &str) -> Result<String, JsValue> {
    let config: VerifyConfig = if config_json.trim().is_empty() {
        VerifyConfig::default()
    } else {
        serde_json::from_str(config_json).map_err(|e| JsValue::from_str(&e.to_string()))?
    };
    let report = verify_stream(Cursor::new(bytes), &config)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Extract Min-Max downsampled waveform envelope for a time window as JSON.
#[wasm_bindgen]
pub fn waveform_epoch(
    bytes: &[u8],
    start_sec: f64,
    duration_sec: f64,
    target_bins: usize,
) -> Result<String, JsValue> {
    let epoch = extract_waveform_epoch(bytes, start_sec, duration_sec, target_bins)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&epoch).map_err(|e| JsValue::from_str(&e.to_string()))
}
