use std::io::Cursor;

use edfshield_core::{
    deidentify_stream, extract_waveform_epoch, format_audit_csv, generate_demo_bdf,
    generate_demo_psg, inspect_stream, inspect_stream_with_options, verify_stream, CustomRegexRule,
    DeidConfig, DeidReport, FileFormat, InspectReport, QcThresholds, VerifyConfig, VerifyReport,
};
use serde::Deserialize;
use wasm_bindgen::prelude::*;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct InspectOptions {
    extra_terms: Vec<String>,
    custom_regexes: Vec<CustomRegexRule>,
    qc_thresholds: QcThresholds,
}

#[wasm_bindgen]
pub struct DeidOutput {
    edf_bytes: Vec<u8>,
    report_json: String,
    audit_csv: String,
    output_filename: String,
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

    #[wasm_bindgen(getter)]
    pub fn output_filename(&self) -> String {
        self.output_filename.clone()
    }
}

fn output_extension_for_format(format: FileFormat) -> &'static str {
    match format {
        FileFormat::Bdf => "bdf",
        FileFormat::Edf => "edf",
    }
}

fn inspect_with_options_inner(bytes: &[u8], options_json: &str) -> Result<InspectReport, String> {
    let opts: InspectOptions = if options_json.trim().is_empty() {
        InspectOptions::default()
    } else {
        serde_json::from_str(options_json).map_err(|e| e.to_string())?
    };
    inspect_stream_with_options(
        Cursor::new(bytes),
        &opts.extra_terms,
        &opts.custom_regexes,
        opts.qc_thresholds,
    )
    .map_err(|e| e.to_string())
}

fn deidentify_inner(
    bytes: &[u8],
    source_filename: &str,
    config_json: &str,
) -> Result<(Vec<u8>, DeidReport, String, String), String> {
    let config: DeidConfig = serde_json::from_str(config_json).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(bytes.len());
    let report =
        deidentify_stream(Cursor::new(bytes), &mut out, &config).map_err(|e| e.to_string())?;
    let ext = output_extension_for_format(report.scrubbed_header.format);
    let out_name = format!("{}.{}", config.subject_code, ext);
    let audit_csv = format_audit_csv(&[(
        source_filename.to_string(),
        out_name.clone(),
        report.clone(),
    )]);
    Ok((out, report, audit_csv, out_name))
}

fn verify_inner(bytes: &[u8], config_json: &str) -> Result<VerifyReport, String> {
    let config: VerifyConfig = if config_json.trim().is_empty() {
        VerifyConfig::default()
    } else {
        serde_json::from_str(config_json).map_err(|e| e.to_string())?
    };
    verify_stream(Cursor::new(bytes), &config).map_err(|e| e.to_string())
}

/// Generate the built-in 60-second synthetic PSG EDF+ demo file.
#[wasm_bindgen]
pub fn demo_psg_bytes() -> Vec<u8> {
    generate_demo_psg()
}

/// Generate the built-in 10-second synthetic 24-bit BioSemi BDF+ demo file.
#[wasm_bindgen]
pub fn demo_bdf_bytes() -> Vec<u8> {
    generate_demo_bdf()
}

/// Inspect an EDF/EDF+/BDF/BDF+ byte buffer and return JSON (`InspectReport`).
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

/// Inspect an EDF/EDF+/BDF/BDF+ byte buffer with custom PII regexes and QC thresholds.
#[wasm_bindgen]
pub fn inspect_edf_with_options(bytes: &[u8], options_json: &str) -> Result<String, JsValue> {
    let report =
        inspect_with_options_inner(bytes, options_json).map_err(|e| JsValue::from_str(&e))?;
    serde_json::to_string(&report).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// De-identify an EDF/EDF+/BDF/BDF+ byte buffer and return clean bytes + JSON report + IRB CSV.
#[wasm_bindgen]
pub fn deidentify_edf(
    bytes: &[u8],
    source_filename: &str,
    config_json: &str,
) -> Result<DeidOutput, JsValue> {
    let (out, report, audit_csv, output_filename) =
        deidentify_inner(bytes, source_filename, config_json).map_err(|e| JsValue::from_str(&e))?;
    let report_json =
        serde_json::to_string_pretty(&report).map_err(|e| JsValue::from_str(&e.to_string()))?;

    Ok(DeidOutput {
        edf_bytes: out,
        report_json,
        audit_csv,
        output_filename,
    })
}

/// Verify a de-identified EDF/EDF+/BDF/BDF+ byte buffer and return JSON (`VerifyReport`).
#[wasm_bindgen]
pub fn verify_edf(bytes: &[u8], config_json: &str) -> Result<String, JsValue> {
    let report = verify_inner(bytes, config_json).map_err(|e| JsValue::from_str(&e))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deidentify_preserves_bdf_and_edf_extensions_in_audit_csv() {
        let bdf = generate_demo_bdf();
        let cfg = r#"{"subject_code":"TW-EEG-001","extra_terms":["林美玲"]}"#;
        let (clean_bdf, report, csv, out_name) = deidentify_inner(&bdf, "raw.bdf", cfg).unwrap();
        assert_eq!(out_name, "TW-EEG-001.bdf");
        assert_eq!(report.scrubbed_header.format, FileFormat::Bdf);
        assert!(csv.contains("TW-EEG-001.bdf"));

        let verify_cfg = serde_json::json!({
            "extra_terms": ["林美玲"],
            "expected_sha256": report.output_sha256,
            "expected_subject_code": "TW-EEG-001",
            "allow_non_zero_start_time": false
        })
        .to_string();
        let vrep = verify_inner(&clean_bdf, &verify_cfg).unwrap();
        assert!(vrep.passed, "expected verify pass: {:?}", vrep.issues);

        let edf = generate_demo_psg();
        let (_, _, edf_csv, edf_out_name) =
            deidentify_inner(&edf, "raw.edf", r#"{"subject_code":"TW-PSG-001"}"#).unwrap();
        assert_eq!(edf_out_name, "TW-PSG-001.edf");
        assert!(edf_csv.contains("TW-PSG-001.edf"));
    }

    #[test]
    fn test_inspect_with_options_custom_regex_and_thresholds() {
        let edf = generate_demo_psg();
        let opts = r#"{
            "extra_terms": ["陳小明"],
            "custom_regexes": [{"name": "hospital_code", "pattern": "PSG-\\d{4}-\\d{3}"}],
            "qc_thresholds": {
                "flatline_warn": 0.99,
                "flatline_fail": 1.0,
                "clipping_warn": 0.99,
                "clipping_fail": 1.0,
                "mains_noise_warn": 0.99,
                "mains_noise_fail": 1.0
            }
        }"#;
        let report = inspect_with_options_inner(&edf, opts).unwrap();
        assert!(report.tal_findings_total >= 6);
        assert_eq!(report.qc.overall_status, edfshield_core::QcStatus::Pass);
    }
}
