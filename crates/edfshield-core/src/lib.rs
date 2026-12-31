pub mod bids;
pub mod date;
pub mod deid;
pub mod error;
pub mod header;
pub mod mapping;
pub mod pii;
pub mod qc;
pub mod report;
pub mod synthetic;
pub mod tal;
pub mod verify;
pub mod waveform;

pub use bids::{
    bids_data_file_path, bids_stem, extract_bids_events_from_stream, format_bids_channels_tsv,
    format_bids_dataset_description, format_bids_eeg_json, format_bids_events_tsv,
    sanitize_bids_label, write_bids_sidecars, BidsEvent, BidsExportPaths,
};
pub use date::CivilDate;
pub use deid::{
    deidentify_stream, deterministic_date_shift_days, format_audit_csv, inspect_stream,
    inspect_stream_with_options, inspect_stream_with_rules, inspect_stream_with_thresholds,
    DeidConfig, DeidReport, InspectReport, SignalHeaderFinding,
};
pub use error::{EdfError, Result};
pub use header::{decode_i24_le, encode_i24_le, EdfHeader, FileFormat, SignalHeader, BDF_MAGIC};
pub use mapping::{find_mapping_for_path, parse_batch_mapping_csv, BatchMappingRow};
pub use pii::{CustomRegexRule, PiiCategory, PiiMatch, PiiRulesConfig, PiiScanner};
pub use qc::{ChannelQc, QcAnomalyKind, QcAnomalySegment, QcStatus, QcThresholds, SignalQcReport};
pub use report::{
    format_anomaly_summary, format_mmss, render_deid_report_html, render_inspect_report_html,
};
pub use synthetic::{generate_demo_bdf, generate_demo_psg};
pub use tal::{encode_tal_slot, process_tal_slot, TalFinding};
pub use verify::{
    parse_audit_csv, verify_stream, AuditCsvEntry, VerifyConfig, VerifyIssue, VerifyIssueKind,
    VerifyReport,
};
pub use waveform::{extract_waveform_epoch, ChannelWaveform, WaveformEpoch};

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn test_end_to_end_synthetic_psg_zero_residual_pii() {
        let raw_edf = generate_demo_psg();

        // 1. Inspect raw EDF
        let inspect = inspect_stream(Cursor::new(&raw_edf), &["陳小明".to_string()]).unwrap();
        assert_eq!(inspect.header.num_records, 60);
        assert!(inspect.header.is_edf_plus);
        assert!(inspect.tal_findings_total >= 6);
        assert_eq!(inspect.qc.overall_status, QcStatus::Fail);

        // 2. De-identify with date shift (-365 days)
        let cfg = DeidConfig {
            subject_code: "TW-SLEEP-001".into(),
            extra_terms: vec!["陳小明".into()],
            date_shift_days: Some(-365),
            keep_start_time: false,
            ..Default::default()
        };
        let mut clean_edf = Vec::new();
        let report = deidentify_stream(Cursor::new(&raw_edf), &mut clean_edf, &cfg).unwrap();

        // Exact byte-length invariance (zero offset shift!)
        assert_eq!(clean_edf.len(), raw_edf.len());
        assert_eq!(report.input_bytes, report.output_bytes);
        assert_eq!(report.scrubbed_header.start_date, "15.11.24");
        assert!(report
            .scrubbed_header
            .patient_id
            .starts_with("TW-SLEEP-001"));
        assert!(report.tal_findings_total >= 6);

        // 3. Verify ZERO residual mock PII anywhere in the raw output bytes
        let clean_lossy = String::from_utf8_lossy(&clean_edf);
        for forbidden in [
            "Chen_XiaoMing",
            "TW998877",
            "Tech_Lin",
            "PSG-2025-881",
            "陳小明",
            "A123456789",
            "MRN-884120",
            "0912-345-678",
            "5B-02",
            "2025-11-15",
        ] {
            assert!(
                !clean_lossy.contains(forbidden),
                "residual PII found in de-identified EDF: {forbidden}"
            );
        }

        // 4. Re-inspect de-identified EDF -> 0 PII findings & valid header/waveform
        let post_inspect =
            inspect_stream(Cursor::new(&clean_edf), &["陳小明".to_string()]).unwrap();
        assert_eq!(post_inspect.tal_findings_total, 0);

        let wave = extract_waveform_epoch(&clean_edf, 0.0, 30.0, 300).unwrap();
        assert_eq!(wave.channels.len(), 5);
        assert_eq!(wave.channels[0].envelope_min_max.len(), 600);
    }

    #[test]
    fn test_end_to_end_bdf_plus_24bit_zero_residual_pii() {
        let raw_bdf = generate_demo_bdf();
        assert_eq!(&raw_bdf[0..8], &BDF_MAGIC);

        // 1. Inspect raw BDF+
        let inspect = inspect_stream(Cursor::new(&raw_bdf), &["林美玲".to_string()]).unwrap();
        assert_eq!(inspect.header.format, FileFormat::Bdf);
        assert!(inspect.header.is_edf_plus);
        assert_eq!(inspect.header.num_records, 10);
        assert!(inspect.tal_findings_total >= 4);
        assert_eq!(inspect.qc.overall_status, QcStatus::Fail);
        assert_eq!(inspect.qc.channels.len(), 2);

        // 2. De-identify BDF+
        let cfg = DeidConfig {
            subject_code: "TW-EEG-001".into(),
            extra_terms: vec!["林美玲".into()],
            date_shift_days: Some(-180),
            keep_start_time: false,
            ..Default::default()
        };
        let mut clean_bdf = Vec::new();
        let report = deidentify_stream(Cursor::new(&raw_bdf), &mut clean_bdf, &cfg).unwrap();

        // Exact byte-length invariance and preserved BDF magic header
        assert_eq!(clean_bdf.len(), raw_bdf.len());
        assert_eq!(&clean_bdf[0..8], &BDF_MAGIC);
        assert_eq!(report.scrubbed_header.format, FileFormat::Bdf);

        let clean_lossy = String::from_utf8_lossy(&clean_bdf);
        for forbidden in [
            "Lin_MeiLing",
            "TW778899",
            "Tech_Wu",
            "EEG-2025-102",
            "林美玲",
            "A123456789",
            "MRN-551029",
        ] {
            assert!(
                !clean_lossy.contains(forbidden),
                "residual PII found in de-identified BDF+: {forbidden}"
            );
        }

        // 3. Re-inspect & decode 24-bit waveform
        let post = inspect_stream(Cursor::new(&clean_bdf), &["林美玲".to_string()]).unwrap();
        assert_eq!(post.tal_findings_total, 0);

        let wave = extract_waveform_epoch(&clean_bdf, 0.0, 10.0, 120).unwrap();
        assert_eq!(wave.channels.len(), 2);
        assert_eq!(wave.channels[0].envelope_min_max.len(), 240);
        // EEG Oz is ~30 uV sine wave -> verify physical range is realistic (20..40 uV)
        let oz_max = wave.channels[1]
            .envelope_min_max
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        assert!(
            (20.0..=40.0).contains(&oz_max),
            "unexpected Oz peak uV: {oz_max}"
        );
    }
}
