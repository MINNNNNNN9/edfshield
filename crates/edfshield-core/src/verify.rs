use std::collections::BTreeMap;
use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::deid::{read_exact_or_eof, HashingReader, HeaderSummary};
use crate::error::{EdfError, Result};
use crate::header::EdfHeader;
use crate::pii::{CustomRegexRule, PiiScanner};
use crate::tal::process_tal_slot;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VerifyConfig {
    #[serde(default)]
    pub extra_terms: Vec<String>,
    #[serde(default)]
    pub custom_regexes: Vec<CustomRegexRule>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub expected_subject_code: Option<String>,
    #[serde(default)]
    pub allow_non_zero_start_time: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerifyIssueKind {
    HeaderPatientNotAnonymized,
    HeaderRecordingNotAnonymized,
    HeaderStartTimeNotZeroed,
    HeaderPiiDetected,
    HeaderSubjectCodeMismatch,
    TalPiiResidual,
    Sha256Mismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyIssue {
    pub kind: VerifyIssueKind,
    pub field: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub passed: bool,
    pub header: HeaderSummary,
    pub sha256: String,
    pub total_bytes: u64,
    pub tal_findings_total: usize,
    pub tal_findings_by_category: BTreeMap<String, usize>,
    pub issues: Vec<VerifyIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCsvEntry {
    pub source_file: String,
    pub output_file: String,
    pub subject_code: String,
    pub original_patient_id: String,
    pub original_start_date: String,
    pub scrubbed_start_date: String,
    pub date_shift_days: String,
    pub tal_redactions: usize,
    pub qc_status: String,
    pub input_sha256: String,
    pub output_sha256: String,
}

/// Verify that a de-identified EDF/EDF+ stream conforms to anonymization rules,
/// contains zero residual PII in header or TAL annotations, and matches expected hashes.
pub fn verify_stream<R: Read>(reader: R, config: &VerifyConfig) -> Result<VerifyReport> {
    let mut hreader = HashingReader::new(reader);
    let header = EdfHeader::read_from(&mut hreader)?;
    let scanner = PiiScanner::with_rules(&config.extra_terms, &config.custom_regexes)?;

    let mut issues: Vec<VerifyIssue> = Vec::new();
    verify_header(&header, config, &scanner, &mut issues);

    let record_size = header.record_byte_size();
    let mut record_buf = vec![0u8; record_size];
    let mut tal_findings_total = 0usize;
    let mut tal_by_cat: BTreeMap<String, usize> = BTreeMap::new();

    let mut rec_idx = 0usize;
    loop {
        if header.num_records >= 0 && (rec_idx as i64) >= header.num_records {
            break;
        }
        if !read_exact_or_eof(&mut hreader, &mut record_buf)? {
            break;
        }

        let mut offset = 0usize;
        for sig in &header.signals {
            let nbytes = sig.bytes_per_record_for(header.format);
            if sig.is_annotation() {
                let outcome = process_tal_slot(
                    &record_buf[offset..offset + nbytes],
                    rec_idx,
                    &scanner,
                    false,
                );
                for f in outcome.findings {
                    tal_findings_total += 1;
                    let key = format!("{:?}", f.category);
                    *tal_by_cat.entry(key).or_insert(0) += 1;
                }
            }
            offset += nbytes;
        }
        rec_idx += 1;
    }

    if tal_findings_total > 0 {
        let summary = tal_by_cat
            .iter()
            .map(|(cat, cnt)| format!("{cat}={cnt}"))
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(VerifyIssue {
            kind: VerifyIssueKind::TalPiiResidual,
            field: "tal_annotations".to_string(),
            message: format!("detected {tal_findings_total} residual PII match(es) in TAL annotations ({summary})"),
        });
    }

    let (sha256, total_bytes) = hreader.finalize();

    if let Some(expected) = config.expected_sha256.as_deref() {
        let expected_trimmed = expected.trim();
        if !expected_trimmed.is_empty() && !sha256.eq_ignore_ascii_case(expected_trimmed) {
            issues.push(VerifyIssue {
                kind: VerifyIssueKind::Sha256Mismatch,
                field: "sha256".to_string(),
                message: format!("SHA-256 mismatch: expected {expected_trimmed}, got {sha256}"),
            });
        }
    }

    Ok(VerifyReport {
        passed: issues.is_empty(),
        header: HeaderSummary::from(&header),
        sha256,
        total_bytes,
        tal_findings_total,
        tal_findings_by_category: tal_by_cat,
        issues,
    })
}

fn verify_header(
    header: &EdfHeader,
    config: &VerifyConfig,
    scanner: &PiiScanner,
    issues: &mut Vec<VerifyIssue>,
) {
    // 1. Check EDF+ anonymized patient_id format: `<subject_code> X X X`
    let p_tokens: Vec<&str> = header.patient_id.split_whitespace().collect();
    if p_tokens.len() != 4 || p_tokens[1] != "X" || p_tokens[2] != "X" || p_tokens[3] != "X" {
        issues.push(VerifyIssue {
            kind: VerifyIssueKind::HeaderPatientNotAnonymized,
            field: "patient_id".to_string(),
            message: format!(
                "patient_id does not follow anonymized EDF+ format '<code> X X X': '{}'",
                header.patient_id
            ),
        });
    }

    if let Some(expected_code) = config.expected_subject_code.as_deref() {
        let expected_trimmed = expected_code.trim();
        let actual_code = p_tokens.first().copied().unwrap_or("");
        if !expected_trimmed.is_empty() && actual_code != expected_trimmed {
            issues.push(VerifyIssue {
                kind: VerifyIssueKind::HeaderSubjectCodeMismatch,
                field: "patient_id".to_string(),
                message: format!(
                    "subject code mismatch: expected '{expected_trimmed}', got '{actual_code}'"
                ),
            });
        }
    }

    let patient_matches = scanner.scan(&header.patient_id);
    if !patient_matches.is_empty() {
        let cats = patient_matches
            .iter()
            .map(|m| format!("{:?}", m.category))
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(VerifyIssue {
            kind: VerifyIssueKind::HeaderPiiDetected,
            field: "patient_id".to_string(),
            message: format!("PII pattern(s) detected in patient_id: {cats}"),
        });
    }

    // 2. Check EDF+ anonymized recording_id format: `Startdate <dd-MMM-yyyy> X X X`
    let r_tokens: Vec<&str> = header.recording_id.split_whitespace().collect();
    if r_tokens.len() != 5
        || !r_tokens[0].eq_ignore_ascii_case("Startdate")
        || r_tokens[2] != "X"
        || r_tokens[3] != "X"
        || r_tokens[4] != "X"
    {
        issues.push(VerifyIssue {
            kind: VerifyIssueKind::HeaderRecordingNotAnonymized,
            field: "recording_id".to_string(),
            message: format!(
                "recording_id does not follow anonymized EDF+ format 'Startdate <dd-MMM-yyyy> X X X': '{}'",
                header.recording_id
            ),
        });
    }

    let recording_matches = scanner.scan(&header.recording_id);
    if !recording_matches.is_empty() {
        let cats = recording_matches
            .iter()
            .map(|m| format!("{:?}", m.category))
            .collect::<Vec<_>>()
            .join(", ");
        issues.push(VerifyIssue {
            kind: VerifyIssueKind::HeaderPiiDetected,
            field: "recording_id".to_string(),
            message: format!("PII pattern(s) detected in recording_id: {cats}"),
        });
    }

    // 3. Check start_time zeroing unless explicitly permitted
    if !config.allow_non_zero_start_time && header.start_time != "00.00.00" {
        issues.push(VerifyIssue {
            kind: VerifyIssueKind::HeaderStartTimeNotZeroed,
            field: "start_time".to_string(),
            message: format!(
                "start_time is not zeroed ('00.00.00'): '{}' (pass --allow-non-zero-start-time to permit)",
                header.start_time
            ),
        });
    }
}

/// Parse an IRB audit CSV generated by `format_audit_csv`.
pub fn parse_audit_csv(csv: &str) -> Result<Vec<AuditCsvEntry>> {
    let mut lines = csv.lines().filter(|l| !l.trim().is_empty());
    let Some(header_line) = lines.next() else {
        return Err(EdfError::InvalidFormat("audit CSV is empty".into()));
    };

    let headers = parse_csv_line(header_line)?;
    if headers.len() < 11 || headers[0] != "source_file" || headers[10] != "output_sha256" {
        return Err(EdfError::InvalidFormat(
            "audit CSV header does not match EDFShield format".into(),
        ));
    }

    let mut entries = Vec::new();
    for (idx, line) in lines.enumerate() {
        let cols = parse_csv_line(line)?;
        if cols.len() < 11 {
            return Err(EdfError::InvalidFormat(format!(
                "audit CSV row {} has {} columns, expected 11",
                idx + 2,
                cols.len()
            )));
        }
        let tal_redactions = cols[7].trim().parse::<usize>().map_err(|_| {
            EdfError::InvalidFormat(format!(
                "audit CSV row {} has invalid tal_redactions '{}'",
                idx + 2,
                cols[7]
            ))
        })?;
        entries.push(AuditCsvEntry {
            source_file: cols[0].clone(),
            output_file: cols[1].clone(),
            subject_code: cols[2].clone(),
            original_patient_id: cols[3].clone(),
            original_start_date: cols[4].clone(),
            scrubbed_start_date: cols[5].clone(),
            date_shift_days: cols[6].clone(),
            tal_redactions,
            qc_status: cols[8].clone(),
            input_sha256: cols[9].clone(),
            output_sha256: cols[10].clone(),
        });
    }
    Ok(entries)
}

fn parse_csv_line(line: &str) -> Result<Vec<String>> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(c);
            }
        } else {
            match c {
                ',' => {
                    fields.push(std::mem::take(&mut current));
                }
                '"' if current.is_empty() => {
                    in_quotes = true;
                }
                '\r' => {}
                other => current.push(other),
            }
        }
    }

    if in_quotes {
        return Err(EdfError::InvalidFormat(
            "unterminated quoted field in audit CSV".into(),
        ));
    }

    fields.push(current);
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use crate::{deidentify_stream, format_audit_csv, generate_demo_psg, DeidConfig};

    use super::*;

    #[test]
    fn test_verify_fails_on_raw_demo_psg() {
        let raw = generate_demo_psg();
        let cfg = VerifyConfig {
            extra_terms: vec!["陳小明".into()],
            ..Default::default()
        };
        let report = verify_stream(Cursor::new(&raw), &cfg).unwrap();
        assert!(!report.passed);
        assert!(report.tal_findings_total >= 6);
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::HeaderPatientNotAnonymized));
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::HeaderRecordingNotAnonymized));
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::HeaderStartTimeNotZeroed));
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::TalPiiResidual));
    }

    #[test]
    fn test_verify_passes_on_clean_deidentified_psg_and_audit_csv() {
        let raw = generate_demo_psg();
        let deid_cfg = DeidConfig {
            subject_code: "TW-SLEEP-001".into(),
            extra_terms: vec!["陳小明".into()],
            date_shift_days: Some(-365),
            keep_start_time: false,
            ..Default::default()
        };
        let mut clean = Vec::new();
        let deid_report = deidentify_stream(Cursor::new(&raw), &mut clean, &deid_cfg).unwrap();

        let csv = format_audit_csv(&[(
            "raw_psg/demo_psg.edf".into(),
            "clean_psg/TW-SLEEP-001.edf".into(),
            deid_report.clone(),
        )]);
        let parsed = parse_audit_csv(&csv).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].subject_code, "TW-SLEEP-001");
        assert_eq!(parsed[0].output_sha256, deid_report.output_sha256);

        let verify_cfg = VerifyConfig {
            extra_terms: vec!["陳小明".into()],
            expected_sha256: Some(parsed[0].output_sha256.clone()),
            expected_subject_code: Some(parsed[0].subject_code.clone()),
            allow_non_zero_start_time: false,
            ..Default::default()
        };
        let report = verify_stream(Cursor::new(&clean), &verify_cfg).unwrap();
        assert!(
            report.passed,
            "expected pass, got issues: {:?}",
            report.issues
        );
        assert_eq!(report.tal_findings_total, 0);
        assert_eq!(report.sha256, deid_report.output_sha256);
    }

    #[test]
    fn test_verify_detects_sha256_and_subject_code_mismatch() {
        let raw = generate_demo_psg();
        let deid_cfg = DeidConfig {
            subject_code: "TW-SLEEP-001".into(),
            extra_terms: vec!["陳小明".into()],
            date_shift_days: None,
            keep_start_time: true,
            ..Default::default()
        };
        let mut clean = Vec::new();
        deidentify_stream(Cursor::new(&raw), &mut clean, &deid_cfg).unwrap();

        let verify_cfg = VerifyConfig {
            extra_terms: vec!["陳小明".into()],
            expected_sha256: Some("0000000000000000".into()),
            expected_subject_code: Some("TW-SLEEP-999".into()),
            allow_non_zero_start_time: false,
            ..Default::default()
        };
        let report = verify_stream(Cursor::new(&clean), &verify_cfg).unwrap();
        assert!(!report.passed);
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::Sha256Mismatch));
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::HeaderSubjectCodeMismatch));
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::HeaderStartTimeNotZeroed));

        // Allowing non-zero start time with matching code/hash should pass
        let relaxed_cfg = VerifyConfig {
            extra_terms: vec!["陳小明".into()],
            expected_sha256: Some(report.sha256.clone()),
            expected_subject_code: Some("TW-SLEEP-001".into()),
            allow_non_zero_start_time: true,
            ..Default::default()
        };
        let relaxed = verify_stream(Cursor::new(&clean), &relaxed_cfg).unwrap();
        assert!(relaxed.passed, "unexpected issues: {:?}", relaxed.issues);
    }

    #[test]
    fn test_verify_catches_custom_regex_residual() {
        let raw = generate_demo_psg();
        let base_deid = DeidConfig {
            subject_code: "TW-SLEEP-001".into(),
            extra_terms: vec!["陳小明".into()],
            ..Default::default()
        };
        let mut clean_without_rule = Vec::new();
        deidentify_stream(Cursor::new(&raw), &mut clean_without_rule, &base_deid).unwrap();

        let custom_rule = CustomRegexRule {
            name: "lights_off_tag".into(),
            pattern: r"Lights Off".into(),
        };

        // Verify with custom regex must catch residual match in TAL
        let strict_verify = VerifyConfig {
            extra_terms: vec!["陳小明".into()],
            custom_regexes: vec![custom_rule.clone()],
            ..Default::default()
        };
        let failed = verify_stream(Cursor::new(&clean_without_rule), &strict_verify).unwrap();
        assert!(!failed.passed);
        assert!(failed
            .issues
            .iter()
            .any(|i| i.kind == VerifyIssueKind::TalPiiResidual));

        // De-identify with the same custom regex -> verify must now pass
        let mut clean_with_rule = Vec::new();
        let rule_deid = DeidConfig {
            custom_regexes: vec![custom_rule],
            ..base_deid
        };
        deidentify_stream(Cursor::new(&raw), &mut clean_with_rule, &rule_deid).unwrap();
        let passed = verify_stream(Cursor::new(&clean_with_rule), &strict_verify).unwrap();
        assert!(passed.passed, "unexpected issues: {:?}", passed.issues);
    }

    #[test]
    fn test_parse_csv_line_with_quotes_and_commas() {
        let fields = parse_csv_line(r#"a,"b, ""quoted""",c"#).unwrap();
        assert_eq!(fields, vec!["a", r#"b, "quoted""#, "c"]);
    }
}
