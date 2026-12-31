use std::collections::BTreeMap;
use std::io::{Read, Write};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::date::CivilDate;
use crate::error::{EdfError, Result};
use crate::header::{EdfHeader, FileFormat};
use crate::pii::{CustomRegexRule, PiiScanner};
use crate::qc::{QcThresholds, SignalQcReport, StreamingQc};
use crate::tal::{process_tal_slot, TalFinding};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeidConfig {
    pub subject_code: String,
    #[serde(default)]
    pub extra_terms: Vec<String>,
    #[serde(default)]
    pub custom_regexes: Vec<CustomRegexRule>,
    #[serde(default)]
    pub date_shift_days: Option<i64>,
    #[serde(default)]
    pub date_shift_seed: Option<String>,
    #[serde(default)]
    pub keep_start_time: bool,
    #[serde(default)]
    pub scrub_signal_headers: bool,
    #[serde(default)]
    pub qc_thresholds: QcThresholds,
}

impl Default for DeidConfig {
    fn default() -> Self {
        Self {
            subject_code: "SUBJ-001".to_string(),
            extra_terms: Vec::new(),
            custom_regexes: Vec::new(),
            date_shift_days: None,
            date_shift_seed: None,
            keep_start_time: false,
            scrub_signal_headers: false,
            qc_thresholds: QcThresholds::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignalHeaderFinding {
    pub signal_index: usize,
    pub channel_label: String,
    pub field: String,
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderSummary {
    #[serde(default)]
    pub format: FileFormat,
    pub patient_id: String,
    pub recording_id: String,
    pub start_date: String,
    pub start_time: String,
    pub reserved: String,
    pub num_records: i64,
    pub record_duration: f64,
    pub num_signals: usize,
    pub is_edf_plus: bool,
}

impl From<&EdfHeader> for HeaderSummary {
    fn from(h: &EdfHeader) -> Self {
        Self {
            format: h.format,
            patient_id: h.patient_id.clone(),
            recording_id: h.recording_id.clone(),
            start_date: h.start_date.clone(),
            start_time: h.start_time.clone(),
            reserved: h.reserved.clone(),
            num_records: h.num_records,
            record_duration: h.record_duration,
            num_signals: h.signals.len(),
            is_edf_plus: h.is_edf_plus(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectReport {
    pub header: HeaderSummary,
    pub input_sha256: String,
    pub total_bytes: u64,
    pub header_extracted_terms: Vec<String>,
    #[serde(default)]
    pub signal_header_findings: Vec<SignalHeaderFinding>,
    pub tal_findings_total: usize,
    pub tal_findings_by_category: BTreeMap<String, usize>,
    pub tal_findings: Vec<TalFinding>,
    pub qc: SignalQcReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeidReport {
    pub subject_code: String,
    pub original_header: HeaderSummary,
    pub scrubbed_header: HeaderSummary,
    pub input_sha256: String,
    pub output_sha256: String,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub date_shift_days: Option<i64>,
    #[serde(default)]
    pub signal_headers_scrubbed: usize,
    pub tal_findings_total: usize,
    pub tal_findings_by_category: BTreeMap<String, usize>,
    pub tal_records_modified: usize,
    pub tal_fallback_count: usize,
    pub qc: SignalQcReport,
}

/// Deterministically derive a per-subject date shift in `[-365, -30]` days from
/// `(subject_code, seed)` using SHA-256 so longitudinal visits preserve exact intervals.
pub fn deterministic_date_shift_days(subject_code: &str, seed: &str) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"edfshield-date-shift-v1:");
    hasher.update(seed.as_bytes());
    hasher.update(b":");
    hasher.update(subject_code.trim().as_bytes());
    let digest = hasher.finalize();
    let raw = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    -30 - (raw % 336) as i64
}

pub(crate) struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    bytes_read: u64,
}

impl<R: Read> HashingReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_read: 0,
        }
    }

    pub(crate) fn finalize(self) -> (String, u64) {
        let digest = self.hasher.finalize();
        (hex_encode(&digest), self.bytes_read)
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_read += n as u64;
        }
        Ok(n)
    }
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    bytes_written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_written: 0,
        }
    }

    fn finalize(self) -> (String, u64) {
        let digest = self.hasher.finalize();
        (hex_encode(&digest), self.bytes_written)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_written += n as u64;
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Inspect an EDF/EDF+ stream in a single streaming pass (O(single record) RAM).
pub fn inspect_stream<R: Read>(reader: R, extra_terms: &[String]) -> Result<InspectReport> {
    inspect_stream_with_options(reader, extra_terms, &[], QcThresholds::default())
}

/// Inspect an EDF/EDF+ stream with custom Signal QC thresholds.
pub fn inspect_stream_with_thresholds<R: Read>(
    reader: R,
    extra_terms: &[String],
    thresholds: QcThresholds,
) -> Result<InspectReport> {
    inspect_stream_with_options(reader, extra_terms, &[], thresholds)
}

/// Inspect an EDF/EDF+ stream with custom regex PII rules.
pub fn inspect_stream_with_rules<R: Read>(
    reader: R,
    extra_terms: &[String],
    custom_regexes: &[CustomRegexRule],
) -> Result<InspectReport> {
    inspect_stream_with_options(reader, extra_terms, custom_regexes, QcThresholds::default())
}

/// Inspect an EDF/EDF+ stream with both custom regex PII rules and custom Signal QC thresholds.
pub fn inspect_stream_with_options<R: Read>(
    reader: R,
    extra_terms: &[String],
    custom_regexes: &[CustomRegexRule],
    thresholds: QcThresholds,
) -> Result<InspectReport> {
    let mut hreader = HashingReader::new(reader);
    let header = EdfHeader::read_from(&mut hreader)?;
    let header_terms = header.extract_header_pii_terms();

    let mut all_terms = header_terms.clone();
    all_terms.extend(extra_terms.iter().cloned());
    let scanner = PiiScanner::with_rules(&all_terms, custom_regexes)?;
    let signal_header_findings = scan_signal_headers(&header, &scanner);

    let record_size = header.record_byte_size();
    let mut record_buf = vec![0u8; record_size];
    let mut qc = StreamingQc::with_thresholds(&header, thresholds);
    let mut tal_findings = Vec::new();
    let mut tal_by_cat: BTreeMap<String, usize> = BTreeMap::new();

    let mut rec_idx = 0usize;
    loop {
        if header.num_records >= 0 && (rec_idx as i64) >= header.num_records {
            break;
        }
        if !read_exact_or_eof(&mut hreader, &mut record_buf)? {
            break;
        }
        qc.feed_record(&header, &record_buf);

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
                    let key = format!("{:?}", f.category);
                    *tal_by_cat.entry(key).or_insert(0) += 1;
                    tal_findings.push(f);
                }
            }
            offset += nbytes;
        }
        rec_idx += 1;
    }

    let (input_sha256, total_bytes) = hreader.finalize();

    Ok(InspectReport {
        header: HeaderSummary::from(&header),
        input_sha256,
        total_bytes,
        header_extracted_terms: header_terms,
        signal_header_findings,
        tal_findings_total: tal_findings.len(),
        tal_findings_by_category: tal_by_cat,
        tal_findings,
        qc: qc.finish(),
    })
}

/// Stream-deidentify an EDF/EDF+ file in O(single record) memory while preserving exact byte offsets.
pub fn deidentify_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    config: &DeidConfig,
) -> Result<DeidReport> {
    let mut hreader = HashingReader::new(reader);
    let mut hwriter = HashingWriter::new(writer);

    let orig_header = EdfHeader::read_from(&mut hreader)?;
    let mut all_terms = orig_header.extract_header_pii_terms();
    all_terms.extend(config.extra_terms.iter().cloned());
    let scanner = PiiScanner::with_rules(&all_terms, &config.custom_regexes)?;

    let (scrubbed_header, effective_shift, signal_headers_scrubbed) =
        build_scrubbed_header(&orig_header, config, &scanner);
    scrubbed_header.write_to(&mut hwriter)?;

    let record_size = orig_header.record_byte_size();
    let mut record_buf = vec![0u8; record_size];
    let mut qc = StreamingQc::with_thresholds(&orig_header, config.qc_thresholds);

    let mut tal_by_cat: BTreeMap<String, usize> = BTreeMap::new();
    let mut tal_findings_total = 0usize;
    let mut tal_records_modified = 0usize;
    let mut tal_fallback_count = 0usize;

    let mut rec_idx = 0usize;
    loop {
        if orig_header.num_records >= 0 && (rec_idx as i64) >= orig_header.num_records {
            break;
        }
        if !read_exact_or_eof(&mut hreader, &mut record_buf)? {
            break;
        }

        qc.feed_record(&orig_header, &record_buf);

        let mut offset = 0usize;
        let mut record_modified = false;
        for sig in &orig_header.signals {
            let nbytes = sig.bytes_per_record_for(orig_header.format);
            if sig.is_annotation() {
                let outcome = process_tal_slot(
                    &record_buf[offset..offset + nbytes],
                    rec_idx,
                    &scanner,
                    true,
                );
                if outcome.modified {
                    record_buf[offset..offset + nbytes].copy_from_slice(&outcome.bytes);
                    record_modified = true;
                }
                for f in outcome.findings {
                    tal_findings_total += 1;
                    if f.used_equal_byte_fallback {
                        tal_fallback_count += 1;
                    }
                    let key = format!("{:?}", f.category);
                    *tal_by_cat.entry(key).or_insert(0) += 1;
                }
            }
            offset += nbytes;
        }
        if record_modified {
            tal_records_modified += 1;
        }

        hwriter.write_all(&record_buf)?;
        rec_idx += 1;
    }

    hwriter.flush()?;
    let (input_sha256, input_bytes) = hreader.finalize();
    let (output_sha256, output_bytes) = hwriter.finalize();

    Ok(DeidReport {
        subject_code: config.subject_code.clone(),
        original_header: HeaderSummary::from(&orig_header),
        scrubbed_header: HeaderSummary::from(&scrubbed_header),
        input_sha256,
        output_sha256,
        input_bytes,
        output_bytes,
        date_shift_days: effective_shift,
        signal_headers_scrubbed,
        tal_findings_total,
        tal_findings_by_category: tal_by_cat,
        tal_records_modified,
        tal_fallback_count,
        qc: qc.finish(),
    })
}

fn scan_signal_headers(header: &EdfHeader, scanner: &PiiScanner) -> Vec<SignalHeaderFinding> {
    let mut findings = Vec::new();
    for (idx, sig) in header.signals.iter().enumerate() {
        for (field, val) in [
            ("transducer_type", sig.transducer_type.as_str()),
            ("prefiltering", sig.prefiltering.as_str()),
            ("reserved", sig.reserved.as_str()),
        ] {
            if val.trim().is_empty() {
                continue;
            }
            let matches = scanner.scan(val);
            if !matches.is_empty() {
                let mut cats: Vec<String> = matches
                    .iter()
                    .map(|m| format!("{:?}", m.category))
                    .collect();
                cats.sort();
                cats.dedup();
                findings.push(SignalHeaderFinding {
                    signal_index: idx,
                    channel_label: sig.label.clone(),
                    field: field.to_string(),
                    categories: cats,
                });
            } else if field == "reserved" {
                findings.push(SignalHeaderFinding {
                    signal_index: idx,
                    channel_label: sig.label.clone(),
                    field: field.to_string(),
                    categories: vec!["NonEmptyReserved".to_string()],
                });
            }
        }
    }
    findings
}

fn build_scrubbed_header(
    orig: &EdfHeader,
    config: &DeidConfig,
    scanner: &PiiScanner,
) -> (EdfHeader, Option<i64>, usize) {
    let mut scrubbed = orig.clone();
    let safe_code = sanitize_edf_token(&config.subject_code);

    let effective_shift = config.date_shift_days.or_else(|| {
        config
            .date_shift_seed
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|seed| deterministic_date_shift_days(&safe_code, seed))
    });

    let new_date = if let Some(shift) = effective_shift {
        CivilDate::parse_edf_short(&orig.start_date)
            .map(|d| d.shift_days(shift))
            .unwrap_or(CivilDate {
                year: 1985,
                month: 1,
                day: 1,
            })
    } else {
        CivilDate {
            year: 1985,
            month: 1,
            day: 1,
        }
    };

    scrubbed.patient_id = format!("{safe_code} X X X");
    scrubbed.recording_id = format!("Startdate {} X X X", new_date.format_edf_plus());
    scrubbed.start_date = new_date.format_edf_short();
    if !config.keep_start_time {
        scrubbed.start_time = "00.00.00".to_string();
    }

    let mut signal_headers_scrubbed = 0usize;
    if config.scrub_signal_headers {
        let normalized_main_reserved = if scrubbed.reserved.starts_with("EDF+C") {
            "EDF+C"
        } else if scrubbed.reserved.starts_with("EDF+D") {
            "EDF+D"
        } else if scrubbed.reserved.starts_with("BDF+C") {
            "BDF+C"
        } else if scrubbed.reserved.starts_with("BDF+D") {
            "BDF+D"
        } else {
            ""
        };
        if scrubbed.reserved != normalized_main_reserved {
            scrubbed.reserved = normalized_main_reserved.to_string();
            signal_headers_scrubbed += 1;
        }

        for sig in &mut scrubbed.signals {
            if !sig.reserved.trim().is_empty() {
                sig.reserved.clear();
                signal_headers_scrubbed += 1;
            }
            let t_matches = scanner.scan(&sig.transducer_type);
            if !t_matches.is_empty() {
                sig.transducer_type = scanner.redact_readable(&sig.transducer_type, &t_matches);
                signal_headers_scrubbed += 1;
            }
            let p_matches = scanner.scan(&sig.prefiltering);
            if !p_matches.is_empty() {
                sig.prefiltering = scanner.redact_readable(&sig.prefiltering, &p_matches);
                signal_headers_scrubbed += 1;
            }
        }
    }

    (scrubbed, effective_shift, signal_headers_scrubbed)
}

fn sanitize_edf_token(token: &str) -> String {
    let s: String = token
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        "SUBJ".to_string()
    } else {
        s
    }
}

/// Format an IRB mapping CSV (header + rows) from `(source_name, output_name, report)` tuples.
pub fn format_audit_csv(rows: &[(String, String, DeidReport)]) -> String {
    let mut out = String::from(
        "source_file,output_file,subject_code,original_patient_id,original_start_date,scrubbed_start_date,date_shift_days,tal_redactions,qc_status,input_sha256,output_sha256\n",
    );
    for (src, dst, r) in rows {
        let shift = r
            .date_shift_days
            .map_or_else(String::new, |d| d.to_string());
        let line = format!(
            "{},{},{},{},{},{},{},{},{:?},{},{}\n",
            csv_escape(src),
            csv_escape(dst),
            csv_escape(&r.subject_code),
            csv_escape(&r.original_header.patient_id),
            csv_escape(&r.original_header.start_date),
            csv_escape(&r.scrubbed_header.start_date),
            shift,
            r.tal_findings_total,
            r.qc.overall_status,
            r.input_sha256,
            r.output_sha256,
        );
        out.push_str(&line);
    }
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub(crate) fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool> {
    if buf.is_empty() {
        return Ok(false);
    }
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(EdfError::InvalidFormat(format!(
                "truncated data record: read {filled} of {} bytes",
                buf.len()
            )));
        }
        filled += n;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use crate::header::{SignalHeader, MAIN_HEADER_BYTES, SIGNAL_HEADER_BYTES};

    use super::*;

    #[test]
    fn test_deterministic_date_shift_is_reproducible_and_bounded() {
        let s1 = deterministic_date_shift_days("TW-SLEEP-001", "irb-secret-2026");
        let s2 = deterministic_date_shift_days("TW-SLEEP-001", "irb-secret-2026");
        let s_other = deterministic_date_shift_days("TW-SLEEP-002", "irb-secret-2026");

        assert_eq!(s1, s2);
        assert!((-365..=-30).contains(&s1));
        assert!((-365..=-30).contains(&s_other));
        assert_ne!(s1, s_other);
    }

    #[test]
    fn test_scrub_signal_headers_clears_reserved_and_embedded_pii() {
        let header = EdfHeader {
            format: FileFormat::Edf,
            version: "0".into(),
            patient_id: "TW998877 M 15-MAY-1982 Chen_XiaoMing".into(),
            recording_id: "Startdate 15-NOV-2025 PSG-2025-881 Tech_Lin".into(),
            start_date: "15.11.25".into(),
            start_time: "22.30.00".into(),
            header_bytes: MAIN_HEADER_BYTES + SIGNAL_HEADER_BYTES,
            reserved: "EDF+C HOSP-SN9988".into(),
            num_records: 1,
            record_duration: 1.0,
            signals: vec![SignalHeader {
                label: "EEG F3-M2".into(),
                transducer_type: "AgAgCl Tech_Lin MRN:884120".into(),
                physical_dimension: "uV".into(),
                physical_min: -500.0,
                physical_max: 500.0,
                digital_min: -32768,
                digital_max: 32767,
                prefiltering: "HP:0.3Hz LP:70Hz".into(),
                samples_per_record: 4,
                reserved: "SN-DEVICE-12345".into(),
            }],
        };
        let mut raw = header.to_bytes();
        raw.extend_from_slice(&[0u8; 8]);

        let inspect = inspect_stream(Cursor::new(&raw), &[]).unwrap();
        assert!(inspect.signal_header_findings.len() >= 2);

        let cfg = DeidConfig {
            subject_code: "TW-DEEP-001".into(),
            date_shift_seed: Some("seed-2026".into()),
            scrub_signal_headers: true,
            ..Default::default()
        };
        let mut clean = Vec::new();
        let rep = deidentify_stream(Cursor::new(&raw), &mut clean, &cfg).unwrap();
        assert!(rep.signal_headers_scrubbed >= 3);
        assert!(rep.date_shift_days.is_some());

        let parsed = EdfHeader::read_from(&mut Cursor::new(&clean)).unwrap();
        assert_eq!(parsed.reserved, "EDF+C");
        assert!(parsed.signals[0].reserved.is_empty());
        assert!(!parsed.signals[0].transducer_type.contains("Tech_Lin"));
        assert!(!parsed.signals[0].transducer_type.contains("884120"));
        assert_eq!(parsed.signals[0].prefiltering, "HP:0.3Hz LP:70Hz");
    }
}
