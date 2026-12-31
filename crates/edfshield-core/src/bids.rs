use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::deid::read_exact_or_eof;
use crate::error::Result;
use crate::header::{EdfHeader, FileFormat};
use crate::qc::{QcStatus, SignalQcReport};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BidsEvent {
    pub onset: f64,
    pub duration: Option<f64>,
    pub trial_type: String,
}

#[derive(Debug, Clone)]
pub struct BidsExportPaths {
    pub dataset_description: PathBuf,
    pub data_file: PathBuf,
    pub channels_tsv: PathBuf,
    pub events_tsv: PathBuf,
    pub eeg_json: PathBuf,
}

/// Sanitize an arbitrary string into a BIDS-compliant alphanumeric entity label.
pub fn sanitize_bids_label(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if cleaned.is_empty() {
        "UNKNOWN".to_string()
    } else {
        cleaned
    }
}

/// Build the relative BIDS directory and filename stem (without `_eeg.<ext>`).
pub fn bids_stem(
    subject_code: &str,
    session: Option<&str>,
    task: &str,
    run: Option<usize>,
) -> (PathBuf, String) {
    let sub = sanitize_bids_label(subject_code);
    let task_clean = sanitize_bids_label(task);
    let mut dir = PathBuf::from(format!("sub-{sub}"));
    let mut stem = format!("sub-{sub}");

    if let Some(ses) = session.filter(|s| !s.trim().is_empty()) {
        let ses_clean = sanitize_bids_label(ses);
        dir.push(format!("ses-{ses_clean}"));
        let _ = write!(stem, "_ses-{ses_clean}");
    }
    dir.push("eeg");
    let _ = write!(stem, "_task-{task_clean}");

    if let Some(r) = run {
        let _ = write!(stem, "_run-{r:02}");
    }

    (dir, stem)
}

/// Compute the target BIDS EEG data file path inside `bids_root`.
pub fn bids_data_file_path(
    bids_root: &Path,
    subject_code: &str,
    session: Option<&str>,
    task: &str,
    run: Option<usize>,
    format: FileFormat,
) -> PathBuf {
    let (rel_dir, stem) = bids_stem(subject_code, session, task, run);
    let ext = match format {
        FileFormat::Bdf => "bdf",
        FileFormat::Edf => "edf",
    };
    bids_root.join(rel_dir).join(format!("{stem}_eeg.{ext}"))
}

pub fn format_bids_dataset_description(dataset_name: &str) -> String {
    format!(
        concat!(
            "{{\n",
            "  \"Name\": \"{}\",\n",
            "  \"BIDSVersion\": \"1.9.0\",\n",
            "  \"DatasetType\": \"raw\",\n",
            "  \"GeneratedBy\": [\n",
            "    {{\n",
            "      \"Name\": \"EDFShield\",\n",
            "      \"Version\": \"{}\"\n",
            "    }}\n",
            "  ]\n",
            "}}\n"
        ),
        escape_json_str(dataset_name),
        escape_json_str(env!("CARGO_PKG_VERSION")),
    )
}

pub fn format_bids_channels_tsv(header: &EdfHeader, qc: &SignalQcReport) -> String {
    let mut out =
        String::from("name\ttype\tunits\tsampling_frequency\tlow_cutoff\thigh_cutoff\tstatus\n");
    let mut qc_iter = qc.channels.iter();

    for sig in &header.signals {
        if sig.is_annotation() {
            continue;
        }
        let ch_qc = qc_iter.next();
        let ch_type = classify_bids_channel_type(&sig.label);
        let units = if sig.physical_dimension.trim().is_empty() {
            "n/a"
        } else {
            sig.physical_dimension.trim()
        };
        let fs = sig.sample_rate(header.record_duration);
        let (low_cut, high_cut) = parse_prefilter_cutoffs(&sig.prefiltering);
        let status = match ch_qc.map(|c| c.status) {
            Some(QcStatus::Fail) => "bad",
            _ => "good",
        };
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{:.4}\t{}\t{}\t{}",
            sanitize_tsv(&sig.label),
            ch_type,
            sanitize_tsv(units),
            fs,
            low_cut,
            high_cut,
            status
        );
    }
    out
}

pub fn format_bids_events_tsv(events: &[BidsEvent]) -> String {
    let mut out = String::from("onset\tduration\ttrial_type\n");
    for ev in events {
        let dur = ev
            .duration
            .map_or_else(|| "n/a".to_string(), |d| format!("{d:.3}"));
        let _ = writeln!(
            out,
            "{:.3}\t{}\t{}",
            ev.onset,
            dur,
            sanitize_tsv(&ev.trial_type)
        );
    }
    out
}

pub fn format_bids_eeg_json(header: &EdfHeader, qc: &SignalQcReport, task: &str) -> String {
    let mut eeg_count = 0usize;
    let mut eog_count = 0usize;
    let mut ecg_count = 0usize;
    let mut emg_count = 0usize;
    let mut misc_count = 0usize;
    let mut max_fs = 0.0f64;

    for sig in &header.signals {
        if sig.is_annotation() {
            continue;
        }
        let fs = sig.sample_rate(header.record_duration);
        if fs > max_fs {
            max_fs = fs;
        }
        match classify_bids_channel_type(&sig.label) {
            "EEG" => eeg_count += 1,
            "EOG" => eog_count += 1,
            "ECG" => ecg_count += 1,
            "EMG" => emg_count += 1,
            _ => misc_count += 1,
        }
    }

    let power_line_hz = infer_power_line_frequency(qc);
    let rec_type = if header.reserved.starts_with("EDF+D") || header.reserved.starts_with("BDF+D") {
        "discontinuous"
    } else {
        "continuous"
    };

    let task_name = sanitize_bids_label(task);
    format!(
        concat!(
            "{{\n",
            "  \"TaskName\": \"{}\",\n",
            "  \"SamplingFrequency\": {},\n",
            "  \"PowerLineFrequency\": {},\n",
            "  \"EEGReference\": \"n/a\",\n",
            "  \"SoftwareFilters\": \"n/a\",\n",
            "  \"RecordingDuration\": {},\n",
            "  \"RecordingType\": \"{}\",\n",
            "  \"EEGChannelCount\": {},\n",
            "  \"EOGChannelCount\": {},\n",
            "  \"ECGChannelCount\": {},\n",
            "  \"EMGChannelCount\": {},\n",
            "  \"MiscChannelCount\": {}\n",
            "}}\n"
        ),
        escape_json_str(&task_name),
        max_fs,
        power_line_hz,
        qc.duration_seconds,
        rec_type,
        eeg_count,
        eog_count,
        ecg_count,
        emg_count,
        misc_count,
    )
}

/// Extract non-empty TAL annotation events from a (de-identified) EDF+/BDF+ stream.
pub fn extract_bids_events_from_stream<R: Read>(
    mut reader: R,
) -> Result<(EdfHeader, Vec<BidsEvent>)> {
    let header = EdfHeader::read_from(&mut reader)?;
    let record_size = header.record_byte_size();
    let mut record_buf = vec![0u8; record_size];
    let mut events = Vec::new();
    let mut rec_idx = 0usize;

    loop {
        if header.num_records >= 0 && (rec_idx as i64) >= header.num_records {
            break;
        }
        if !read_exact_or_eof(&mut reader, &mut record_buf)? {
            break;
        }
        let fallback_onset = rec_idx as f64 * header.record_duration;
        let mut offset = 0usize;
        for sig in &header.signals {
            let nbytes = sig.bytes_per_record_for(header.format);
            if sig.is_annotation() {
                parse_tal_events(
                    &record_buf[offset..offset + nbytes],
                    fallback_onset,
                    &mut events,
                );
            }
            offset += nbytes;
        }
        rec_idx += 1;
    }

    Ok((header, events))
}

/// Write `dataset_description.json`, `_channels.tsv`, `_events.tsv`, and `_eeg.json`
/// alongside an already de-identified BIDS data file.
pub fn write_bids_sidecars(
    bids_root: &Path,
    data_file_path: &Path,
    task: &str,
    qc: &SignalQcReport,
) -> Result<BidsExportPaths> {
    fs::create_dir_all(bids_root)?;
    let dataset_description = bids_root.join("dataset_description.json");
    if !dataset_description.exists() {
        fs::write(
            &dataset_description,
            format_bids_dataset_description("EDFShield De-identified BIDS Dataset"),
        )?;
    }

    let (header, events) =
        extract_bids_events_from_stream(BufReader::new(File::open(data_file_path)?))?;

    let stem_path = data_file_path
        .to_string_lossy()
        .trim_end_matches("_eeg.edf")
        .trim_end_matches("_eeg.bdf")
        .to_string();
    let channels_tsv = PathBuf::from(format!("{stem_path}_channels.tsv"));
    let events_tsv = PathBuf::from(format!("{stem_path}_events.tsv"));
    let eeg_json = PathBuf::from(format!("{stem_path}_eeg.json"));

    fs::write(&channels_tsv, format_bids_channels_tsv(&header, qc))?;
    fs::write(&events_tsv, format_bids_events_tsv(&events))?;
    fs::write(&eeg_json, format_bids_eeg_json(&header, qc, task))?;

    Ok(BidsExportPaths {
        dataset_description,
        data_file: data_file_path.to_path_buf(),
        channels_tsv,
        events_tsv,
        eeg_json,
    })
}

fn parse_tal_events(raw_slot: &[u8], fallback_onset: f64, out: &mut Vec<BidsEvent>) {
    let mut pos = 0usize;
    while pos < raw_slot.len() {
        if raw_slot[pos] == 0 {
            break;
        }
        let end = raw_slot[pos..]
            .iter()
            .position(|&b| b == 0)
            .map_or(raw_slot.len(), |rel| pos + rel);
        let chunk = &raw_slot[pos..end];
        pos = end + 1;

        let mut parts = chunk.split(|&b| b == 0x14);
        let Some(onset_dur) = parts.next() else {
            continue;
        };
        let onset_dur_str = String::from_utf8_lossy(onset_dur);
        let mut od_split = onset_dur_str.split('\x15');
        let onset = od_split
            .next()
            .and_then(|s| s.trim().parse::<f64>().ok())
            .unwrap_or(fallback_onset);
        let duration = od_split.next().and_then(|s| s.trim().parse::<f64>().ok());

        for ann in parts {
            if ann.is_empty() {
                continue;
            }
            let text = String::from_utf8_lossy(ann).trim().to_string();
            if !text.is_empty() {
                out.push(BidsEvent {
                    onset,
                    duration,
                    trial_type: text,
                });
            }
        }
    }
}

fn classify_bids_channel_type(label: &str) -> &'static str {
    let u = label.to_ascii_uppercase();
    if u.contains("EEG") {
        "EEG"
    } else if u.contains("EOG") {
        "EOG"
    } else if u.contains("ECG") || u.contains("EKG") {
        "ECG"
    } else if u.contains("EMG") {
        "EMG"
    } else if u.contains("RESP") || u.contains("FLOW") || u.contains("THOR") || u.contains("ABDO") {
        "RESP"
    } else {
        "MISC"
    }
}

fn parse_prefilter_cutoffs(prefiltering: &str) -> (String, String) {
    let mut low = "n/a".to_string();
    let mut high = "n/a".to_string();
    for token in prefiltering.split_whitespace() {
        let upper = token.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("HP:") {
            let val = rest.trim_end_matches("HZ").trim();
            if !val.is_empty() {
                low = val.to_string();
            }
        } else if let Some(rest) = upper.strip_prefix("LP:") {
            let val = rest.trim_end_matches("HZ").trim();
            if !val.is_empty() {
                high = val.to_string();
            }
        }
    }
    (low, high)
}

fn infer_power_line_frequency(qc: &SignalQcReport) -> u32 {
    let mut sum_50 = 0.0;
    let mut sum_60 = 0.0;
    for ch in &qc.channels {
        if let Some(r50) = ch.mains_50hz_ratio {
            sum_50 += r50;
        }
        if let Some(r60) = ch.mains_60hz_ratio {
            sum_60 += r60;
        }
    }
    if sum_50 > sum_60 && sum_50 > 0.05 {
        50
    } else {
        60
    }
}

fn sanitize_tsv(s: &str) -> String {
    s.replace(['\t', '\r', '\n'], " ").trim().to_string()
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use crate::{deidentify_stream, generate_demo_psg, DeidConfig};

    use super::*;

    #[test]
    fn test_bids_stem_and_sidecar_formatting_zero_raw_pii() {
        let (dir, stem) = bids_stem("TW-SLEEP-001", Some("01"), "overnight_psg", Some(2));
        assert_eq!(dir, PathBuf::from("sub-TWSLEEP001/ses-01/eeg"));
        assert_eq!(stem, "sub-TWSLEEP001_ses-01_task-overnightpsg_run-02");

        let raw = generate_demo_psg();
        let cfg = DeidConfig {
            subject_code: "TW-SLEEP-001".into(),
            extra_terms: vec!["陳小明".into()],
            ..Default::default()
        };
        let mut clean = Vec::new();
        let rep = deidentify_stream(Cursor::new(&raw), &mut clean, &cfg).unwrap();

        let (hdr, events) = extract_bids_events_from_stream(Cursor::new(&clean)).unwrap();
        let channels_tsv = format_bids_channels_tsv(&hdr, &rep.qc);
        let events_tsv = format_bids_events_tsv(&events);
        let eeg_json = format_bids_eeg_json(&hdr, &rep.qc, "sleep");

        assert!(channels_tsv.starts_with("name\ttype\tunits\tsampling_frequency"));
        assert!(channels_tsv.contains("EEG F3-M2\tEEG\tuV\t200.0000\t0.3\t70\tbad"));
        assert!(channels_tsv.contains("EOG LOC-M2\tEOG\tuV\t50.0000\t0.3\t35\tgood"));

        assert!(events_tsv.starts_with("onset\tduration\ttrial_type\n"));
        assert!(events_tsv.contains("Sleep stage N2"));
        assert!(!events_tsv.contains("陳小明"));
        assert!(!events_tsv.contains("A123456789"));

        assert!(eeg_json.contains("\"TaskName\": \"sleep\""));
        assert!(eeg_json.contains("\"PowerLineFrequency\": 60"));
        assert!(eeg_json.contains("\"EEGChannelCount\": 2"));
        assert!(eeg_json.contains("\"EOGChannelCount\": 1"));
        assert!(eeg_json.contains("\"ECGChannelCount\": 1"));
    }
}
