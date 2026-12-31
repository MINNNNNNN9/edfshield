use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::error::{EdfError, Result};

pub const MAIN_HEADER_BYTES: usize = 256;
pub const SIGNAL_HEADER_BYTES: usize = 256;
pub const BDF_MAGIC: [u8; 8] = [0xFF, b'B', b'I', b'O', b'S', b'E', b'M', b'I'];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FileFormat {
    #[default]
    Edf,
    Bdf,
}

impl FileFormat {
    pub fn bytes_per_sample(self) -> usize {
        match self {
            Self::Edf => 2,
            Self::Bdf => 3,
        }
    }
}

/// Decode a 24-bit signed little-endian BDF sample with sign extension into `i32`.
#[inline]
pub fn decode_i24_le(b0: u8, b1: u8, b2: u8) -> i32 {
    let sign = if b2 & 0x80 != 0 { 0xFF } else { 0x00 };
    i32::from_le_bytes([b0, b1, b2, sign])
}

/// Encode a signed integer clamped to 24-bit two's complement range as 3 little-endian bytes.
#[inline]
pub fn encode_i24_le(val: i32) -> [u8; 3] {
    let clamped = val.clamp(-(1 << 23), (1 << 23) - 1);
    let b = clamped.to_le_bytes();
    [b[0], b[1], b[2]]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignalHeader {
    pub label: String,
    pub transducer_type: String,
    pub physical_dimension: String,
    pub physical_min: f64,
    pub physical_max: f64,
    pub digital_min: i32,
    pub digital_max: i32,
    pub prefiltering: String,
    pub samples_per_record: usize,
    pub reserved: String,
}

impl SignalHeader {
    pub fn is_annotation(&self) -> bool {
        matches!(self.label.trim(), "EDF Annotations" | "BDF Annotations")
    }

    pub fn bytes_per_record(&self) -> usize {
        self.samples_per_record * 2
    }

    pub fn bytes_per_record_for(&self, format: FileFormat) -> usize {
        self.samples_per_record * format.bytes_per_sample()
    }

    pub fn sample_rate(&self, record_duration_sec: f64) -> f64 {
        if record_duration_sec <= 0.0 {
            0.0
        } else {
            self.samples_per_record as f64 / record_duration_sec
        }
    }

    pub fn digital_to_physical(&self, raw: i16) -> f64 {
        self.digital_to_physical_i32(i32::from(raw))
    }

    pub fn digital_to_physical_i32(&self, raw: i32) -> f64 {
        let d_span = (self.digital_max - self.digital_min) as f64;
        if d_span.abs() < f64::EPSILON {
            return f64::from(raw);
        }
        let gain = (self.physical_max - self.physical_min) / d_span;
        self.physical_min + (f64::from(raw) - f64::from(self.digital_min)) * gain
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EdfHeader {
    #[serde(default)]
    pub format: FileFormat,
    pub version: String,
    pub patient_id: String,
    pub recording_id: String,
    pub start_date: String,
    pub start_time: String,
    pub header_bytes: usize,
    pub reserved: String,
    pub num_records: i64,
    pub record_duration: f64,
    pub signals: Vec<SignalHeader>,
}

impl EdfHeader {
    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self> {
        let mut main_buf = [0u8; MAIN_HEADER_BYTES];
        reader.read_exact(&mut main_buf)?;

        let (format, version) = if main_buf[0..8] == BDF_MAGIC {
            (FileFormat::Bdf, "BIOSEMI".to_string())
        } else {
            let v = read_ascii(&main_buf[0..8]);
            if v.trim() != "0" {
                return Err(EdfError::InvalidHeader(format!(
                    "unsupported EDF/BDF version: '{}'",
                    v.trim()
                )));
            }
            (FileFormat::Edf, v.trim().to_string())
        };

        let patient_id = read_ascii(&main_buf[8..88]);
        let recording_id = read_ascii(&main_buf[88..168]);
        let start_date = read_ascii(&main_buf[168..176]);
        let start_time = read_ascii(&main_buf[176..184]);
        let header_bytes: usize = read_ascii(&main_buf[184..192])
            .trim()
            .parse()
            .map_err(|_| EdfError::InvalidHeader("invalid header_bytes field".into()))?;
        let reserved = read_ascii(&main_buf[192..236]);
        let num_records: i64 = read_ascii(&main_buf[236..244])
            .trim()
            .parse()
            .map_err(|_| EdfError::InvalidHeader("invalid num_records field".into()))?;
        let record_duration: f64 = read_ascii(&main_buf[244..252])
            .trim()
            .parse()
            .map_err(|_| EdfError::InvalidHeader("invalid record_duration field".into()))?;
        let num_signals: usize = read_ascii(&main_buf[252..256])
            .trim()
            .parse()
            .map_err(|_| EdfError::InvalidHeader("invalid num_signals field".into()))?;

        let expected_header_bytes = MAIN_HEADER_BYTES + num_signals * SIGNAL_HEADER_BYTES;
        if header_bytes != expected_header_bytes {
            return Err(EdfError::InvalidHeader(format!(
                "header_bytes mismatch: header declares {header_bytes}, expected {expected_header_bytes}"
            )));
        }

        let mut sig_buf = vec![0u8; num_signals * SIGNAL_HEADER_BYTES];
        reader.read_exact(&mut sig_buf)?;

        let mut signals = Vec::with_capacity(num_signals);
        let labels = split_column(&sig_buf, 0, num_signals, 16);
        let transducers = split_column(&sig_buf, 16 * num_signals, num_signals, 80);
        let phys_dims = split_column(&sig_buf, 96 * num_signals, num_signals, 8);
        let phys_mins = split_column(&sig_buf, 104 * num_signals, num_signals, 8);
        let phys_maxs = split_column(&sig_buf, 112 * num_signals, num_signals, 8);
        let dig_mins = split_column(&sig_buf, 120 * num_signals, num_signals, 8);
        let dig_maxs = split_column(&sig_buf, 128 * num_signals, num_signals, 8);
        let prefilters = split_column(&sig_buf, 136 * num_signals, num_signals, 80);
        let samples = split_column(&sig_buf, 216 * num_signals, num_signals, 8);
        let sig_reserved = split_column(&sig_buf, 224 * num_signals, num_signals, 32);

        for i in 0..num_signals {
            let physical_min = phys_mins[i]
                .trim()
                .parse::<f64>()
                .map_err(|_| EdfError::InvalidHeader(format!("signal {i} invalid physical_min")))?;
            let physical_max = phys_maxs[i]
                .trim()
                .parse::<f64>()
                .map_err(|_| EdfError::InvalidHeader(format!("signal {i} invalid physical_max")))?;
            let digital_min = dig_mins[i]
                .trim()
                .parse::<i32>()
                .map_err(|_| EdfError::InvalidHeader(format!("signal {i} invalid digital_min")))?;
            let digital_max = dig_maxs[i]
                .trim()
                .parse::<i32>()
                .map_err(|_| EdfError::InvalidHeader(format!("signal {i} invalid digital_max")))?;
            let samples_per_record = samples[i].trim().parse::<usize>().map_err(|_| {
                EdfError::InvalidHeader(format!("signal {i} invalid samples_per_record"))
            })?;

            signals.push(SignalHeader {
                label: labels[i].trim_end().to_string(),
                transducer_type: transducers[i].trim_end().to_string(),
                physical_dimension: phys_dims[i].trim_end().to_string(),
                physical_min,
                physical_max,
                digital_min,
                digital_max,
                prefiltering: prefilters[i].trim_end().to_string(),
                samples_per_record,
                reserved: sig_reserved[i].trim_end().to_string(),
            });
        }

        Ok(Self {
            format,
            version,
            patient_id: patient_id.trim_end().to_string(),
            recording_id: recording_id.trim_end().to_string(),
            start_date: start_date.trim().to_string(),
            start_time: start_time.trim().to_string(),
            header_bytes,
            reserved: reserved.trim_end().to_string(),
            num_records,
            record_duration,
            signals,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let ns = self.signals.len();
        let total = MAIN_HEADER_BYTES + ns * SIGNAL_HEADER_BYTES;
        let mut out = Vec::with_capacity(total);

        if self.format == FileFormat::Bdf {
            out.extend_from_slice(&BDF_MAGIC);
        } else {
            push_padded(&mut out, &self.version, 8);
        }
        push_padded(&mut out, &self.patient_id, 80);
        push_padded(&mut out, &self.recording_id, 80);
        push_padded(&mut out, &self.start_date, 8);
        push_padded(&mut out, &self.start_time, 8);
        push_padded(&mut out, &total.to_string(), 8);
        push_padded(&mut out, &self.reserved, 44);
        push_padded(&mut out, &self.num_records.to_string(), 8);
        push_padded(&mut out, &format_edf_float(self.record_duration, 8), 8);
        push_padded(&mut out, &ns.to_string(), 4);

        for s in &self.signals {
            push_padded(&mut out, &s.label, 16);
        }
        for s in &self.signals {
            push_padded(&mut out, &s.transducer_type, 80);
        }
        for s in &self.signals {
            push_padded(&mut out, &s.physical_dimension, 8);
        }
        for s in &self.signals {
            push_padded(&mut out, &format_edf_float(s.physical_min, 8), 8);
        }
        for s in &self.signals {
            push_padded(&mut out, &format_edf_float(s.physical_max, 8), 8);
        }
        for s in &self.signals {
            push_padded(&mut out, &s.digital_min.to_string(), 8);
        }
        for s in &self.signals {
            push_padded(&mut out, &s.digital_max.to_string(), 8);
        }
        for s in &self.signals {
            push_padded(&mut out, &s.prefiltering, 80);
        }
        for s in &self.signals {
            push_padded(&mut out, &s.samples_per_record.to_string(), 8);
        }
        for s in &self.signals {
            push_padded(&mut out, &s.reserved, 32);
        }

        debug_assert_eq!(out.len(), total);
        out
    }

    pub fn write_to<W: Write>(&self, writer: &mut W) -> Result<()> {
        let bytes = self.to_bytes();
        writer.write_all(&bytes)?;
        Ok(())
    }

    pub fn is_edf_plus(&self) -> bool {
        self.reserved.starts_with("EDF+C")
            || self.reserved.starts_with("EDF+D")
            || self.reserved.starts_with("BDF+C")
            || self.reserved.starts_with("BDF+D")
    }

    pub fn is_bdf(&self) -> bool {
        self.format == FileFormat::Bdf
    }

    pub fn record_byte_size(&self) -> usize {
        self.signals
            .iter()
            .map(|s| s.bytes_per_record_for(self.format))
            .sum()
    }

    pub fn total_duration_seconds(&self) -> f64 {
        if self.num_records > 0 {
            self.num_records as f64 * self.record_duration
        } else {
            0.0
        }
    }

    /// Extract candidate PII terms (patient code, patient name, admin code, technician) from EDF/EDF+ header fields.
    pub fn extract_header_pii_terms(&self) -> Vec<String> {
        let mut terms = Vec::new();

        // EDF+/BDF+ patient_id format: <code> <sex> <birthdate> <name> [extra...]
        let p_tokens: Vec<&str> = self.patient_id.split_whitespace().collect();
        for (idx, tok) in p_tokens.iter().enumerate() {
            let t = tok.trim();
            if t.eq_ignore_ascii_case("X") || t.len() < 2 {
                continue;
            }
            // Skip single-letter sex token (M/F/X) at index 1
            if idx == 1 && t.len() == 1 {
                continue;
            }
            terms.push(t.to_string());
            if t.contains('_') {
                let spaced = t.replace('_', " ");
                if spaced.len() >= 2 {
                    terms.push(spaced);
                }
            }
        }

        // EDF+/BDF+ recording_id format: Startdate <dd-MMM-yyyy> <admincode> <technician> <equipment>
        let r_tokens: Vec<&str> = self.recording_id.split_whitespace().collect();
        for (idx, tok) in r_tokens.iter().enumerate() {
            let t = tok.trim();
            if idx == 0 && t.eq_ignore_ascii_case("Startdate") {
                continue;
            }
            if t.eq_ignore_ascii_case("X") || t.len() < 2 {
                continue;
            }
            // Indices 2 (admincode) and 3 (technician) frequently identify case/staff
            if idx == 2 || idx == 3 {
                terms.push(t.to_string());
                if t.contains('_') {
                    terms.push(t.replace('_', " "));
                }
            }
        }

        terms.sort();
        terms.dedup();
        terms
    }
}

fn read_ascii(slice: &[u8]) -> String {
    String::from_utf8_lossy(slice).into_owned()
}

fn split_column(buf: &[u8], offset: usize, count: usize, width: usize) -> Vec<String> {
    (0..count)
        .map(|i| {
            let start = offset + i * width;
            read_ascii(&buf[start..start + width])
        })
        .collect()
}

fn push_padded(out: &mut Vec<u8>, value: &str, width: usize) {
    let bytes = value.as_bytes();
    if bytes.len() >= width {
        out.extend_from_slice(&bytes[..width]);
    } else {
        out.extend_from_slice(bytes);
        out.resize(out.len() + (width - bytes.len()), b' ');
    }
}

fn format_edf_float(val: f64, max_width: usize) -> String {
    if (val - val.round()).abs() < 1e-9 && val.abs() < 1e7 {
        let s = format!("{}", val.round() as i64);
        if s.len() <= max_width {
            return s;
        }
    }
    let s = format!("{val:.4}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if trimmed.len() <= max_width {
        trimmed.to_string()
    } else {
        trimmed[..max_width].to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn test_header_roundtrip() {
        let header = EdfHeader {
            format: FileFormat::Edf,
            version: "0".into(),
            patient_id: "TW998877 M 15-MAY-1982 Chen_XiaoMing".into(),
            recording_id: "Startdate 15-NOV-2025 PSG-2025-881 Tech_Lin PSG_Alice6".into(),
            start_date: "15.11.25".into(),
            start_time: "22.30.00".into(),
            header_bytes: 512,
            reserved: "EDF+C".into(),
            num_records: 60,
            record_duration: 1.0,
            signals: vec![SignalHeader {
                label: "EEG F3-M2".into(),
                transducer_type: "AgAgCl cup".into(),
                physical_dimension: "uV".into(),
                physical_min: -500.0,
                physical_max: 500.0,
                digital_min: -32768,
                digital_max: 32767,
                prefiltering: "HP:0.3Hz LP:35Hz".into(),
                samples_per_record: 100,
                reserved: String::new(),
            }],
        };

        let bytes = header.to_bytes();
        assert_eq!(bytes.len(), 512);
        let parsed = EdfHeader::read_from(&mut Cursor::new(bytes)).unwrap();
        assert_eq!(parsed, header);

        let terms = parsed.extract_header_pii_terms();
        assert!(terms.contains(&"Chen_XiaoMing".to_string()));
        assert!(terms.contains(&"Tech_Lin".to_string()));
    }

    #[test]
    fn test_i24_sign_extension_roundtrip() {
        for v in [-(1 << 23), -123456, -1, 0, 1, 123456, (1 << 23) - 1] {
            let [b0, b1, b2] = encode_i24_le(v);
            assert_eq!(decode_i24_le(b0, b1, b2), v);
        }
    }
}
