use serde::{Deserialize, Serialize};

use crate::pii::{PiiCategory, PiiScanner};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TalFinding {
    pub record_index: usize,
    pub onset: String,
    pub category: PiiCategory,
    pub used_equal_byte_fallback: bool,
}

#[derive(Debug, Clone)]
pub struct TalSlotOutcome {
    pub bytes: Vec<u8>,
    pub findings: Vec<TalFinding>,
    pub modified: bool,
}

/// Inspect or redact a single EDF+ Annotations (TAL) signal slot in a data record.
///
/// Guarantees:
/// - `outcome.bytes.len() == raw_slot.len()` ALWAYS (zero byte-offset shift).
/// - Timekeeping TAL onset/duration (`+onset\x14\x14`) is preserved intact.
/// - Tries readable tags (`[REDACTED_ID]`, etc.) first; if the redacted TALs exceed
///   `raw_slot.len()`, falls back to exact UTF-8 byte-length `*` masking.
pub fn process_tal_slot(
    raw_slot: &[u8],
    record_index: usize,
    scanner: &PiiScanner,
    redact: bool,
) -> TalSlotOutcome {
    let slot_len = raw_slot.len();
    let mut chunks: Vec<&[u8]> = Vec::new();
    let mut pos = 0;

    while pos < slot_len {
        if raw_slot[pos] == 0 {
            break;
        }
        let end = raw_slot[pos..]
            .iter()
            .position(|&b| b == 0)
            .map_or(slot_len, |rel| pos + rel);
        chunks.push(&raw_slot[pos..end]);
        pos = end + 1;
    }

    if chunks.is_empty() {
        return TalSlotOutcome {
            bytes: raw_slot.to_vec(),
            findings: Vec::new(),
            modified: false,
        };
    }

    let mut findings: Vec<TalFinding> = Vec::new();
    let mut readable_out: Vec<u8> = Vec::with_capacity(slot_len);
    let mut fallback_out: Vec<u8> = Vec::with_capacity(slot_len);
    let mut any_modified = false;

    for chunk in &chunks {
        let mut parts = chunk.split(|&b| b == 0x14);
        let Some(onset_bytes) = parts.next() else {
            continue;
        };
        let onset_str = String::from_utf8_lossy(onset_bytes).into_owned();
        let rest: Vec<&[u8]> = parts.collect();

        readable_out.extend_from_slice(onset_bytes);
        fallback_out.extend_from_slice(onset_bytes);

        for part in rest {
            readable_out.push(0x14);
            fallback_out.push(0x14);

            if part.is_empty() {
                continue;
            }

            let text = String::from_utf8_lossy(part);
            let matches = scanner.scan(&text);
            if matches.is_empty() {
                readable_out.extend_from_slice(part);
                fallback_out.extend_from_slice(part);
            } else {
                any_modified = true;
                for m in &matches {
                    findings.push(TalFinding {
                        record_index,
                        onset: onset_str.clone(),
                        category: m.category,
                        used_equal_byte_fallback: false,
                    });
                }
                if redact {
                    let r_text = scanner.redact_readable(&text, &matches);
                    let f_text = scanner.redact_equal_bytes(&text, &matches);
                    readable_out.extend_from_slice(r_text.as_bytes());
                    fallback_out.extend_from_slice(f_text.as_bytes());
                } else {
                    readable_out.extend_from_slice(part);
                    fallback_out.extend_from_slice(part);
                }
            }
        }

        readable_out.push(0x00);
        fallback_out.push(0x00);
    }

    if !redact || !any_modified {
        return TalSlotOutcome {
            bytes: raw_slot.to_vec(),
            findings,
            modified: false,
        };
    }

    let final_bytes = if readable_out.len() <= slot_len {
        readable_out.resize(slot_len, 0x00);
        readable_out
    } else {
        for f in &mut findings {
            f.used_equal_byte_fallback = true;
        }
        fallback_out.truncate(slot_len);
        fallback_out.resize(slot_len, 0x00);
        fallback_out
    };

    debug_assert_eq!(final_bytes.len(), slot_len);

    TalSlotOutcome {
        bytes: final_bytes,
        findings,
        modified: true,
    }
}

/// Build a valid padded TAL slot from an onset (seconds) and optional annotation texts.
pub fn encode_tal_slot(onset_sec: f64, annotations: &[&str], slot_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(slot_bytes);
    let onset_str = if (onset_sec - onset_sec.round()).abs() < 1e-6 {
        format!("+{}", onset_sec.round() as i64)
    } else {
        format!("+{onset_sec:.3}")
    };

    // Timekeeping TAL: +onset\x14\x14\x00
    out.extend_from_slice(onset_str.as_bytes());
    out.push(0x14);
    out.push(0x14);
    out.push(0x00);

    for ann in annotations {
        let mut entry = Vec::new();
        entry.extend_from_slice(onset_str.as_bytes());
        entry.push(0x14);
        entry.extend_from_slice(ann.as_bytes());
        entry.push(0x14);
        entry.push(0x00);
        if out.len() + entry.len() <= slot_bytes {
            out.extend_from_slice(&entry);
        }
    }

    out.resize(slot_bytes, 0x00);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tal_zero_shift_readable_and_fallback() {
        let scanner = PiiScanner::new(&["陳小明".to_string()]);

        // Case 1: Plenty of padding -> readable tag fits
        let slot = encode_tal_slot(10.0, &["姓名:陳小明 身分證A123456789"], 120);
        let res = process_tal_slot(&slot, 10, &scanner, true);
        assert_eq!(res.bytes.len(), 120);
        assert!(res.modified);
        let text = String::from_utf8_lossy(&res.bytes);
        assert!(text.contains("+10\x14\x14"));
        assert!(text.contains("[REDACTED_ID]"));
        assert!(!text.contains("A123456789"));
        assert!(!text.contains("陳小明"));
        assert!(!res.findings[0].used_equal_byte_fallback);

        // Case 2: Tight slot -> falls back to equal-byte `*` masking without overflow
        let tight_raw = b"+5\x14\x14\x00+5\x14ID A123456789\x14\x00";
        let res2 = process_tal_slot(tight_raw, 5, &scanner, true);
        assert_eq!(res2.bytes.len(), tight_raw.len());
        assert!(res2.modified);
        assert!(res2.findings[0].used_equal_byte_fallback);
        let text2 = String::from_utf8_lossy(&res2.bytes);
        assert!(text2.contains("ID **********"));
        assert!(!text2.contains("A123456789"));
    }
}
