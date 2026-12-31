use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{EdfError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PiiCategory {
    TaiwanId,
    TaiwanArc,
    Phone,
    Email,
    Address,
    Mrn,
    BedNumber,
    Date,
    LabeledName,
    CustomTerm,
    CustomRegex,
}

impl PiiCategory {
    pub fn redaction_tag(self) -> &'static str {
        match self {
            Self::TaiwanId => "[REDACTED_ID]",
            Self::TaiwanArc => "[REDACTED_ARC]",
            Self::Phone => "[REDACTED_PHONE]",
            Self::Email => "[REDACTED_EMAIL]",
            Self::Address => "[REDACTED_ADDR]",
            Self::Mrn => "[REDACTED_MRN]",
            Self::BedNumber => "[REDACTED_BED]",
            Self::Date => "[REDACTED_DATE]",
            Self::LabeledName => "[REDACTED_NAME]",
            Self::CustomTerm => "[REDACTED_TERM]",
            Self::CustomRegex => "[REDACTED_CUSTOM]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRegexRule {
    pub name: String,
    pub pattern: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiRulesConfig {
    #[serde(default)]
    pub extra_terms: Vec<String>,
    #[serde(default)]
    pub custom_regexes: Vec<CustomRegexRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiMatch {
    pub category: PiiCategory,
    pub start: usize,
    pub end: usize,
    pub matched_len: usize,
}

pub struct PiiScanner {
    tw_id_re: Regex,
    tw_old_arc_re: Regex,
    phone_re: Regex,
    email_re: Regex,
    labeled_addr_re: Regex,
    tw_addr_re: Regex,
    mrn_re: Regex,
    bed_re: Regex,
    roc_date_re: Regex,
    iso_date_re: Regex,
    labeled_name_re: Regex,
    extra_terms: Vec<String>,
    custom_regexes: Vec<Regex>,
}

impl PiiScanner {
    pub fn new(extra_terms: &[String]) -> Self {
        Self::with_rules(extra_terms, &[]).expect("built-in regexes are valid")
    }

    pub fn with_rules(extra_terms: &[String], custom_rules: &[CustomRegexRule]) -> Result<Self> {
        let mut cleaned_terms: Vec<String> = extra_terms
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| s.chars().count() >= 2)
            .collect();
        // Match longer terms first
        cleaned_terms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        cleaned_terms.dedup();

        let mut compiled_custom = Vec::with_capacity(custom_rules.len());
        for rule in custom_rules {
            let re = Regex::new(&rule.pattern).map_err(|e| {
                EdfError::InvalidFormat(format!("invalid custom PII regex '{}': {e}", rule.name))
            })?;
            compiled_custom.push(re);
        }

        Ok(Self {
            tw_id_re: Regex::new(r"[A-Za-z][1289]\d{8}").expect("valid tw_id regex"),
            tw_old_arc_re: Regex::new(r"[A-Za-z][A-Da-d]\d{8}").expect("valid tw_old_arc regex"),
            phone_re: Regex::new(
                r"(?:09\d{2}[-\s]?\d{3}[-\s]?\d{3}|\(0[2-8]\)\s?\d{3,4}[-\s]?\d{4}|0[2-8]-\d{3,4}-\d{4})",
            )
            .expect("valid phone regex"),
            email_re: Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
                .expect("valid email regex"),
            labeled_addr_re: Regex::new(
                r"(?i)(?:地址|住址|院所|醫院|Address|Hospital)\s*[:：]\s*([^\s,，;；]+)",
            )
            .expect("valid labeled_addr regex"),
            tw_addr_re: Regex::new(
                r"[\p{Han}]{2,3}[縣市][\p{Han}]{1,3}[區鄉鎮市][\p{Han}0-9]{1,12}[路街道段巷弄號樓]+(?:[0-9之\-]+[號樓室]?)*",
            )
            .expect("valid tw_addr regex"),
            mrn_re: Regex::new(
                r"(?i)(?:病歷號|病歷號碼|MRN|Chart\s*No\.?|Patient\s*ID)\s*[:：#]?\s*([A-Za-z0-9][A-Za-z0-9\-]{3,15})",
            )
            .expect("valid mrn regex"),
            bed_re: Regex::new(
                r"(?i)(?:床號|病床|病房|Bed|Room)\s*[:：#]?\s*([A-Za-z0-9][A-Za-z0-9\-]{0,11})",
            )
            .expect("valid bed regex"),
            roc_date_re: Regex::new(r"民國\s*\d{2,3}\s*年\s*\d{1,2}\s*月\s*\d{1,2}\s*日")
                .expect("valid roc_date regex"),
            iso_date_re: Regex::new(r"(?:19|20)\d{2}[-/.]\d{1,2}[-/.]\d{1,2}")
                .expect("valid iso_date regex"),
            labeled_name_re: Regex::new(
                r"(?i)(?:姓名|病患|患者|病人|Name|Patient)\s*[:：]\s*([\p{Han}]{2,4}|[A-Za-z][A-Za-z._-]{1,28})",
            )
            .expect("valid labeled_name regex"),
            extra_terms: cleaned_terms,
            custom_regexes: compiled_custom,
        })
    }

    /// Scan `text` for all non-overlapping PII spans sorted by byte offset.
    pub fn scan(&self, text: &str) -> Vec<PiiMatch> {
        let mut raw_matches: Vec<PiiMatch> = Vec::new();

        // 1. Taiwan National ID & New ARC (with MOI checksum validation)
        for m in self.tw_id_re.find_iter(text) {
            if !is_alnum_boundary(text, m.start(), m.end()) {
                continue;
            }
            let s = m.as_str();
            if is_valid_tw_national_id_or_new_arc(s) {
                let second = s.as_bytes()[1];
                let category = if second == b'8' || second == b'9' {
                    PiiCategory::TaiwanArc
                } else {
                    PiiCategory::TaiwanId
                };
                raw_matches.push(PiiMatch {
                    category,
                    start: m.start(),
                    end: m.end(),
                    matched_len: m.end() - m.start(),
                });
            }
        }

        // 2. Taiwan Old ARC (with MOI checksum validation)
        for m in self.tw_old_arc_re.find_iter(text) {
            if !is_alnum_boundary(text, m.start(), m.end()) {
                continue;
            }
            if is_valid_tw_old_arc(m.as_str()) {
                raw_matches.push(PiiMatch {
                    category: PiiCategory::TaiwanArc,
                    start: m.start(),
                    end: m.end(),
                    matched_len: m.end() - m.start(),
                });
            }
        }

        // 3. Phone numbers
        for m in self.phone_re.find_iter(text) {
            if is_digit_boundary(text, m.start(), m.end()) {
                raw_matches.push(PiiMatch {
                    category: PiiCategory::Phone,
                    start: m.start(),
                    end: m.end(),
                    matched_len: m.end() - m.start(),
                });
            }
        }

        // 4. Email addresses
        for m in self.email_re.find_iter(text) {
            raw_matches.push(PiiMatch {
                category: PiiCategory::Email,
                start: m.start(),
                end: m.end(),
                matched_len: m.end() - m.start(),
            });
        }

        // 5. Labeled Address / Hospital & Taiwan street addresses
        for cap in self.labeled_addr_re.captures_iter(text) {
            if let Some(val) = cap.get(1) {
                raw_matches.push(PiiMatch {
                    category: PiiCategory::Address,
                    start: val.start(),
                    end: val.end(),
                    matched_len: val.end() - val.start(),
                });
            }
        }
        for m in self.tw_addr_re.find_iter(text) {
            raw_matches.push(PiiMatch {
                category: PiiCategory::Address,
                start: m.start(),
                end: m.end(),
                matched_len: m.end() - m.start(),
            });
        }

        // 6. Labeled MRN (redact the captured value)
        for cap in self.mrn_re.captures_iter(text) {
            if let Some(val) = cap.get(1) {
                raw_matches.push(PiiMatch {
                    category: PiiCategory::Mrn,
                    start: val.start(),
                    end: val.end(),
                    matched_len: val.end() - val.start(),
                });
            }
        }

        // 7. Labeled Bed / Room number
        for cap in self.bed_re.captures_iter(text) {
            if let Some(val) = cap.get(1) {
                raw_matches.push(PiiMatch {
                    category: PiiCategory::BedNumber,
                    start: val.start(),
                    end: val.end(),
                    matched_len: val.end() - val.start(),
                });
            }
        }

        // 8. ROC & Western dates
        for m in self.roc_date_re.find_iter(text) {
            raw_matches.push(PiiMatch {
                category: PiiCategory::Date,
                start: m.start(),
                end: m.end(),
                matched_len: m.end() - m.start(),
            });
        }
        for m in self.iso_date_re.find_iter(text) {
            if is_digit_boundary(text, m.start(), m.end()) {
                raw_matches.push(PiiMatch {
                    category: PiiCategory::Date,
                    start: m.start(),
                    end: m.end(),
                    matched_len: m.end() - m.start(),
                });
            }
        }

        // 9. Labeled Chinese/English name
        for cap in self.labeled_name_re.captures_iter(text) {
            if let Some(val) = cap.get(1) {
                raw_matches.push(PiiMatch {
                    category: PiiCategory::LabeledName,
                    start: val.start(),
                    end: val.end(),
                    matched_len: val.end() - val.start(),
                });
            }
        }

        // 10. Dynamic extra terms (case-insensitive for ASCII, exact for UTF-8)
        if !self.extra_terms.is_empty() {
            let text_lower = text.to_lowercase();
            let same_byte_mapping = text_lower.len() == text.len();
            for term in &self.extra_terms {
                if term.is_ascii() && same_byte_mapping {
                    let needle = term.to_lowercase();
                    let mut search_from = 0;
                    while let Some(pos) = text_lower[search_from..].find(&needle) {
                        let start = search_from + pos;
                        let end = start + needle.len();
                        if text.is_char_boundary(start) && text.is_char_boundary(end) {
                            raw_matches.push(PiiMatch {
                                category: PiiCategory::CustomTerm,
                                start,
                                end,
                                matched_len: end - start,
                            });
                        }
                        search_from = end;
                    }
                } else {
                    let mut search_from = 0;
                    while let Some(pos) = text[search_from..].find(term.as_str()) {
                        let start = search_from + pos;
                        let end = start + term.len();
                        raw_matches.push(PiiMatch {
                            category: PiiCategory::CustomTerm,
                            start,
                            end,
                            matched_len: end - start,
                        });
                        search_from = end;
                    }
                }
            }
        }

        // 11. User-supplied custom regex rules
        for re in &self.custom_regexes {
            for m in re.find_iter(text) {
                if m.end() > m.start() {
                    raw_matches.push(PiiMatch {
                        category: PiiCategory::CustomRegex,
                        start: m.start(),
                        end: m.end(),
                        matched_len: m.end() - m.start(),
                    });
                }
            }
        }

        // Sort by start ascending, then longest match first, and drop overlapping spans
        raw_matches.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));
        let mut merged: Vec<PiiMatch> = Vec::with_capacity(raw_matches.len());
        for m in raw_matches {
            if let Some(last) = merged.last() {
                if m.start < last.end {
                    continue;
                }
            }
            merged.push(m);
        }
        merged
    }

    /// Replace PII spans with readable tags (e.g. `[REDACTED_ID]`).
    pub fn redact_readable(&self, text: &str, matches: &[PiiMatch]) -> String {
        if matches.is_empty() {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for m in matches {
            out.push_str(&text[cursor..m.start]);
            out.push_str(m.category.redaction_tag());
            cursor = m.end;
        }
        out.push_str(&text[cursor..]);
        out
    }

    /// Replace PII spans with `*` repeated to match exact UTF-8 byte length (zero byte shift).
    pub fn redact_equal_bytes(&self, text: &str, matches: &[PiiMatch]) -> String {
        if matches.is_empty() {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for m in matches {
            out.push_str(&text[cursor..m.start]);
            let byte_len = m.end - m.start;
            for _ in 0..byte_len {
                out.push('*');
            }
            cursor = m.end;
        }
        out.push_str(&text[cursor..]);
        debug_assert_eq!(out.len(), text.len());
        out
    }
}

fn moi_letter_code(ch: u8) -> Option<u32> {
    match ch.to_ascii_uppercase() {
        b'A' => Some(10),
        b'B' => Some(11),
        b'C' => Some(12),
        b'D' => Some(13),
        b'E' => Some(14),
        b'F' => Some(15),
        b'G' => Some(16),
        b'H' => Some(17),
        b'I' => Some(34),
        b'J' => Some(18),
        b'K' => Some(19),
        b'L' => Some(20),
        b'M' => Some(21),
        b'N' => Some(22),
        b'O' => Some(35),
        b'P' => Some(23),
        b'Q' => Some(24),
        b'R' => Some(25),
        b'S' => Some(26),
        b'T' => Some(27),
        b'U' => Some(28),
        b'V' => Some(29),
        b'W' => Some(32),
        b'X' => Some(30),
        b'Y' => Some(31),
        b'Z' => Some(33),
        _ => None,
    }
}

/// Official Taiwan MOI checksum for National ID (`[A-Z][12]\d{8}`) and New ARC (`[A-Z][89]\d{8}`).
pub fn is_valid_tw_national_id_or_new_arc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 {
        return false;
    }
    let Some(c) = moi_letter_code(b[0]) else {
        return false;
    };
    if !matches!(b[1], b'1' | b'2' | b'8' | b'9') {
        return false;
    }
    let weights = [8u32, 7, 6, 5, 4, 3, 2, 1, 1];
    let mut total = (c / 10) + (c % 10) * 9;
    for (idx, &w) in weights.iter().enumerate() {
        let d = b[idx + 1];
        if !d.is_ascii_digit() {
            return false;
        }
        total += u32::from(d - b'0') * w;
    }
    total % 10 == 0
}

/// Official Taiwan MOI checksum for Old ARC (`[A-Z][A-D]\d{8}`).
pub fn is_valid_tw_old_arc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 {
        return false;
    }
    let Some(c1) = moi_letter_code(b[0]) else {
        return false;
    };
    let Some(c2) = moi_letter_code(b[1]) else {
        return false;
    };
    if !matches!(b[1].to_ascii_uppercase(), b'A'..=b'D') {
        return false;
    }
    let weights = [7u32, 6, 5, 4, 3, 2, 1, 1];
    let mut total = (c1 / 10) + (c1 % 10) * 9 + (c2 % 10) * 8;
    for (idx, &w) in weights.iter().enumerate() {
        let d = b[idx + 2];
        if !d.is_ascii_digit() {
            return false;
        }
        total += u32::from(d - b'0') * w;
    }
    total % 10 == 0
}

fn is_alnum_boundary(text: &str, start: usize, end: usize) -> bool {
    let prev_ok = text[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_ascii_alphanumeric());
    let next_ok = text[end..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_ascii_alphanumeric());
    prev_ok && next_ok
}

fn is_digit_boundary(text: &str, start: usize, end: usize) -> bool {
    let prev_ok = text[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_ascii_digit());
    let next_ok = text[end..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_ascii_digit());
    prev_ok && next_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tw_id_checksum() {
        assert!(is_valid_tw_national_id_or_new_arc("A123456789"));
        assert!(!is_valid_tw_national_id_or_new_arc("A123456780"));
        assert!(is_valid_tw_national_id_or_new_arc("A800000014"));
        assert!(is_valid_tw_old_arc("AC01234567"));
    }

    #[test]
    fn test_scanner_clinical_note() {
        let scanner = PiiScanner::new(&["陳小明".to_string(), "Tech_Lin".to_string()]);
        let note = "姓名:陳小明 身分證A123456789 假編號A123456780 病歷號:MRN-884120 電話:0912-345-678 床號:5B-02 技師Tech_Lin";
        let matches = scanner.scan(note);
        let cats: Vec<PiiCategory> = matches.iter().map(|m| m.category).collect();
        assert!(cats.contains(&PiiCategory::TaiwanId));
        assert!(cats.contains(&PiiCategory::Mrn));
        assert!(cats.contains(&PiiCategory::Phone));
        assert!(cats.contains(&PiiCategory::BedNumber));
        assert!(cats.contains(&PiiCategory::CustomTerm));

        let redacted = scanner.redact_readable(note, &matches);
        assert!(!redacted.contains("陳小明"));
        assert!(!redacted.contains("A123456789"));
        assert!(redacted.contains("A123456780")); // invalid checksum ignored
        assert!(!redacted.contains("MRN-884120"));
        assert!(!redacted.contains("0912-345-678"));
        assert!(!redacted.contains("5B-02"));
        assert!(!redacted.contains("Tech_Lin"));

        let eq = scanner.redact_equal_bytes(note, &matches);
        assert_eq!(eq.len(), note.len());
    }

    #[test]
    fn test_scanner_email_address_and_custom_regex() {
        let custom = vec![CustomRegexRule {
            name: "ward_badge".into(),
            pattern: r"NTUH-SLEEP-\d{4}".into(),
        }];
        let scanner = PiiScanner::with_rules(&[], &custom).unwrap();
        let note =
            "聯絡 chen.ming@hospital.org.tw 地址:台北市中正區中山南路7號 編號 NTUH-SLEEP-4021";
        let matches = scanner.scan(note);
        let cats: Vec<PiiCategory> = matches.iter().map(|m| m.category).collect();
        assert!(cats.contains(&PiiCategory::Email));
        assert!(cats.contains(&PiiCategory::Address));
        assert!(cats.contains(&PiiCategory::CustomRegex));

        let redacted = scanner.redact_readable(note, &matches);
        assert!(!redacted.contains("chen.ming@hospital.org.tw"));
        assert!(!redacted.contains("中山南路7號"));
        assert!(!redacted.contains("NTUH-SLEEP-4021"));
    }

    #[test]
    fn test_scanner_rejects_invalid_custom_regex() {
        let bad = vec![CustomRegexRule {
            name: "broken".into(),
            pattern: "[unclosed".into(),
        }];
        assert!(PiiScanner::with_rules(&[], &bad).is_err());
    }
}
