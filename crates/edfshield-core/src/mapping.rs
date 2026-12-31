use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{EdfError, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchMappingRow {
    pub source_file: String,
    pub subject_code: String,
    #[serde(default)]
    pub date_shift_days: Option<i64>,
    #[serde(default)]
    pub extra_terms: Vec<String>,
}

/// Parse a batch subject mapping CSV with required columns `source_file` and `subject_code`,
/// plus optional columns `date_shift_days` and `extra_terms` (semicolon- or pipe-delimited).
pub fn parse_batch_mapping_csv(csv: &str) -> Result<Vec<BatchMappingRow>> {
    let mut lines = csv.lines().filter(|l| !l.trim().is_empty());
    let Some(header_line) = lines.next() else {
        return Err(EdfError::InvalidFormat("mapping CSV is empty".into()));
    };

    let headers: Vec<String> = parse_csv_line(header_line)?
        .into_iter()
        .map(|h| h.trim().trim_start_matches('\u{feff}').to_ascii_lowercase())
        .collect();

    let src_idx = headers
        .iter()
        .position(|h| h == "source_file")
        .ok_or_else(|| {
            EdfError::InvalidFormat("mapping CSV missing 'source_file' column".into())
        })?;
    let code_idx = headers
        .iter()
        .position(|h| h == "subject_code")
        .ok_or_else(|| {
            EdfError::InvalidFormat("mapping CSV missing 'subject_code' column".into())
        })?;
    let shift_idx = headers.iter().position(|h| h == "date_shift_days");
    let terms_idx = headers.iter().position(|h| h == "extra_terms");

    let mut rows = Vec::new();
    for (idx, line) in lines.enumerate() {
        let row_num = idx + 2;
        let cols = parse_csv_line(line)?;
        let source_file = cols
            .get(src_idx)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let subject_code = cols
            .get(code_idx)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        if source_file.is_empty() {
            return Err(EdfError::InvalidFormat(format!(
                "mapping CSV row {row_num} has empty source_file"
            )));
        }
        if subject_code.is_empty() {
            return Err(EdfError::InvalidFormat(format!(
                "mapping CSV row {row_num} has empty subject_code"
            )));
        }

        let date_shift_days = match shift_idx.and_then(|i| cols.get(i)).map(|s| s.trim()) {
            Some(s) if !s.is_empty() => Some(s.parse::<i64>().map_err(|_| {
                EdfError::InvalidFormat(format!(
                    "mapping CSV row {row_num} has invalid date_shift_days '{s}'"
                ))
            })?),
            _ => None,
        };

        let extra_terms = match terms_idx.and_then(|i| cols.get(i)) {
            Some(s) => s
                .split([';', '|'])
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect(),
            None => Vec::new(),
        };

        rows.push(BatchMappingRow {
            source_file,
            subject_code,
            date_shift_days,
            extra_terms,
        });
    }

    Ok(rows)
}

/// Find the mapping entry matching `path` (prefers exact path match, then filename match).
pub fn find_mapping_for_path<'a>(
    rows: &'a [BatchMappingRow],
    path: &Path,
) -> Option<&'a BatchMappingRow> {
    let path_str = path.to_string_lossy();
    if let Some(exact) = rows.iter().find(|r| r.source_file == path_str) {
        return Some(exact);
    }
    let file_name = path.file_name()?.to_string_lossy();
    rows.iter().find(|r| {
        Path::new(&r.source_file)
            .file_name()
            .is_some_and(|n| n.to_string_lossy() == file_name)
    })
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
                ',' => fields.push(std::mem::take(&mut current)),
                '"' if current.is_empty() => in_quotes = true,
                '\r' => {}
                other => current.push(other),
            }
        }
    }

    if in_quotes {
        return Err(EdfError::InvalidFormat(
            "unterminated quoted field in mapping CSV".into(),
        ));
    }

    fields.push(current);
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_batch_mapping_csv_longitudinal() {
        let csv = "\
source_file,subject_code,date_shift_days,extra_terms
visit1_chen.edf,TW-SLEEP-001,-365,\"陳小明;林技師\"
visit2_chen.edf,TW-SLEEP-001,-365,陳小明|台大醫院
visit1_wang.edf,TW-SLEEP-002,,王大明
";
        let rows = parse_batch_mapping_csv(csv).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].subject_code, "TW-SLEEP-001");
        assert_eq!(rows[0].date_shift_days, Some(-365));
        assert_eq!(rows[0].extra_terms, vec!["陳小明", "林技師"]);
        assert_eq!(rows[1].extra_terms, vec!["陳小明", "台大醫院"]);
        assert_eq!(rows[2].date_shift_days, None);

        let found = find_mapping_for_path(&rows, Path::new("/tmp/raw/visit2_chen.edf")).unwrap();
        assert_eq!(found.subject_code, "TW-SLEEP-001");
    }

    #[test]
    fn test_parse_batch_mapping_csv_rejects_bad_shift() {
        let csv = "source_file,subject_code,date_shift_days\na.edf,SUBJ-1,notanumber\n";
        assert!(parse_batch_mapping_csv(csv).is_err());
    }
}
