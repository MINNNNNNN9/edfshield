use crate::error::{EdfError, Result};

const MONTHS: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CivilDate {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

impl CivilDate {
    pub fn new(year: i32, month: u8, day: u8) -> Result<Self> {
        if !(1..=12).contains(&month) {
            return Err(EdfError::InvalidDate(format!(
                "month out of range: {month}"
            )));
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(EdfError::InvalidDate(format!(
                "day out of range: {year}-{month:02}-{day:02}"
            )));
        }
        Ok(Self { year, month, day })
    }

    /// Parse EDF 8-byte start date (`dd.mm.yy`) using the EDF+ 1985–2084 window.
    pub fn parse_edf_short(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() != 3 {
            return Err(EdfError::InvalidDate(format!(
                "expected dd.mm.yy, got '{trimmed}'"
            )));
        }
        let day: u8 = parts[0]
            .parse()
            .map_err(|_| EdfError::InvalidDate(format!("invalid day in '{trimmed}'")))?;
        let month: u8 = parts[1]
            .parse()
            .map_err(|_| EdfError::InvalidDate(format!("invalid month in '{trimmed}'")))?;
        let yy: i32 = parts[2]
            .parse()
            .map_err(|_| EdfError::InvalidDate(format!("invalid year in '{trimmed}'")))?;
        if !(0..=99).contains(&yy) {
            return Err(EdfError::InvalidDate(format!(
                "2-digit year out of range: {yy}"
            )));
        }
        // EDF+ clipping window: 85..=99 -> 1985..=1999, 00..=84 -> 2000..=2084
        let year = if yy >= 85 { 1900 + yy } else { 2000 + yy };
        Self::new(year, month, day)
    }

    /// Parse EDF+ long date (`dd-MMM-yyyy`, e.g., `15-MAY-1982`).
    pub fn parse_edf_plus(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() != 3 {
            return Err(EdfError::InvalidDate(format!(
                "expected dd-MMM-yyyy, got '{trimmed}'"
            )));
        }
        let day: u8 = parts[0]
            .parse()
            .map_err(|_| EdfError::InvalidDate(format!("invalid day in '{trimmed}'")))?;
        let m_upper = parts[1].to_ascii_uppercase();
        let month = MONTHS
            .iter()
            .position(|&m| m == m_upper)
            .map(|idx| (idx + 1) as u8)
            .ok_or_else(|| EdfError::InvalidDate(format!("invalid month in '{trimmed}'")))?;
        let year: i32 = parts[2]
            .parse()
            .map_err(|_| EdfError::InvalidDate(format!("invalid year in '{trimmed}'")))?;
        Self::new(year, month, day)
    }

    /// Shift date by `delta_days` (can be negative or positive) using Howard Hinnant's algorithm.
    pub fn shift_days(self, delta_days: i64) -> Self {
        let days = days_from_civil(self.year, self.month, self.day) + delta_days;
        let (y, m, d) = civil_from_days(days);
        Self {
            year: y,
            month: m,
            day: d,
        }
    }

    /// Format as EDF `dd.mm.yy` (clamping to `01.01.85` if outside 1985–2084).
    pub fn format_edf_short(self) -> String {
        let d = if (1985..=2084).contains(&self.year) {
            self
        } else {
            Self {
                year: 1985,
                month: 1,
                day: 1,
            }
        };
        format!("{:02}.{:02}.{:02}", d.day, d.month, d.year % 100)
    }

    /// Format as EDF+ `dd-MMM-yyyy`.
    pub fn format_edf_plus(self) -> String {
        let m = MONTHS[(self.month.saturating_sub(1)) as usize];
        format!("{:02}-{m}-{:04}", self.day, self.year)
    }
}

pub fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

pub fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's algorithm: days since 1970-01-01.
pub fn days_from_civil(y: i32, m: u8, d: u8) -> i64 {
    let y = i64::from(y) - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_i = i64::from(m);
    let doy = (153 * (m_i + if m_i > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's inverse algorithm: civil date from days since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u8, d as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hinnant_roundtrip_and_leap() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        let d = CivilDate::new(2024, 2, 29).unwrap();
        assert_eq!(d.shift_days(1), CivilDate::new(2024, 3, 1).unwrap());
        assert_eq!(d.shift_days(-365), CivilDate::new(2023, 3, 1).unwrap());
    }

    #[test]
    fn test_edf_short_window() {
        let d1 = CivilDate::parse_edf_short("15.11.25").unwrap();
        assert_eq!(d1, CivilDate::new(2025, 11, 15).unwrap());
        assert_eq!(d1.shift_days(-365).format_edf_short(), "15.11.24");

        let d2 = CivilDate::parse_edf_short("01.01.85").unwrap();
        assert_eq!(d2, CivilDate::new(1985, 1, 1).unwrap());
        assert_eq!(d2.format_edf_plus(), "01-JAN-1985");
    }

    #[test]
    fn test_edf_plus_parse() {
        let d = CivilDate::parse_edf_plus("15-NOV-2025").unwrap();
        assert_eq!(d, CivilDate::new(2025, 11, 15).unwrap());
        assert_eq!(d.format_edf_plus(), "15-NOV-2025");
    }
}
