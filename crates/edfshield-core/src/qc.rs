use serde::{Deserialize, Serialize};

use crate::header::EdfHeader;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QcStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelQc {
    pub index: usize,
    pub label: String,
    pub physical_dimension: String,
    pub sample_rate_hz: f64,
    pub total_samples: u64,
    pub flatline_ratio: f64,
    pub clipping_ratio: f64,
    pub min_physical: f64,
    pub max_physical: f64,
    pub status: QcStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalQcReport {
    pub overall_status: QcStatus,
    pub duration_seconds: f64,
    pub total_records: usize,
    pub channels: Vec<ChannelQc>,
}

struct ChannelAccumulator {
    index: usize,
    label: String,
    physical_dimension: String,
    sample_rate_hz: f64,
    digital_min: i32,
    digital_max: i32,
    physical_min: f64,
    physical_max: f64,
    total_samples: u64,
    flatline_samples: u64,
    clipping_samples: u64,
    prev_sample: Option<i16>,
    run_len: u64,
    min_digital: i16,
    max_digital: i16,
}

impl ChannelAccumulator {
    fn feed_bytes(&mut self, bytes: &[u8]) {
        // Minimum consecutive identical samples to count as electrode detachment / flatline:
        // ~0.5 seconds (at least 4 samples)
        let flatline_run_threshold = ((self.sample_rate_hz * 0.5).round() as u64).max(4);

        for &[b0, b1] in bytes.as_chunks::<2>().0 {
            let sample = i16::from_le_bytes([b0, b1]);
            self.total_samples += 1;
            if sample < self.min_digital {
                self.min_digital = sample;
            }
            if sample > self.max_digital {
                self.max_digital = sample;
            }

            let s32 = i32::from(sample);
            if s32 <= self.digital_min || s32 >= self.digital_max {
                self.clipping_samples += 1;
            }

            if self.prev_sample == Some(sample) {
                self.run_len += 1;
                if self.run_len == flatline_run_threshold {
                    self.flatline_samples += flatline_run_threshold;
                } else if self.run_len > flatline_run_threshold {
                    self.flatline_samples += 1;
                }
            } else {
                self.prev_sample = Some(sample);
                self.run_len = 1;
            }
        }
    }

    fn finish(self) -> ChannelQc {
        let total = self.total_samples.max(1) as f64;
        let flatline_ratio = (self.flatline_samples as f64 / total).min(1.0);
        let clipping_ratio = (self.clipping_samples as f64 / total).min(1.0);

        let d_span = (self.digital_max - self.digital_min) as f64;
        let to_phys = |d: i16| {
            if d_span.abs() < f64::EPSILON {
                f64::from(d)
            } else {
                let gain = (self.physical_max - self.physical_min) / d_span;
                self.physical_min + (f64::from(d) - f64::from(self.digital_min)) * gain
            }
        };

        let (min_physical, max_physical) = if self.total_samples == 0 {
            (0.0, 0.0)
        } else {
            (to_phys(self.min_digital), to_phys(self.max_digital))
        };

        let status = if flatline_ratio >= 0.15 || clipping_ratio >= 0.05 {
            QcStatus::Fail
        } else if flatline_ratio >= 0.03 || clipping_ratio >= 0.01 {
            QcStatus::Warn
        } else {
            QcStatus::Pass
        };

        ChannelQc {
            index: self.index,
            label: self.label,
            physical_dimension: self.physical_dimension,
            sample_rate_hz: self.sample_rate_hz,
            total_samples: self.total_samples,
            flatline_ratio,
            clipping_ratio,
            min_physical,
            max_physical,
            status,
        }
    }
}

pub struct StreamingQc {
    accumulators: Vec<ChannelAccumulator>,
    record_duration: f64,
    total_records: usize,
}

impl StreamingQc {
    pub fn new(header: &EdfHeader) -> Self {
        let accumulators = header
            .signals
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.is_annotation())
            .map(|(index, s)| ChannelAccumulator {
                index,
                label: s.label.clone(),
                physical_dimension: s.physical_dimension.clone(),
                sample_rate_hz: s.sample_rate(header.record_duration),
                digital_min: s.digital_min,
                digital_max: s.digital_max,
                physical_min: s.physical_min,
                physical_max: s.physical_max,
                total_samples: 0,
                flatline_samples: 0,
                clipping_samples: 0,
                prev_sample: None,
                run_len: 0,
                min_digital: i16::MAX,
                max_digital: i16::MIN,
            })
            .collect();

        Self {
            accumulators,
            record_duration: header.record_duration,
            total_records: 0,
        }
    }

    pub fn feed_record(&mut self, header: &EdfHeader, record_buf: &[u8]) {
        self.total_records += 1;
        let mut offset = 0usize;
        let mut acc_idx = 0usize;
        for sig in &header.signals {
            let nbytes = sig.bytes_per_record();
            let slice = &record_buf[offset..offset + nbytes];
            offset += nbytes;
            if !sig.is_annotation() {
                if let Some(acc) = self.accumulators.get_mut(acc_idx) {
                    acc.feed_bytes(slice);
                }
                acc_idx += 1;
            }
        }
    }

    pub fn finish(self) -> SignalQcReport {
        let channels: Vec<ChannelQc> = self
            .accumulators
            .into_iter()
            .map(ChannelAccumulator::finish)
            .collect();

        let overall_status = if channels.iter().any(|c| c.status == QcStatus::Fail) {
            QcStatus::Fail
        } else if channels.iter().any(|c| c.status == QcStatus::Warn) {
            QcStatus::Warn
        } else {
            QcStatus::Pass
        };

        SignalQcReport {
            overall_status,
            duration_seconds: self.total_records as f64 * self.record_duration,
            total_records: self.total_records,
            channels,
        }
    }
}
