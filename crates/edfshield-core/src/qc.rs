use std::f64::consts::PI;

use serde::{Deserialize, Serialize};

use crate::header::{decode_i24_le, EdfHeader, FileFormat};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QcStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct QcThresholds {
    pub flatline_warn: f64,
    pub flatline_fail: f64,
    pub clipping_warn: f64,
    pub clipping_fail: f64,
    pub mains_noise_warn: f64,
    pub mains_noise_fail: f64,
}

impl Default for QcThresholds {
    fn default() -> Self {
        Self {
            flatline_warn: 0.03,
            flatline_fail: 0.15,
            clipping_warn: 0.01,
            clipping_fail: 0.05,
            mains_noise_warn: 0.15,
            mains_noise_fail: 0.35,
        }
    }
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
    pub mains_50hz_ratio: Option<f64>,
    pub mains_60hz_ratio: Option<f64>,
    pub min_physical: f64,
    pub max_physical: f64,
    pub status: QcStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalQcReport {
    pub overall_status: QcStatus,
    pub duration_seconds: f64,
    pub total_records: usize,
    pub thresholds: QcThresholds,
    pub channels: Vec<ChannelQc>,
}

/// O(1)-memory windowed Goertzel accumulator for a single target frequency.
struct GoertzelMonitor {
    coeff: f64,
    s1: f64,
    s2: f64,
    energy_accum: f64,
}

impl GoertzelMonitor {
    fn new(target_hz: f64, sample_rate_hz: f64) -> Self {
        let omega = 2.0 * PI * target_hz / sample_rate_hz;
        Self {
            coeff: 2.0 * omega.cos(),
            s1: 0.0,
            s2: 0.0,
            energy_accum: 0.0,
        }
    }

    #[inline]
    fn push(&mut self, x: f64) {
        let s0 = x + self.coeff * self.s1 - self.s2;
        self.s2 = self.s1;
        self.s1 = s0;
    }

    fn finish_window(&mut self, n: usize) {
        if n > 0 {
            let power =
                (self.s1 * self.s1 + self.s2 * self.s2 - self.coeff * self.s1 * self.s2).max(0.0);
            // Parseval scaling for two-sided real sinusoid energy in time domain: 2 * |X(f)|^2 / N
            self.energy_accum += 2.0 * power / (n as f64);
        }
        self.s1 = 0.0;
        self.s2 = 0.0;
    }
}

struct ChannelAccumulator {
    index: usize,
    label: String,
    physical_dimension: String,
    sample_rate_hz: f64,
    format: FileFormat,
    digital_min: i32,
    digital_max: i32,
    physical_min: f64,
    physical_max: f64,
    total_samples: u64,
    flatline_samples: u64,
    clipping_samples: u64,
    prev_sample: Option<i32>,
    run_len: u64,
    min_digital: i32,
    max_digital: i32,
    // Windowed O(1) mains noise (50 Hz / 60 Hz) tracking
    window_len: usize,
    win_count: usize,
    win_sum: f64,
    win_sum_sq: f64,
    total_ac_energy: f64,
    mains_50: Option<GoertzelMonitor>,
    mains_60: Option<GoertzelMonitor>,
}

impl ChannelAccumulator {
    fn feed_sample(&mut self, sample: i32, flatline_run_threshold: u64, track_mains: bool) {
        self.total_samples += 1;
        if sample < self.min_digital {
            self.min_digital = sample;
        }
        if sample > self.max_digital {
            self.max_digital = sample;
        }

        if sample <= self.digital_min || sample >= self.digital_max {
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

        if track_mains {
            let x = f64::from(sample);
            self.win_sum += x;
            self.win_sum_sq += x * x;
            if let Some(ref mut g50) = self.mains_50 {
                g50.push(x);
            }
            if let Some(ref mut g60) = self.mains_60 {
                g60.push(x);
            }
            self.win_count += 1;
            if self.win_count >= self.window_len {
                self.flush_window();
            }
        }
    }

    fn feed_bytes(&mut self, bytes: &[u8]) {
        // Minimum consecutive identical samples to count as electrode detachment / flatline:
        // ~0.5 seconds (at least 4 samples)
        let flatline_run_threshold = ((self.sample_rate_hz * 0.5).round() as u64).max(4);
        let track_mains = self.mains_50.is_some() || self.mains_60.is_some();

        match self.format {
            FileFormat::Edf => {
                for &[b0, b1] in bytes.as_chunks::<2>().0 {
                    let sample = i32::from(i16::from_le_bytes([b0, b1]));
                    self.feed_sample(sample, flatline_run_threshold, track_mains);
                }
            }
            FileFormat::Bdf => {
                for &[b0, b1, b2] in bytes.as_chunks::<3>().0 {
                    let sample = decode_i24_le(b0, b1, b2);
                    self.feed_sample(sample, flatline_run_threshold, track_mains);
                }
            }
        }
    }

    fn flush_window(&mut self) {
        let n = self.win_count;
        if n == 0 {
            return;
        }
        let nf = n as f64;
        let mean = self.win_sum / nf;
        let ac_energy = (self.win_sum_sq - nf * mean * mean).max(0.0);
        self.total_ac_energy += ac_energy;

        if let Some(ref mut g50) = self.mains_50 {
            g50.finish_window(n);
        }
        if let Some(ref mut g60) = self.mains_60 {
            g60.finish_window(n);
        }
        self.win_count = 0;
        self.win_sum = 0.0;
        self.win_sum_sq = 0.0;
    }

    fn finish(mut self, thresholds: QcThresholds) -> ChannelQc {
        // Flush any partial trailing window only if it has at least half a window of samples
        if self.win_count >= (self.window_len / 2).max(16) {
            self.flush_window();
        }

        let total = self.total_samples.max(1) as f64;
        let flatline_ratio = (self.flatline_samples as f64 / total).min(1.0);
        let clipping_ratio = (self.clipping_samples as f64 / total).min(1.0);

        let mains_50hz_ratio = self.mains_50.map(|g| {
            if self.total_ac_energy > f64::EPSILON {
                (g.energy_accum / self.total_ac_energy).clamp(0.0, 1.0)
            } else {
                0.0
            }
        });
        let mains_60hz_ratio = self.mains_60.map(|g| {
            if self.total_ac_energy > f64::EPSILON {
                (g.energy_accum / self.total_ac_energy).clamp(0.0, 1.0)
            } else {
                0.0
            }
        });
        let max_mains = mains_50hz_ratio
            .unwrap_or(0.0)
            .max(mains_60hz_ratio.unwrap_or(0.0));

        let d_span = (self.digital_max - self.digital_min) as f64;
        let to_phys = |d: i32| {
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

        let status = if flatline_ratio >= thresholds.flatline_fail
            || clipping_ratio >= thresholds.clipping_fail
            || max_mains >= thresholds.mains_noise_fail
        {
            QcStatus::Fail
        } else if flatline_ratio >= thresholds.flatline_warn
            || clipping_ratio >= thresholds.clipping_warn
            || max_mains >= thresholds.mains_noise_warn
        {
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
            mains_50hz_ratio,
            mains_60hz_ratio,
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
    thresholds: QcThresholds,
}

impl StreamingQc {
    pub fn new(header: &EdfHeader) -> Self {
        Self::with_thresholds(header, QcThresholds::default())
    }

    pub fn with_thresholds(header: &EdfHeader, thresholds: QcThresholds) -> Self {
        let accumulators = header
            .signals
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.is_annotation())
            .map(|(index, s)| {
                let fs = s.sample_rate(header.record_duration);
                // 1-second window aligns exact integer cycles for both 50 Hz & 60 Hz
                let window_len = (fs.round() as usize).max(1);
                // Require strictly above Nyquist (50 Hz -> >= 105 Hz, 60 Hz -> >= 125 Hz)
                let mains_50 = (fs >= 105.0).then(|| GoertzelMonitor::new(50.0, fs));
                let mains_60 = (fs >= 125.0).then(|| GoertzelMonitor::new(60.0, fs));
                ChannelAccumulator {
                    index,
                    label: s.label.clone(),
                    physical_dimension: s.physical_dimension.clone(),
                    sample_rate_hz: fs,
                    format: header.format,
                    digital_min: s.digital_min,
                    digital_max: s.digital_max,
                    physical_min: s.physical_min,
                    physical_max: s.physical_max,
                    total_samples: 0,
                    flatline_samples: 0,
                    clipping_samples: 0,
                    prev_sample: None,
                    run_len: 0,
                    min_digital: i32::MAX,
                    max_digital: i32::MIN,
                    window_len,
                    win_count: 0,
                    win_sum: 0.0,
                    win_sum_sq: 0.0,
                    total_ac_energy: 0.0,
                    mains_50,
                    mains_60,
                }
            })
            .collect();

        Self {
            accumulators,
            record_duration: header.record_duration,
            total_records: 0,
            thresholds,
        }
    }

    pub fn feed_record(&mut self, header: &EdfHeader, record_buf: &[u8]) {
        self.total_records += 1;
        let mut offset = 0usize;
        let mut acc_idx = 0usize;
        for sig in &header.signals {
            let nbytes = sig.bytes_per_record_for(header.format);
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
        let thresholds = self.thresholds;
        let channels: Vec<ChannelQc> = self
            .accumulators
            .into_iter()
            .map(|acc| acc.finish(thresholds))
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
            thresholds,
            channels,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{SignalHeader, MAIN_HEADER_BYTES, SIGNAL_HEADER_BYTES};

    fn make_single_channel_header(fs: usize, num_records: i64) -> EdfHeader {
        EdfHeader {
            format: FileFormat::Edf,
            version: "0".into(),
            patient_id: "SUBJ X X X".into(),
            recording_id: "Startdate 01-JAN-1985 X X X".into(),
            start_date: "01.01.85".into(),
            start_time: "00.00.00".into(),
            header_bytes: MAIN_HEADER_BYTES + SIGNAL_HEADER_BYTES,
            reserved: "EDF+C".into(),
            num_records,
            record_duration: 1.0,
            signals: vec![SignalHeader {
                label: "EEG C3-M2".into(),
                transducer_type: "AgAgCl".into(),
                physical_dimension: "uV".into(),
                physical_min: -500.0,
                physical_max: 500.0,
                digital_min: -32768,
                digital_max: 32767,
                prefiltering: "None".into(),
                samples_per_record: fs,
                reserved: String::new(),
            }],
        }
    }

    #[test]
    fn test_goertzel_detects_60hz_and_ignores_clean_eeg() {
        let fs = 200usize;
        let header = make_single_channel_header(fs, 5);

        // 1. Clean 10 Hz EEG with DC offset -> both 50Hz and 60Hz near 0% -> PASS
        let mut clean_qc = StreamingQc::new(&header);
        for rec in 0..5 {
            let mut buf = Vec::with_capacity(fs * 2);
            for i in 0..fs {
                let t = rec as f64 + i as f64 / fs as f64;
                let s = (2000.0 + 4000.0 * (2.0 * PI * 10.0 * t).sin()).round() as i16;
                buf.extend_from_slice(&s.to_le_bytes());
            }
            clean_qc.feed_record(&header, &buf);
        }
        let clean_rep = clean_qc.finish();
        let ch = &clean_rep.channels[0];
        assert_eq!(ch.status, QcStatus::Pass);
        assert!(ch.mains_50hz_ratio.unwrap() < 0.01);
        assert!(ch.mains_60hz_ratio.unwrap() < 0.01);

        // 2. Pure 60 Hz mains interference -> ~100% 60Hz ratio -> FAIL
        let mut noisy_qc = StreamingQc::new(&header);
        for rec in 0..5 {
            let mut buf = Vec::with_capacity(fs * 2);
            for i in 0..fs {
                let t = rec as f64 + i as f64 / fs as f64;
                let s = (1000.0 + 5000.0 * (2.0 * PI * 60.0 * t).sin()).round() as i16;
                buf.extend_from_slice(&s.to_le_bytes());
            }
            noisy_qc.feed_record(&header, &buf);
        }
        let noisy_rep = noisy_qc.finish();
        let ch = &noisy_rep.channels[0];
        assert_eq!(ch.status, QcStatus::Fail);
        assert!(ch.mains_60hz_ratio.unwrap() > 0.95);
        assert!(ch.mains_50hz_ratio.unwrap() < 0.01);
    }

    #[test]
    fn test_custom_qc_thresholds_and_nyquist_skip() {
        // 50 Hz channel cannot measure 50/60 Hz mains noise -> None
        let low_fs_header = make_single_channel_header(50, 2);
        let mut low_qc = StreamingQc::new(&low_fs_header);
        let buf = vec![0u8; 100];
        low_qc.feed_record(&low_fs_header, &buf);
        let low_rep = low_qc.finish();
        assert_eq!(low_rep.channels[0].mains_50hz_ratio, None);
        assert_eq!(low_rep.channels[0].mains_60hz_ratio, None);

        // Custom relaxed thresholds can turn a 20% 60Hz hum from WARN to PASS
        let fs = 200usize;
        let header = make_single_channel_header(fs, 4);
        let mut records = Vec::new();
        for rec in 0..4 {
            let mut rec_buf = Vec::with_capacity(fs * 2);
            for i in 0..fs {
                let t = rec as f64 + i as f64 / fs as f64;
                // 10 Hz amplitude 4000 (power 8e6) + 60 Hz amplitude 2000 (power 2e6) => 20% mains ratio
                let v = 4000.0 * (2.0 * PI * 10.0 * t).sin() + 2000.0 * (2.0 * PI * 60.0 * t).sin();
                rec_buf.extend_from_slice(&(v.round() as i16).to_le_bytes());
            }
            records.push(rec_buf);
        }

        let mut default_qc = StreamingQc::new(&header);
        for r in &records {
            default_qc.feed_record(&header, r);
        }
        let default_rep = default_qc.finish();
        assert_eq!(default_rep.channels[0].status, QcStatus::Warn);

        let relaxed = QcThresholds {
            mains_noise_warn: 0.30,
            mains_noise_fail: 0.50,
            ..Default::default()
        };
        let mut relaxed_qc = StreamingQc::with_thresholds(&header, relaxed);
        for r in &records {
            relaxed_qc.feed_record(&header, r);
        }
        let relaxed_rep = relaxed_qc.finish();
        assert_eq!(relaxed_rep.channels[0].status, QcStatus::Pass);
    }
}
