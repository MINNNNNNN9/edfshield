use std::io::Cursor;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::header::{decode_i24_le, EdfHeader, FileFormat};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelWaveform {
    pub index: usize,
    pub label: String,
    pub physical_dimension: String,
    pub sample_rate_hz: f64,
    /// Interleaved min/max physical values per bin: `[min_0, max_0, min_1, max_1, ...]`
    pub envelope_min_max: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaveformEpoch {
    pub start_sec: f64,
    pub duration_sec: f64,
    pub total_duration_sec: f64,
    pub bins: usize,
    pub channels: Vec<ChannelWaveform>,
}

/// Extract a Min-Max Envelope downsampled epoch for smooth 60fps Canvas rendering.
pub fn extract_waveform_epoch(
    edf_bytes: &[u8],
    start_sec: f64,
    duration_sec: f64,
    target_bins: usize,
) -> Result<WaveformEpoch> {
    let mut cursor = Cursor::new(edf_bytes);
    let header = EdfHeader::read_from(&mut cursor)?;
    let data_start = header.header_bytes;
    let record_size = header.record_byte_size();
    let total_records = if header.num_records > 0 {
        header.num_records as usize
    } else if record_size > 0 && edf_bytes.len() > data_start {
        (edf_bytes.len() - data_start) / record_size
    } else {
        0
    };

    let total_duration = total_records as f64 * header.record_duration;
    let clamped_start = start_sec.clamp(0.0, total_duration);
    let clamped_dur = duration_sec
        .max(1.0)
        .min((total_duration - clamped_start).max(1.0));
    let bins = target_bins.clamp(60, 4000);

    let rec_dur = header.record_duration.max(1e-6);
    let start_rec = ((clamped_start / rec_dur).floor() as usize).min(total_records);
    let end_rec = (((clamped_start + clamped_dur) / rec_dur).ceil() as usize).min(total_records);

    let mut sig_offsets = Vec::with_capacity(header.signals.len());
    let mut off = 0usize;
    for s in &header.signals {
        sig_offsets.push(off);
        off += s.bytes_per_record_for(header.format);
    }

    let mut channels = Vec::new();
    for (sig_idx, sig) in header.signals.iter().enumerate() {
        if sig.is_annotation() {
            continue;
        }
        let sig_bytes = sig.bytes_per_record_for(header.format);
        let mut raw_samples: Vec<f64> = Vec::new();
        for r in start_rec..end_rec {
            let rec_base = data_start + r * record_size;
            let sig_base = rec_base + sig_offsets[sig_idx];
            let sig_end = sig_base + sig_bytes;
            if sig_end > edf_bytes.len() {
                break;
            }
            match header.format {
                FileFormat::Edf => {
                    for &[b0, b1] in edf_bytes[sig_base..sig_end].as_chunks::<2>().0 {
                        let d = i16::from_le_bytes([b0, b1]);
                        raw_samples.push(sig.digital_to_physical(d));
                    }
                }
                FileFormat::Bdf => {
                    for &[b0, b1, b2] in edf_bytes[sig_base..sig_end].as_chunks::<3>().0 {
                        let d = decode_i24_le(b0, b1, b2);
                        raw_samples.push(sig.digital_to_physical_i32(d));
                    }
                }
            }
        }

        let envelope = downsample_min_max(&raw_samples, bins);
        channels.push(ChannelWaveform {
            index: sig_idx,
            label: sig.label.clone(),
            physical_dimension: sig.physical_dimension.clone(),
            sample_rate_hz: sig.sample_rate(header.record_duration),
            envelope_min_max: envelope,
        });
    }

    Ok(WaveformEpoch {
        start_sec: clamped_start,
        duration_sec: clamped_dur,
        total_duration_sec: total_duration,
        bins,
        channels,
    })
}

fn downsample_min_max(samples: &[f64], target_bins: usize) -> Vec<f64> {
    if samples.is_empty() || target_bins == 0 {
        return Vec::new();
    }
    let bins = target_bins.min(samples.len());
    let mut out = Vec::with_capacity(bins * 2);
    for b in 0..bins {
        let start = b * samples.len() / bins;
        let end = ((b + 1) * samples.len() / bins)
            .max(start + 1)
            .min(samples.len());
        let mut min_v = f64::INFINITY;
        let mut max_v = f64::NEG_INFINITY;
        for &v in &samples[start..end] {
            if v < min_v {
                min_v = v;
            }
            if v > max_v {
                max_v = v;
            }
        }
        out.push(min_v);
        out.push(max_v);
    }
    out
}
