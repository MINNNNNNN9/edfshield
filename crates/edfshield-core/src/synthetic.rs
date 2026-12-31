use std::f64::consts::PI;

use crate::header::{
    encode_i24_le, EdfHeader, FileFormat, SignalHeader, MAIN_HEADER_BYTES, SIGNAL_HEADER_BYTES,
};
use crate::tal::encode_tal_slot;

/// Generate a realistic 60-second synthetic PSG EDF+ file containing:
/// - Mock Taiwan clinical PII in header & EDF+ Annotations (TAL)
/// - `EEG F3-M2` (200 Hz) with a 12-second flatline segment (electrode detachment -> QC FAIL)
/// - `EEG C3-M2` (200 Hz) with moderate 60 Hz mains interference (QC WARN)
/// - `ECG` (200 Hz) with synthetic QRS complexes + 4-second saturation clipping (QC FAIL)
/// - `EOG LOC-M2` (50 Hz) slow eye movements (QC PASS)
/// - `SpO2` (10 Hz) oxygen saturation trace (~97%, QC PASS)
/// - `EDF Annotations` TAL channel with timekeeping + clinical notes
pub fn generate_demo_psg() -> Vec<u8> {
    let num_records: usize = 60;
    let record_duration = 1.0;
    let tal_samples = 64usize; // 128 bytes per record

    let signals = vec![
        SignalHeader {
            label: "EEG F3-M2".into(),
            transducer_type: "AgAgCl cup electrode".into(),
            physical_dimension: "uV".into(),
            physical_min: -500.0,
            physical_max: 500.0,
            digital_min: -32768,
            digital_max: 32767,
            prefiltering: "HP:0.3Hz LP:70Hz".into(),
            samples_per_record: 200,
            reserved: String::new(),
        },
        SignalHeader {
            label: "EEG C3-M2".into(),
            transducer_type: "AgAgCl cup electrode".into(),
            physical_dimension: "uV".into(),
            physical_min: -500.0,
            physical_max: 500.0,
            digital_min: -32768,
            digital_max: 32767,
            prefiltering: "HP:0.3Hz LP:70Hz".into(),
            samples_per_record: 200,
            reserved: String::new(),
        },
        SignalHeader {
            label: "ECG".into(),
            transducer_type: "Disposable patch".into(),
            physical_dimension: "mV".into(),
            physical_min: -5.0,
            physical_max: 5.0,
            digital_min: -32768,
            digital_max: 32767,
            prefiltering: "HP:0.5Hz LP:70Hz".into(),
            samples_per_record: 200,
            reserved: String::new(),
        },
        SignalHeader {
            label: "EOG LOC-M2".into(),
            transducer_type: "AgAgCl cup electrode".into(),
            physical_dimension: "uV".into(),
            physical_min: -500.0,
            physical_max: 500.0,
            digital_min: -32768,
            digital_max: 32767,
            prefiltering: "HP:0.3Hz LP:35Hz".into(),
            samples_per_record: 50,
            reserved: String::new(),
        },
        SignalHeader {
            label: "SpO2".into(),
            transducer_type: "Pulse oximeter".into(),
            physical_dimension: "%".into(),
            physical_min: 50.0,
            physical_max: 100.0,
            digital_min: 0,
            digital_max: 1000,
            prefiltering: "None".into(),
            samples_per_record: 10,
            reserved: String::new(),
        },
        SignalHeader {
            label: "EDF Annotations".into(),
            transducer_type: String::new(),
            physical_dimension: String::new(),
            physical_min: -1.0,
            physical_max: 1.0,
            digital_min: -32768,
            digital_max: 32767,
            prefiltering: String::new(),
            samples_per_record: tal_samples,
            reserved: String::new(),
        },
    ];

    let header = EdfHeader {
        format: FileFormat::Edf,
        version: "0".into(),
        patient_id: "TW998877 M 15-MAY-1982 Chen_XiaoMing".into(),
        recording_id: "Startdate 15-NOV-2025 PSG-2025-881 Tech_Lin PSG_Alice6".into(),
        start_date: "15.11.25".into(),
        start_time: "22.30.00".into(),
        header_bytes: MAIN_HEADER_BYTES + signals.len() * SIGNAL_HEADER_BYTES,
        reserved: "EDF+C".into(),
        num_records: num_records as i64,
        record_duration,
        signals,
    };

    let mut out = header.to_bytes();
    out.reserve(num_records * header.record_byte_size());

    for rec in 0..num_records {
        let t0 = rec as f64 * record_duration;

        // 1. EEG F3-M2 (200 Hz): 12s flatline artifact at 18..30s
        for i in 0..200 {
            let t = t0 + i as f64 / 200.0;
            let sample = if (18..30).contains(&rec) {
                0i16
            } else {
                let uv = 35.0 * (2.0 * PI * 10.0 * t).sin() + 18.0 * (2.0 * PI * 6.0 * t).sin();
                phys_to_dig(uv, -500.0, 500.0, -32768, 32767)
            };
            out.extend_from_slice(&sample.to_le_bytes());
        }

        // 2. EEG C3-M2 (200 Hz): alpha + spindle + moderate 60 Hz mains hum (~22% power -> QC WARN)
        for i in 0..200 {
            let t = t0 + i as f64 / 200.0;
            let uv = 28.0 * (2.0 * PI * 9.5 * t).sin()
                + 12.0 * (2.0 * PI * 13.0 * t).sin()
                + 16.0 * (2.0 * PI * 60.0 * t).sin();
            let sample = phys_to_dig(uv, -500.0, 500.0, -32768, 32767);
            out.extend_from_slice(&sample.to_le_bytes());
        }

        // 3. ECG (200 Hz): 66 bpm QRS + 4s clipping saturation at 40..44s
        for i in 0..200 {
            let t = t0 + i as f64 / 200.0;
            let sample = if (40..44).contains(&rec) {
                32767i16
            } else {
                let phase = (t * 1.1) % 1.0;
                let mv = if phase < 0.04 {
                    1.8 * (PI * phase / 0.04).sin()
                } else if phase < 0.07 {
                    -0.4
                } else if phase > 0.22 && phase < 0.36 {
                    0.35 * (PI * (phase - 0.22) / 0.14).sin()
                } else {
                    0.04 * (2.0 * PI * 0.25 * t).sin()
                };
                phys_to_dig(mv, -5.0, 5.0, -32768, 32767)
            };
            out.extend_from_slice(&sample.to_le_bytes());
        }

        // 4. EOG LOC-M2 (50 Hz)
        for i in 0..50 {
            let t = t0 + i as f64 / 50.0;
            let uv = 60.0 * (2.0 * PI * 0.35 * t).sin();
            let sample = phys_to_dig(uv, -500.0, 500.0, -32768, 32767);
            out.extend_from_slice(&sample.to_le_bytes());
        }

        // 5. SpO2 (10 Hz)
        for i in 0..10 {
            let t = t0 + i as f64 / 10.0;
            let pct = 97.2 + 0.6 * (2.0 * PI * 0.05 * t).sin();
            let sample = phys_to_dig(pct, 50.0, 100.0, 0, 1000);
            out.extend_from_slice(&sample.to_le_bytes());
        }

        // 6. EDF Annotations (TAL) with mock Taiwan PII at key timestamps
        let anns: Vec<&str> = match rec {
            0 => vec!["Lights Off / 姓名:陳小明 床號:5B-02"],
            5 => vec!["身分證 A123456789 病歷號:MRN-884120"],
            12 => vec!["家屬聯絡電話 0912-345-678 技師 Tech_Lin"],
            20 => vec!["F3 electrode detached check (2025-11-15)"],
            30 => vec!["Sleep stage N2"],
            45 => vec!["Sleep stage R"],
            _ => vec![],
        };
        let tal_slot = encode_tal_slot(t0, &anns, tal_samples * 2);
        out.extend_from_slice(&tal_slot);
    }

    out
}

/// Generate a synthetic 10-second 24-bit BioSemi BDF+ EEG file with mock Taiwan PII and QC artifacts.
pub fn generate_demo_bdf() -> Vec<u8> {
    let num_records: usize = 10;
    let record_duration = 1.0;
    let tal_samples = 40usize; // 40 * 3 = 120 bytes per record in BDF
    let dmin = -(1 << 23); // -8388608
    let dmax = (1 << 23) - 1; // 8388607

    let signals = vec![
        SignalHeader {
            label: "EEG Fp1".into(),
            transducer_type: "ActiveTwo AgAgCl".into(),
            physical_dimension: "uV".into(),
            physical_min: -262144.0,
            physical_max: 262143.96875,
            digital_min: dmin,
            digital_max: dmax,
            prefiltering: "HP:DC LP:52Hz".into(),
            samples_per_record: 128,
            reserved: String::new(),
        },
        SignalHeader {
            label: "EEG Oz".into(),
            transducer_type: "ActiveTwo AgAgCl".into(),
            physical_dimension: "uV".into(),
            physical_min: -262144.0,
            physical_max: 262143.96875,
            digital_min: dmin,
            digital_max: dmax,
            prefiltering: "HP:DC LP:52Hz".into(),
            samples_per_record: 128,
            reserved: String::new(),
        },
        SignalHeader {
            label: "BDF Annotations".into(),
            transducer_type: String::new(),
            physical_dimension: String::new(),
            physical_min: -1.0,
            physical_max: 1.0,
            digital_min: dmin,
            digital_max: dmax,
            prefiltering: String::new(),
            samples_per_record: tal_samples,
            reserved: String::new(),
        },
    ];

    let header = EdfHeader {
        format: FileFormat::Bdf,
        version: "BIOSEMI".into(),
        patient_id: "TW778899 F 20-AUG-1990 Lin_MeiLing".into(),
        recording_id: "Startdate 15-NOV-2025 EEG-2025-102 Tech_Wu BioSemi_ActiveTwo".into(),
        start_date: "15.11.25".into(),
        start_time: "14.15.00".into(),
        header_bytes: MAIN_HEADER_BYTES + signals.len() * SIGNAL_HEADER_BYTES,
        reserved: "BDF+C".into(),
        num_records: num_records as i64,
        record_duration,
        signals,
    };

    let mut out = header.to_bytes();
    out.reserve(num_records * header.record_byte_size());

    for rec in 0..num_records {
        let t0 = rec as f64 * record_duration;

        // 1. EEG Fp1 (128 Hz, 24-bit): 2s flatline at 3..5s -> QC FAIL
        for i in 0..128 {
            let t = t0 + i as f64 / 128.0;
            let dig = if (3..5).contains(&rec) {
                0i32
            } else {
                let uv = 45.0 * (2.0 * PI * 10.0 * t).sin();
                phys_to_dig_i24(uv, -262144.0, 262143.96875, dmin, dmax)
            };
            out.extend_from_slice(&encode_i24_le(dig));
        }

        // 2. EEG Oz (128 Hz, 24-bit): clean alpha
        for i in 0..128 {
            let t = t0 + i as f64 / 128.0;
            let uv = 30.0 * (2.0 * PI * 10.5 * t).sin();
            let dig = phys_to_dig_i24(uv, -262144.0, 262143.96875, dmin, dmax);
            out.extend_from_slice(&encode_i24_le(dig));
        }

        // 3. BDF Annotations (TAL): 120 bytes per record
        let anns: Vec<&str> = match rec {
            0 => vec!["Eyes closed / 姓名:林美玲 病歷號:MRN-551029"],
            4 => vec!["身分證 A123456789 技師 Tech_Wu"],
            7 => vec!["Alpha rhythm observed"],
            _ => vec![],
        };
        let tal_slot = encode_tal_slot(t0, &anns, tal_samples * 3);
        out.extend_from_slice(&tal_slot);
    }

    out
}

fn phys_to_dig(val: f64, pmin: f64, pmax: f64, dmin: i32, dmax: i32) -> i16 {
    let norm = ((val - pmin) / (pmax - pmin)).clamp(0.0, 1.0);
    let dig = dmin as f64 + norm * (dmax - dmin) as f64;
    dig.round().clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16
}

fn phys_to_dig_i24(val: f64, pmin: f64, pmax: f64, dmin: i32, dmax: i32) -> i32 {
    let norm = ((val - pmin) / (pmax - pmin)).clamp(0.0, 1.0);
    let dig = dmin as f64 + norm * (dmax - dmin) as f64;
    dig.round().clamp(f64::from(dmin), f64::from(dmax)) as i32
}
