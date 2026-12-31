use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn temp_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("edfshield_test_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn test_cli_deep_deid_seed_shift_and_bids_export() {
    let bin = env!("CARGO_BIN_EXE_edfshield");
    let dir = temp_test_dir("deep_deid_bids");
    let raw_edf = dir.join("demo_psg.edf");
    let bids_root = dir.join("bids_dataset");
    let audit_json_1 = dir.join("audit1.json");
    let audit_json_2 = dir.join("audit2.json");

    assert!(Command::new(bin)
        .args(["demo", "-o"])
        .arg(&raw_edf)
        .status()
        .unwrap()
        .success());

    // 1. Export directly to BIDS with --date-shift-seed and --scrub-signal-headers
    let out1 = Command::new(bin)
        .args(["deid"])
        .arg(&raw_edf)
        .args([
            "--subject-code",
            "TW-SLEEP-001",
            "--extra-terms",
            "陳小明",
            "--date-shift-seed",
            "study-secret-2026",
            "--scrub-signal-headers",
            "--bids-out",
        ])
        .arg(&bids_root)
        .args([
            "--bids-session",
            "01",
            "--bids-task",
            "sleep",
            "--audit-json",
        ])
        .arg(&audit_json_1)
        .output()
        .expect("run bids deid 1");
    assert!(
        out1.status.success(),
        "bids deid 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );

    let eeg_dir = bids_root.join("sub-TWSLEEP001/ses-01/eeg");
    let data_file = eeg_dir.join("sub-TWSLEEP001_ses-01_task-sleep_eeg.edf");
    let channels_tsv = eeg_dir.join("sub-TWSLEEP001_ses-01_task-sleep_channels.tsv");
    let events_tsv = eeg_dir.join("sub-TWSLEEP001_ses-01_task-sleep_events.tsv");
    let eeg_json = eeg_dir.join("sub-TWSLEEP001_ses-01_task-sleep_eeg.json");
    let ds_desc = bids_root.join("dataset_description.json");

    for p in [&data_file, &channels_tsv, &events_tsv, &eeg_json, &ds_desc] {
        assert!(p.is_file(), "expected BIDS file missing: {}", p.display());
    }

    let events_text = fs::read_to_string(&events_tsv).unwrap();
    assert!(events_text.contains("Sleep stage N2"));
    assert!(!events_text.contains("陳小明"));
    assert!(!events_text.contains("A123456789"));

    // 2. Run again with same subject_code + seed -> identical deterministic date_shift_days
    let out2_edf = dir.join("visit2.edf");
    let out2 = Command::new(bin)
        .args(["deid"])
        .arg(&raw_edf)
        .arg("-o")
        .arg(&out2_edf)
        .args([
            "--subject-code",
            "TW-SLEEP-001",
            "--extra-terms",
            "陳小明",
            "--date-shift-seed",
            "study-secret-2026",
            "--audit-json",
        ])
        .arg(&audit_json_2)
        .status()
        .expect("run seed deid 2");
    assert!(out2.success());

    let j1: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&audit_json_1).unwrap()).unwrap();
    let j2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&audit_json_2).unwrap()).unwrap();
    assert_eq!(j1["date_shift_days"], j2["date_shift_days"]);
    assert!(j1["date_shift_days"].as_i64().unwrap() <= -30);

    let _ = fs::remove_dir_all(&dir);
}
