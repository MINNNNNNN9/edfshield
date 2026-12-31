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
fn test_cli_batch_mapping_csv_and_pii_rules() {
    let bin = env!("CARGO_BIN_EXE_edfshield");
    let dir = temp_test_dir("batch_mapping");
    let raw_dir = dir.join("raw");
    let clean_dir = dir.join("clean");
    fs::create_dir_all(&raw_dir).unwrap();

    // Generate two visits for the same longitudinal subject
    let v1 = raw_dir.join("visit1.edf");
    let v2 = raw_dir.join("visit2.edf");
    for p in [&v1, &v2] {
        let status = Command::new(bin)
            .args(["demo", "-o"])
            .arg(p)
            .status()
            .expect("run demo");
        assert!(status.success());
    }

    // Write mapping CSV assigning both visits to the same subject_code with -180 day shift
    let mapping_csv = dir.join("mapping.csv");
    fs::write(
        &mapping_csv,
        "source_file,subject_code,date_shift_days,extra_terms\n\
         visit1.edf,TW-LONG-001,-180,陳小明\n\
         visit2.edf,TW-LONG-001,-180,陳小明\n",
    )
    .unwrap();

    // Write custom PII rules JSON
    let rules_json = dir.join("pii_rules.json");
    fs::write(
        &rules_json,
        r#"{
          "extra_terms": ["F3 electrode"],
          "custom_regexes": [
            { "name": "sleep_stage_tag", "pattern": "Sleep stage R" }
          ]
        }"#,
    )
    .unwrap();

    let audit_csv = dir.join("batch_audit.csv");
    let status = Command::new(bin)
        .args(["deid"])
        .arg(&raw_dir)
        .arg("-o")
        .arg(&clean_dir)
        .args(["--batch", "--mapping-csv"])
        .arg(&mapping_csv)
        .arg("--pii-rules")
        .arg(&rules_json)
        .arg("--audit-csv")
        .arg(&audit_csv)
        .status()
        .expect("run batch deid");
    assert!(status.success());

    // Both longitudinal outputs must exist without overwriting each other
    let out1 = clean_dir.join("TW-LONG-001.edf");
    let out2 = clean_dir.join("TW-LONG-001_2.edf");
    assert!(out1.exists(), "expected TW-LONG-001.edf");
    assert!(out2.exists(), "expected TW-LONG-001_2.edf");

    // Verify custom regex & extra term were redacted
    let clean_bytes = fs::read(&out1).unwrap();
    let lossy = String::from_utf8_lossy(&clean_bytes);
    assert!(!lossy.contains("陳小明"));
    assert!(!lossy.contains("F3 electrode"));
    assert!(!lossy.contains("Sleep stage R"));

    let _ = fs::remove_dir_all(&dir);
}
