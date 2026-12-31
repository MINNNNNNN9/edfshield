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
fn test_cli_verify_pass_and_fail_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_edfshield");
    let dir = temp_test_dir("verify_single");
    let raw_edf = dir.join("demo_psg.edf");
    let clean_edf = dir.join("TW-SLEEP-001.edf");
    let audit_csv = dir.join("irb_mapping.csv");

    // 1. Generate synthetic PSG
    let status = Command::new(bin)
        .args(["demo", "-o"])
        .arg(&raw_edf)
        .status()
        .expect("run demo");
    assert!(status.success());

    // 2. Verify raw EDF -> must fail with non-zero exit code
    let raw_verify = Command::new(bin)
        .args(["verify"])
        .arg(&raw_edf)
        .args(["--extra-terms", "陳小明", "--json"])
        .output()
        .expect("run verify on raw");
    assert!(
        !raw_verify.status.success(),
        "expected verify to fail on raw EDF"
    );
    let raw_json: serde_json::Value =
        serde_json::from_slice(&raw_verify.stdout).expect("valid verify JSON");
    assert_eq!(raw_json["passed"], serde_json::Value::Bool(false));

    // 3. De-identify with audit CSV
    let deid_status = Command::new(bin)
        .args(["deid"])
        .arg(&raw_edf)
        .arg("-o")
        .arg(&clean_edf)
        .args([
            "--subject-code",
            "TW-SLEEP-001",
            "--extra-terms",
            "陳小明",
            "--date-shift=-365",
            "--audit-csv",
        ])
        .arg(&audit_csv)
        .status()
        .expect("run deid");
    assert!(deid_status.success());

    // 4. Verify clean EDF against audit CSV -> must pass with exit code 0
    let clean_verify = Command::new(bin)
        .args(["verify"])
        .arg(&clean_edf)
        .args(["--extra-terms", "陳小明", "--audit-csv"])
        .arg(&audit_csv)
        .arg("--json")
        .output()
        .expect("run verify on clean");
    assert!(
        clean_verify.status.success(),
        "expected verify to pass on clean EDF, stderr: {}",
        String::from_utf8_lossy(&clean_verify.stderr)
    );
    let clean_json: serde_json::Value =
        serde_json::from_slice(&clean_verify.stdout).expect("valid verify JSON");
    assert_eq!(clean_json["passed"], serde_json::Value::Bool(true));
    assert_eq!(clean_json["tal_findings_total"], 0);

    let _ = fs::remove_dir_all(&dir);
}
