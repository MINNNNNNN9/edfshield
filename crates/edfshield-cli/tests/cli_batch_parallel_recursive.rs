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
fn test_cli_batch_recursive_parallel_dry_run_and_verify_pii_rules() {
    let bin = env!("CARGO_BIN_EXE_edfshield");
    let dir = temp_test_dir("batch_parallel_recursive");
    let raw_a = dir.join("raw/site_a/visit1/a.edf");
    let raw_b = dir.join("raw/site_b/visit2/b.edf");
    let out_dir = dir.join("clean");
    let audit_csv = dir.join("batch_audit.csv");
    let rules_json = dir.join("pii_rules.json");

    fs::create_dir_all(raw_a.parent().unwrap()).unwrap();
    fs::create_dir_all(raw_b.parent().unwrap()).unwrap();

    // Generate two synthetic PSG files in nested subdirectories
    for target in [&raw_a, &raw_b] {
        let st = Command::new(bin)
            .args(["demo", "-o"])
            .arg(target)
            .status()
            .expect("run demo");
        assert!(st.success());
    }

    // 1. Dry-run should succeed without creating output files
    let dry = Command::new(bin)
        .args(["deid"])
        .arg(dir.join("raw"))
        .arg("-o")
        .arg(&out_dir)
        .args([
            "--batch",
            "--recursive",
            "--jobs",
            "2",
            "--dry-run",
            "--subject-code",
            "TW-REC",
        ])
        .output()
        .expect("run dry-run");
    assert!(dry.status.success());
    assert!(!out_dir.exists(), "dry-run should not create output dir");

    // 2. Parallel recursive batch de-identification
    let deid = Command::new(bin)
        .args(["deid"])
        .arg(dir.join("raw"))
        .arg("-o")
        .arg(&out_dir)
        .args([
            "--batch",
            "--recursive",
            "--jobs",
            "2",
            "--subject-code",
            "TW-REC",
            "--extra-terms",
            "陳小明",
            "--audit-csv",
        ])
        .arg(&audit_csv)
        .output()
        .expect("run parallel recursive deid");
    assert!(
        deid.status.success(),
        "deid failed: {}",
        String::from_utf8_lossy(&deid.stderr)
    );

    let out_a = out_dir.join("site_a/visit1/TW-REC-001.edf");
    let out_b = out_dir.join("site_b/visit2/TW-REC-002.edf");
    assert!(out_a.is_file(), "missing nested output {}", out_a.display());
    assert!(out_b.is_file(), "missing nested output {}", out_b.display());

    // 3. Parallel recursive batch verify -> PASS
    let verify_ok = Command::new(bin)
        .args(["verify"])
        .arg(&out_dir)
        .args([
            "--batch",
            "--recursive",
            "--jobs",
            "2",
            "--extra-terms",
            "陳小明",
            "--audit-csv",
        ])
        .arg(&audit_csv)
        .arg("--json")
        .output()
        .expect("run recursive verify");
    assert!(
        verify_ok.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_ok.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&verify_ok.stdout).expect("valid batch verify JSON");
    assert_eq!(parsed.as_array().map(Vec::len), Some(2));
    assert_eq!(parsed[0]["report"]["passed"], true);
    assert_eq!(parsed[1]["report"]["passed"], true);

    // 4. Verify with custom PII regex targeting an unredacted TAL phrase -> must FAIL
    fs::write(
        &rules_json,
        r#"{"extra_terms": ["陳小明"], "custom_regexes": [{"name": "lights_off", "pattern": "Lights Off"}]}"#,
    )
    .unwrap();
    let verify_strict_fail = Command::new(bin)
        .args(["verify"])
        .arg(&out_dir)
        .args(["--batch", "--recursive", "--jobs", "2", "--pii-rules"])
        .arg(&rules_json)
        .output()
        .expect("run strict verify");
    assert!(
        !verify_strict_fail.status.success(),
        "expected verify --pii-rules to fail on residual custom regex match"
    );

    // 5. Re-run deid with same pii_rules.json -> verify --pii-rules must PASS
    let out_dir_strict = dir.join("clean_strict");
    let deid_strict = Command::new(bin)
        .args(["deid"])
        .arg(dir.join("raw"))
        .arg("-o")
        .arg(&out_dir_strict)
        .args([
            "--batch",
            "--recursive",
            "--jobs",
            "2",
            "--subject-code",
            "TW-STR",
            "--pii-rules",
        ])
        .arg(&rules_json)
        .status()
        .expect("run strict deid");
    assert!(deid_strict.success());

    let verify_strict_pass = Command::new(bin)
        .args(["verify"])
        .arg(&out_dir_strict)
        .args(["--batch", "--recursive", "--jobs", "2", "--pii-rules"])
        .arg(&rules_json)
        .status()
        .expect("run strict verify pass");
    assert!(verify_strict_pass.success());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cli_batch_continue_on_error() {
    let bin = env!("CARGO_BIN_EXE_edfshield");
    let dir = temp_test_dir("batch_continue_on_error");
    let raw_dir = dir.join("raw");
    let out_dir = dir.join("clean");
    fs::create_dir_all(&raw_dir).unwrap();

    // 1 valid file + 1 corrupted file
    let valid_edf = raw_dir.join("01_valid.edf");
    let corrupt_edf = raw_dir.join("02_corrupt.edf");
    assert!(Command::new(bin)
        .args(["demo", "-o"])
        .arg(&valid_edf)
        .status()
        .unwrap()
        .success());
    fs::write(&corrupt_edf, b"NOT_A_VALID_EDF_HEADER").unwrap();

    let out = Command::new(bin)
        .args(["deid"])
        .arg(&raw_dir)
        .arg("-o")
        .arg(&out_dir)
        .args(["--batch", "--jobs", "2", "--continue-on-error"])
        .output()
        .expect("run continue-on-error batch");
    assert!(
        !out.status.success(),
        "batch with corrupt file should return non-zero exit code"
    );
    assert!(
        out_dir.join("SUBJ-001.edf").is_file(),
        "valid file should still be processed under --continue-on-error"
    );
    assert!(
        !out_dir.join("SUBJ-002.edf").exists(),
        "failed corrupt file should not leave partial output behind"
    );

    let _ = fs::remove_dir_all(&dir);
}
