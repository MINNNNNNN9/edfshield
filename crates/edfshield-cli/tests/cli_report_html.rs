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
fn test_cli_inspect_and_deid_generate_offline_html_reports() {
    let bin = env!("CARGO_BIN_EXE_edfshield");
    let dir = temp_test_dir("report_html");
    let raw_dir = dir.join("raw");
    let out_dir = dir.join("clean");
    fs::create_dir_all(&raw_dir).unwrap();

    let raw_edf = raw_dir.join("demo_psg.edf");
    assert!(Command::new(bin)
        .args(["demo", "-o"])
        .arg(&raw_edf)
        .status()
        .unwrap()
        .success());

    // 1. Inspect with --report-html
    let inspect_html = dir.join("inspect_report.html");
    let inspect_out = Command::new(bin)
        .args(["inspect"])
        .arg(&raw_edf)
        .args(["--extra-terms", "陳小明", "--report-html"])
        .arg(&inspect_html)
        .output()
        .expect("run inspect --report-html");
    assert!(
        inspect_out.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_doc = fs::read_to_string(&inspect_html).expect("read inspect html");
    assert!(inspect_doc.contains("Flatline 00:18–00:30"));
    assert!(inspect_doc.contains("Clipping 00:40–00:44"));
    assert!(!inspect_doc.contains("Chen_XiaoMing"));
    assert!(!inspect_doc.contains("陳小明"));
    assert!(!inspect_doc.contains("http://") && !inspect_doc.contains("https://"));

    // 2. Single deid with --report-html
    let clean_edf = dir.join("TW-RPT-001.edf");
    let single_html = dir.join("deid_report.html");
    let single_out = Command::new(bin)
        .args(["deid"])
        .arg(&raw_edf)
        .arg("-o")
        .arg(&clean_edf)
        .args([
            "--subject-code",
            "TW-RPT-001",
            "--extra-terms",
            "陳小明",
            "--report-html",
        ])
        .arg(&single_html)
        .output()
        .expect("run single deid --report-html");
    assert!(single_out.status.success());
    let single_doc = fs::read_to_string(&single_html).expect("read single html");
    assert!(single_doc.contains("TW-RPT-001"));
    assert!(single_doc.contains("Flatline 00:18–00:30"));
    assert!(!single_doc.contains("Chen_XiaoMing"));
    assert!(!single_doc.contains("A123456789"));

    // 3. Batch deid with --report-html
    let batch_html = dir.join("batch_report.html");
    let batch_out = Command::new(bin)
        .args(["deid"])
        .arg(&raw_dir)
        .arg("-o")
        .arg(&out_dir)
        .args([
            "--batch",
            "--subject-code",
            "TW-BAT",
            "--extra-terms",
            "陳小明",
            "--report-html",
        ])
        .arg(&batch_html)
        .output()
        .expect("run batch deid --report-html");
    assert!(batch_out.status.success());
    let batch_doc = fs::read_to_string(&batch_html).expect("read batch html");
    assert!(batch_doc.contains("TW-BAT-001"));
    assert!(batch_doc.contains("Processed Files"));
    assert!(!batch_doc.contains("Chen_XiaoMing"));

    let _ = fs::remove_dir_all(&dir);
}
