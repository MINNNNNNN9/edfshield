use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use edfshield_core::{
    deidentify_stream, find_mapping_for_path, format_audit_csv, generate_demo_psg,
    inspect_stream_with_options, parse_audit_csv, parse_batch_mapping_csv, verify_stream,
    AuditCsvEntry, CustomRegexRule, DeidConfig, DeidReport, FileFormat, PiiRulesConfig, QcStatus,
    QcThresholds, VerifyConfig,
};

#[derive(Parser)]
#[command(
    name = "edfshield",
    version,
    about = "Zero-upload EDF/EDF+ de-identification, TAL PII scanner, and Signal QC"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a synthetic 60-second PSG EDF+ file with mock Taiwan PII and QC artifacts
    Demo {
        #[arg(short, long, default_value = "demo_psg.edf")]
        output: PathBuf,
    },
    /// Inspect EDF/EDF+ header, Signal QC, and dry-run TAL annotation PII scan
    Inspect {
        input: PathBuf,
        #[arg(long, value_delimiter = ',')]
        extra_terms: Vec<String>,
        #[arg(long)]
        pii_rules: Option<PathBuf>,
        #[arg(long)]
        flatline_warn: Option<f64>,
        #[arg(long)]
        flatline_fail: Option<f64>,
        #[arg(long)]
        clipping_warn: Option<f64>,
        #[arg(long)]
        clipping_fail: Option<f64>,
        #[arg(long)]
        mains_warn: Option<f64>,
        #[arg(long)]
        mains_fail: Option<f64>,
        #[arg(long)]
        json: bool,
    },
    /// De-identify a single EDF/EDF+ file or a folder (--batch)
    Deid {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value = "SUBJ-001")]
        subject_code: String,
        #[arg(long, value_delimiter = ',')]
        extra_terms: Vec<String>,
        #[arg(long)]
        pii_rules: Option<PathBuf>,
        #[arg(long)]
        mapping_csv: Option<PathBuf>,
        #[arg(long, allow_hyphen_values = true)]
        date_shift: Option<i64>,
        #[arg(long)]
        keep_start_time: bool,
        #[arg(long)]
        batch: bool,
        #[arg(long)]
        audit_csv: Option<PathBuf>,
        #[arg(long)]
        audit_json: Option<PathBuf>,
    },
    /// Verify a de-identified EDF/EDF+ file or folder (--batch) for zero residual PII and hash integrity
    Verify {
        input: PathBuf,
        #[arg(long, value_delimiter = ',')]
        extra_terms: Vec<String>,
        #[arg(long)]
        audit_csv: Option<PathBuf>,
        #[arg(long)]
        expected_sha256: Option<String>,
        #[arg(long)]
        subject_code: Option<String>,
        #[arg(long)]
        allow_non_zero_start_time: bool,
        #[arg(long)]
        batch: bool,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Demo { output } => run_demo(&output).map(|()| true),
        Commands::Inspect {
            input,
            extra_terms,
            pii_rules,
            flatline_warn,
            flatline_fail,
            clipping_warn,
            clipping_fail,
            mains_warn,
            mains_fail,
            json,
        } => {
            let mut thresholds = QcThresholds::default();
            if let Some(v) = flatline_warn {
                thresholds.flatline_warn = v;
            }
            if let Some(v) = flatline_fail {
                thresholds.flatline_fail = v;
            }
            if let Some(v) = clipping_warn {
                thresholds.clipping_warn = v;
            }
            if let Some(v) = clipping_fail {
                thresholds.clipping_fail = v;
            }
            if let Some(v) = mains_warn {
                thresholds.mains_noise_warn = v;
            }
            if let Some(v) = mains_fail {
                thresholds.mains_noise_fail = v;
            }
            run_inspect(&input, &extra_terms, pii_rules.as_deref(), thresholds, json).map(|()| true)
        }
        Commands::Deid {
            input,
            output,
            subject_code,
            extra_terms,
            pii_rules,
            mapping_csv,
            date_shift,
            keep_start_time,
            batch,
            audit_csv,
            audit_json,
        } => {
            let r = if batch {
                run_batch_deid(
                    &input,
                    &output,
                    &subject_code,
                    &extra_terms,
                    pii_rules.as_deref(),
                    mapping_csv.as_deref(),
                    date_shift,
                    keep_start_time,
                    audit_csv.as_deref(),
                    audit_json.as_deref(),
                )
            } else {
                if mapping_csv.is_some() {
                    eprintln!("Error: --mapping-csv is only supported together with --batch");
                    return ExitCode::FAILURE;
                }
                run_single_deid(
                    &input,
                    &output,
                    &subject_code,
                    &extra_terms,
                    pii_rules.as_deref(),
                    date_shift,
                    keep_start_time,
                    audit_csv.as_deref(),
                    audit_json.as_deref(),
                )
            };
            r.map(|()| true)
        }
        Commands::Verify {
            input,
            extra_terms,
            audit_csv,
            expected_sha256,
            subject_code,
            allow_non_zero_start_time,
            batch,
            json,
        } => {
            if batch {
                run_batch_verify(
                    &input,
                    &extra_terms,
                    audit_csv.as_deref(),
                    allow_non_zero_start_time,
                    json,
                )
            } else {
                run_single_verify(
                    &input,
                    &extra_terms,
                    audit_csv.as_deref(),
                    expected_sha256,
                    subject_code,
                    allow_non_zero_start_time,
                    json,
                )
            }
        }
    };

    match res {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn load_pii_rules(
    cli_extra_terms: &[String],
    rules_path: Option<&Path>,
) -> Result<(Vec<String>, Vec<CustomRegexRule>), Box<dyn std::error::Error>> {
    let mut terms = cli_extra_terms.to_vec();
    let mut custom_regexes = Vec::new();
    if let Some(path) = rules_path {
        let content = fs::read_to_string(path)?;
        let cfg: PiiRulesConfig = serde_json::from_str(&content)?;
        terms.extend(cfg.extra_terms);
        custom_regexes.extend(cfg.custom_regexes);
    }
    Ok((terms, custom_regexes))
}

fn run_demo(output: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let bytes = generate_demo_psg();
    fs::write(output, &bytes)?;
    println!(
        "Generated synthetic 60s PSG EDF+ demo: {} ({} bytes)",
        output.display(),
        bytes.len()
    );
    Ok(())
}

fn run_inspect(
    input: &Path,
    extra_terms: &[String],
    pii_rules: Option<&Path>,
    thresholds: QcThresholds,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (merged_terms, custom_regexes) = load_pii_rules(extra_terms, pii_rules)?;
    let file = File::open(input)?;
    let report = inspect_stream_with_options(
        BufReader::new(file),
        &merged_terms,
        &custom_regexes,
        thresholds,
    )?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("=== EDFShield Inspect: {} ===", input.display());
    println!("SHA-256      : {}", report.input_sha256);
    let fmt_label = match (report.header.format, report.header.is_edf_plus) {
        (FileFormat::Bdf, true) => "BDF+",
        (FileFormat::Bdf, false) => "BDF",
        (FileFormat::Edf, true) => "EDF+",
        (FileFormat::Edf, false) => "EDF",
    };
    println!(
        "Format       : {} ({} bytes, {} records x {}s = {:.1}s)",
        fmt_label,
        report.total_bytes,
        report.header.num_records,
        report.header.record_duration,
        report.qc.duration_seconds
    );
    println!("Patient ID   : {}", report.header.patient_id);
    println!("Recording ID : {}", report.header.recording_id);
    println!(
        "Start        : {} {}",
        report.header.start_date, report.header.start_time
    );

    println!("\n--- TAL Annotation PII Dry-Run ---");
    println!(
        "Auto-extracted header terms: {:?}",
        report.header_extracted_terms
    );
    println!("Total TAL PII findings: {}", report.tal_findings_total);
    for (cat, count) in &report.tal_findings_by_category {
        println!("  - {cat}: {count}");
    }

    println!(
        "\n--- Signal QC Summary (Overall: {}) ---",
        format_qc_status(report.qc.overall_status)
    );
    println!(
        "{:<16} {:>8} {:>10} {:>10} {:>8} {:>8} {:>8}",
        "Channel", "Rate(Hz)", "Flatline%", "Clipping%", "50Hz%", "60Hz%", "Status"
    );
    for ch in &report.qc.channels {
        let m50 = ch
            .mains_50hz_ratio
            .map_or_else(|| "N/A".to_string(), |r| format!("{:.1}%", r * 100.0));
        let m60 = ch
            .mains_60hz_ratio
            .map_or_else(|| "N/A".to_string(), |r| format!("{:.1}%", r * 100.0));
        println!(
            "{:<16} {:>8.1} {:>9.2}% {:>9.2}% {:>8} {:>8} {:>8}",
            ch.label,
            ch.sample_rate_hz,
            ch.flatline_ratio * 100.0,
            ch.clipping_ratio * 100.0,
            m50,
            m60,
            format_qc_status(ch.status)
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_single_deid(
    input: &Path,
    output: &Path,
    subject_code: &str,
    extra_terms: &[String],
    pii_rules: Option<&Path>,
    date_shift: Option<i64>,
    keep_start_time: bool,
    audit_csv: Option<&Path>,
    audit_json: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let (merged_terms, custom_regexes) = load_pii_rules(extra_terms, pii_rules)?;
    let cfg = DeidConfig {
        subject_code: subject_code.to_string(),
        extra_terms: merged_terms,
        custom_regexes,
        date_shift_days: date_shift,
        keep_start_time,
        ..Default::default()
    };

    let reader = BufReader::new(File::open(input)?);
    let writer = BufWriter::new(File::create(output)?);
    let report = deidentify_stream(reader, writer, &cfg)?;

    println!("De-identified: {} -> {}", input.display(), output.display());
    println!("  Subject Code    : {}", report.subject_code);
    println!(
        "  Start Date      : {} -> {}",
        report.original_header.start_date, report.scrubbed_header.start_date
    );
    println!(
        "  TAL Redactions  : {} ({} records modified, {} equal-byte fallbacks)",
        report.tal_findings_total, report.tal_records_modified, report.tal_fallback_count
    );
    println!(
        "  Byte Invariance : {} == {} bytes",
        report.input_bytes, report.output_bytes
    );
    println!(
        "  Signal QC       : {}",
        format_qc_status(report.qc.overall_status)
    );
    println!("  Input SHA-256   : {}", report.input_sha256);
    println!("  Output SHA-256  : {}", report.output_sha256);

    if let Some(csv_path) = audit_csv {
        let csv = format_audit_csv(&[(
            input.display().to_string(),
            output.display().to_string(),
            report.clone(),
        )]);
        fs::write(csv_path, csv)?;
        println!("  Audit CSV saved : {}", csv_path.display());
    }

    if let Some(json_path) = audit_json {
        fs::write(json_path, serde_json::to_string_pretty(&report)?)?;
        println!("  Audit JSON saved: {}", json_path.display());
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_batch_deid(
    input_dir: &Path,
    output_dir: &Path,
    subject_prefix: &str,
    extra_terms: &[String],
    pii_rules: Option<&Path>,
    mapping_csv: Option<&Path>,
    date_shift: Option<i64>,
    keep_start_time: bool,
    audit_csv: Option<&Path>,
    audit_json: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !input_dir.is_dir() {
        return Err(format!("batch input is not a directory: {}", input_dir.display()).into());
    }
    fs::create_dir_all(output_dir)?;

    let (base_terms, custom_regexes) = load_pii_rules(extra_terms, pii_rules)?;
    let mapping_rows = match mapping_csv {
        Some(path) => Some(parse_batch_mapping_csv(&fs::read_to_string(path)?)?),
        None => None,
    };
    let edf_files = list_edf_files(input_dir)?;
    if edf_files.is_empty() {
        return Err(format!("no .edf/.bdf files found in {}", input_dir.display()).into());
    }

    let base_prefix =
        subject_prefix.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-' || c == '_');
    let prefix = if base_prefix.is_empty() {
        "SUBJ"
    } else {
        base_prefix
    };

    let mut code_counts: HashMap<String, usize> = HashMap::new();
    let mut rows: Vec<(String, String, DeidReport)> = Vec::with_capacity(edf_files.len());
    for (idx, src_path) in edf_files.iter().enumerate() {
        let (code, effective_shift, mut file_terms) = if let Some(ref map) = mapping_rows {
            let entry = find_mapping_for_path(map, src_path)
                .ok_or_else(|| format!("no mapping CSV entry found for {}", src_path.display()))?;
            let mut merged = base_terms.clone();
            merged.extend(entry.extra_terms.iter().cloned());
            (
                entry.subject_code.clone(),
                entry.date_shift_days.or(date_shift),
                merged,
            )
        } else {
            (
                format!("{prefix}-{:03}", idx + 1),
                date_shift,
                base_terms.clone(),
            )
        };
        file_terms.sort();
        file_terms.dedup();

        let out_ext = if src_path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("bdf"))
        {
            "bdf"
        } else {
            "edf"
        };
        // Avoid clobbering output files when multiple longitudinal visits share the same subject_code
        let count = code_counts.entry(code.clone()).or_insert(0);
        *count += 1;
        let out_filename = if *count == 1 {
            format!("{code}.{out_ext}")
        } else {
            format!("{code}_{count}.{out_ext}")
        };
        let dst_path = output_dir.join(out_filename);
        let cfg = DeidConfig {
            subject_code: code.clone(),
            extra_terms: file_terms,
            custom_regexes: custom_regexes.clone(),
            date_shift_days: effective_shift,
            keep_start_time,
            ..Default::default()
        };
        let reader = BufReader::new(File::open(src_path)?);
        let writer = BufWriter::new(File::create(&dst_path)?);
        let report = deidentify_stream(reader, writer, &cfg)?;
        println!(
            "[{}/{}] {} -> {} (code={}, TAL redactions={}, QC={})",
            idx + 1,
            edf_files.len(),
            src_path.display(),
            dst_path.display(),
            code,
            report.tal_findings_total,
            format_qc_status(report.qc.overall_status)
        );
        rows.push((
            src_path.display().to_string(),
            dst_path.display().to_string(),
            report,
        ));
    }

    if let Some(csv_path) = audit_csv {
        fs::write(csv_path, format_audit_csv(&rows))?;
        println!("Batch Audit CSV saved : {}", csv_path.display());
    }
    if let Some(json_path) = audit_json {
        let reports: Vec<&DeidReport> = rows.iter().map(|(_, _, r)| r).collect();
        fs::write(json_path, serde_json::to_string_pretty(&reports)?)?;
        println!("Batch Audit JSON saved: {}", json_path.display());
    }

    Ok(())
}

fn run_single_verify(
    input: &Path,
    extra_terms: &[String],
    audit_csv: Option<&Path>,
    expected_sha256: Option<String>,
    subject_code: Option<String>,
    allow_non_zero_start_time: bool,
    as_json: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let audit_entries = load_audit_csv(audit_csv)?;
    let matched = audit_entries
        .as_deref()
        .and_then(|entries| find_audit_entry(entries, input));

    if audit_csv.is_some() && matched.is_none() {
        return Err(format!(
            "no matching output_file entry found in audit CSV for {}",
            input.display()
        )
        .into());
    }

    let cfg = VerifyConfig {
        extra_terms: extra_terms.to_vec(),
        expected_sha256: expected_sha256.or_else(|| matched.map(|m| m.output_sha256.clone())),
        expected_subject_code: subject_code.or_else(|| matched.map(|m| m.subject_code.clone())),
        allow_non_zero_start_time,
    };

    let report = verify_stream(BufReader::new(File::open(input)?), &cfg)?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(report.passed);
    }

    println!("=== EDFShield Verify: {} ===", input.display());
    println!(
        "Status       : {}",
        if report.passed { "PASS" } else { "FAIL" }
    );
    println!("SHA-256      : {}", report.sha256);
    println!("Patient ID   : {}", report.header.patient_id);
    println!("Recording ID : {}", report.header.recording_id);
    println!(
        "Start        : {} {}",
        report.header.start_date, report.header.start_time
    );
    println!("TAL Residual : {}", report.tal_findings_total);
    if !report.issues.is_empty() {
        println!("\n--- Verification Failures ({}) ---", report.issues.len());
        for issue in &report.issues {
            println!(
                "  - [{:?}] ({}): {}",
                issue.kind, issue.field, issue.message
            );
        }
    }

    Ok(report.passed)
}

fn run_batch_verify(
    input_dir: &Path,
    extra_terms: &[String],
    audit_csv: Option<&Path>,
    allow_non_zero_start_time: bool,
    as_json: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    if !input_dir.is_dir() {
        return Err(format!("batch input is not a directory: {}", input_dir.display()).into());
    }
    let edf_files = list_edf_files(input_dir)?;
    if edf_files.is_empty() {
        return Err(format!("no .edf/.bdf files found in {}", input_dir.display()).into());
    }

    let audit_entries = load_audit_csv(audit_csv)?;
    let mut results: Vec<serde_json::Value> = Vec::with_capacity(edf_files.len());
    let mut all_passed = true;

    for (idx, path) in edf_files.iter().enumerate() {
        let matched = audit_entries
            .as_deref()
            .and_then(|entries| find_audit_entry(entries, path));
        if audit_csv.is_some() && matched.is_none() {
            return Err(format!(
                "no matching output_file entry found in audit CSV for {}",
                path.display()
            )
            .into());
        }

        let cfg = VerifyConfig {
            extra_terms: extra_terms.to_vec(),
            expected_sha256: matched.map(|m| m.output_sha256.clone()),
            expected_subject_code: matched.map(|m| m.subject_code.clone()),
            allow_non_zero_start_time,
        };
        let report = verify_stream(BufReader::new(File::open(path)?), &cfg)?;
        if !report.passed {
            all_passed = false;
        }
        if !as_json {
            println!(
                "[{}/{}] {} -> {} (TAL residual={}, issues={})",
                idx + 1,
                edf_files.len(),
                path.display(),
                if report.passed { "PASS" } else { "FAIL" },
                report.tal_findings_total,
                report.issues.len()
            );
            for issue in &report.issues {
                println!(
                    "    - [{:?}] ({}): {}",
                    issue.kind, issue.field, issue.message
                );
            }
        }
        results.push(serde_json::json!({
            "file": path.display().to_string(),
            "report": report,
        }));
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&results)?);
    }

    Ok(all_passed)
}

fn list_edf_files(dir: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut edf_files: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("edf") || ext.eq_ignore_ascii_case("bdf")
                    })
        })
        .collect();
    edf_files.sort();
    Ok(edf_files)
}

fn load_audit_csv(
    audit_csv: Option<&Path>,
) -> Result<Option<Vec<AuditCsvEntry>>, Box<dyn std::error::Error>> {
    match audit_csv {
        Some(path) => {
            let content = fs::read_to_string(path)?;
            Ok(Some(parse_audit_csv(&content)?))
        }
        None => Ok(None),
    }
}

fn find_audit_entry<'a>(entries: &'a [AuditCsvEntry], target: &Path) -> Option<&'a AuditCsvEntry> {
    let target_str = target.to_string_lossy();
    if let Some(exact) = entries.iter().find(|e| e.output_file == target_str) {
        return Some(exact);
    }
    let target_name = target.file_name()?.to_string_lossy();
    entries.iter().find(|e| {
        Path::new(&e.output_file)
            .file_name()
            .is_some_and(|n| n.to_string_lossy() == target_name)
    })
}

fn format_qc_status(status: QcStatus) -> &'static str {
    match status {
        QcStatus::Pass => "PASS",
        QcStatus::Warn => "WARN",
        QcStatus::Fail => "FAIL",
    }
}
