use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use edfshield_core::{
    deidentify_stream, format_audit_csv, generate_demo_psg, inspect_stream, DeidConfig, DeidReport,
    QcStatus,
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
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Demo { output } => run_demo(&output),
        Commands::Inspect {
            input,
            extra_terms,
            json,
        } => run_inspect(&input, &extra_terms, json),
        Commands::Deid {
            input,
            output,
            subject_code,
            extra_terms,
            date_shift,
            keep_start_time,
            batch,
            audit_csv,
            audit_json,
        } => {
            if batch {
                run_batch_deid(
                    &input,
                    &output,
                    &subject_code,
                    &extra_terms,
                    date_shift,
                    keep_start_time,
                    audit_csv.as_deref(),
                    audit_json.as_deref(),
                )
            } else {
                run_single_deid(
                    &input,
                    &output,
                    &subject_code,
                    &extra_terms,
                    date_shift,
                    keep_start_time,
                    audit_csv.as_deref(),
                    audit_json.as_deref(),
                )
            }
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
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
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let file = File::open(input)?;
    let report = inspect_stream(BufReader::new(file), extra_terms)?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("=== EDFShield Inspect: {} ===", input.display());
    println!("SHA-256      : {}", report.input_sha256);
    println!(
        "Format       : {} ({} bytes, {} records x {}s = {:.1}s)",
        if report.header.is_edf_plus {
            "EDF+"
        } else {
            "EDF"
        },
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
        "{:<16} {:>8} {:>10} {:>10} {:>8}",
        "Channel", "Rate(Hz)", "Flatline%", "Clipping%", "Status"
    );
    for ch in &report.qc.channels {
        println!(
            "{:<16} {:>8.1} {:>9.2}% {:>9.2}% {:>8}",
            ch.label,
            ch.sample_rate_hz,
            ch.flatline_ratio * 100.0,
            ch.clipping_ratio * 100.0,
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
    date_shift: Option<i64>,
    keep_start_time: bool,
    audit_csv: Option<&Path>,
    audit_json: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let cfg = DeidConfig {
        subject_code: subject_code.to_string(),
        extra_terms: extra_terms.to_vec(),
        date_shift_days: date_shift,
        keep_start_time,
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
    date_shift: Option<i64>,
    keep_start_time: bool,
    audit_csv: Option<&Path>,
    audit_json: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !input_dir.is_dir() {
        return Err(format!("batch input is not a directory: {}", input_dir.display()).into());
    }
    fs::create_dir_all(output_dir)?;

    let mut edf_files: Vec<PathBuf> = fs::read_dir(input_dir)?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("edf"))
        })
        .collect();
    edf_files.sort();

    if edf_files.is_empty() {
        return Err(format!("no .edf files found in {}", input_dir.display()).into());
    }

    let base_prefix =
        subject_prefix.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-' || c == '_');
    let prefix = if base_prefix.is_empty() {
        "SUBJ"
    } else {
        base_prefix
    };

    let mut rows: Vec<(String, String, DeidReport)> = Vec::with_capacity(edf_files.len());
    for (idx, src_path) in edf_files.iter().enumerate() {
        let code = format!("{prefix}-{:03}", idx + 1);
        let dst_path = output_dir.join(format!("{code}.edf"));
        let cfg = DeidConfig {
            subject_code: code.clone(),
            extra_terms: extra_terms.to_vec(),
            date_shift_days: date_shift,
            keep_start_time,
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

fn format_qc_status(status: QcStatus) -> &'static str {
    match status {
        QcStatus::Pass => "PASS",
        QcStatus::Warn => "WARN",
        QcStatus::Fail => "FAIL",
    }
}
