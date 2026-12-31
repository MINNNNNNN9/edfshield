use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;

use clap::{Parser, Subcommand};
use edfshield_core::{
    bids_data_file_path, deidentify_stream, find_mapping_for_path, format_anomaly_summary,
    format_audit_csv, generate_demo_psg, inspect_stream_with_options, parse_audit_csv,
    parse_batch_mapping_csv, render_deid_report_html, render_inspect_report_html, verify_stream,
    write_bids_sidecars, AuditCsvEntry, CustomRegexRule, DeidConfig, DeidReport, FileFormat,
    PiiRulesConfig, QcStatus, QcThresholds, VerifyConfig, VerifyReport,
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
        report_html: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// De-identify a single EDF/EDF+ file or a folder (--batch)
    Deid {
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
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
        /// Secret study seed for deterministic per-subject date shifting (-30 to -3650 days)
        #[arg(long)]
        date_shift_seed: Option<String>,
        #[arg(long)]
        keep_start_time: bool,
        /// Scrub sensitive metadata in signal transducer/prefiltering/reserved fields
        #[arg(long)]
        scrub_signal_headers: bool,
        /// Export de-identified file(s) and BIDS EEG sidecars into this BIDS root directory
        #[arg(long)]
        bids_out: Option<PathBuf>,
        #[arg(long, default_value = "sleep")]
        bids_task: String,
        #[arg(long)]
        bids_session: Option<String>,
        #[arg(long)]
        batch: bool,
        #[arg(long)]
        recursive: bool,
        #[arg(short = 'j', long)]
        jobs: Option<usize>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        continue_on_error: bool,
        #[arg(long)]
        audit_csv: Option<PathBuf>,
        #[arg(long)]
        audit_json: Option<PathBuf>,
        #[arg(long)]
        report_html: Option<PathBuf>,
    },
    /// Verify a de-identified EDF/EDF+ file or folder (--batch) for zero residual PII and hash integrity
    Verify {
        input: PathBuf,
        #[arg(long, value_delimiter = ',')]
        extra_terms: Vec<String>,
        #[arg(long)]
        pii_rules: Option<PathBuf>,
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
        recursive: bool,
        #[arg(short = 'j', long)]
        jobs: Option<usize>,
        #[arg(long)]
        continue_on_error: bool,
        #[arg(long)]
        json: bool,
    },
}

struct BatchDeidPlan {
    src_path: PathBuf,
    dst_path: PathBuf,
    run_opt: Option<usize>,
    config: DeidConfig,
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
            report_html,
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
            run_inspect(
                &input,
                &extra_terms,
                pii_rules.as_deref(),
                thresholds,
                report_html.as_deref(),
                json,
            )
            .map(|()| true)
        }
        Commands::Deid {
            input,
            output,
            subject_code,
            extra_terms,
            pii_rules,
            mapping_csv,
            date_shift,
            date_shift_seed,
            keep_start_time,
            scrub_signal_headers,
            bids_out,
            bids_task,
            bids_session,
            batch,
            recursive,
            jobs,
            dry_run,
            continue_on_error,
            audit_csv,
            audit_json,
            report_html,
        } => {
            if output.is_none() && bids_out.is_none() {
                eprintln!("Error: specify either --output (-o) or --bids-out");
                return ExitCode::FAILURE;
            }
            if batch {
                run_batch_deid(
                    &input,
                    output.as_deref(),
                    &subject_code,
                    &extra_terms,
                    pii_rules.as_deref(),
                    mapping_csv.as_deref(),
                    date_shift,
                    date_shift_seed.as_deref(),
                    keep_start_time,
                    scrub_signal_headers,
                    bids_out.as_deref(),
                    &bids_task,
                    bids_session.as_deref(),
                    recursive,
                    jobs,
                    dry_run,
                    continue_on_error,
                    audit_csv.as_deref(),
                    audit_json.as_deref(),
                    report_html.as_deref(),
                )
            } else {
                if mapping_csv.is_some() {
                    eprintln!("Error: --mapping-csv is only supported together with --batch");
                    return ExitCode::FAILURE;
                }
                if recursive {
                    eprintln!("Error: --recursive is only supported together with --batch");
                    return ExitCode::FAILURE;
                }
                if dry_run {
                    let target_display = output
                        .as_deref()
                        .or(bids_out.as_deref())
                        .map(|p| p.display().to_string())
                        .unwrap_or_default();
                    println!(
                        "[DRY-RUN] {} -> {} (code={}, date_shift={:?})",
                        input.display(),
                        target_display,
                        subject_code,
                        date_shift
                    );
                    return ExitCode::SUCCESS;
                }
                run_single_deid(
                    &input,
                    output.as_deref(),
                    &subject_code,
                    &extra_terms,
                    pii_rules.as_deref(),
                    date_shift,
                    date_shift_seed.as_deref(),
                    keep_start_time,
                    scrub_signal_headers,
                    bids_out.as_deref(),
                    &bids_task,
                    bids_session.as_deref(),
                    audit_csv.as_deref(),
                    audit_json.as_deref(),
                    report_html.as_deref(),
                )
                .map(|()| true)
            }
        }
        Commands::Verify {
            input,
            extra_terms,
            pii_rules,
            audit_csv,
            expected_sha256,
            subject_code,
            allow_non_zero_start_time,
            batch,
            recursive,
            jobs,
            continue_on_error,
            json,
        } => {
            if batch {
                run_batch_verify(
                    &input,
                    &extra_terms,
                    pii_rules.as_deref(),
                    audit_csv.as_deref(),
                    allow_non_zero_start_time,
                    recursive,
                    jobs,
                    continue_on_error,
                    json,
                )
            } else {
                if recursive {
                    eprintln!("Error: --recursive is only supported together with --batch");
                    return ExitCode::FAILURE;
                }
                run_single_verify(
                    &input,
                    &extra_terms,
                    pii_rules.as_deref(),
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

fn resolve_jobs(jobs: Option<usize>, item_count: usize) -> Result<usize, String> {
    let requested = match jobs {
        Some(0) => return Err("--jobs must be at least 1".to_string()),
        Some(n) => n,
        None => thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1),
    };
    Ok(requested.min(item_count.max(1)))
}

fn run_parallel<T, R, F>(items: &[T], jobs: usize, worker_fn: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(usize, &T) -> R + Sync,
{
    if items.is_empty() {
        return Vec::new();
    }
    let worker_count = jobs.clamp(1, items.len());
    if worker_count == 1 {
        return items
            .iter()
            .enumerate()
            .map(|(idx, item)| worker_fn(idx, item))
            .collect();
    }

    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let next_idx = &next_idx;
            let results = &results;
            let worker_fn = &worker_fn;
            scope.spawn(move || loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= items.len() {
                    break;
                }
                let out = worker_fn(idx, &items[idx]);
                if let Ok(mut guard) = results.lock() {
                    guard[idx] = Some(out);
                }
            });
        }
    });

    results
        .into_inner()
        .expect("worker mutex poisoned")
        .into_iter()
        .map(|slot| slot.expect("every batch item must produce a result"))
        .collect()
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
    report_html: Option<&Path>,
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

    if let Some(html_path) = report_html {
        if let Some(parent) = html_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            html_path,
            render_inspect_report_html(&input.display().to_string(), &report),
        )?;
    }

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
    if !report.signal_header_findings.is_empty() {
        println!(
            "Signal Header PII findings: {}",
            report.signal_header_findings.len()
        );
        for f in &report.signal_header_findings {
            println!(
                "  - [ch#{} {}] {}: {}",
                f.signal_index,
                f.channel_label,
                f.field,
                f.categories.join(", ")
            );
        }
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
        if !ch.anomalies.is_empty() {
            println!("    Anomalies: {}", format_anomaly_summary(&ch.anomalies));
        }
    }
    if let Some(html_path) = report_html {
        println!("\nHTML Report saved: {}", html_path.display());
    }

    Ok(())
}

fn detect_format_from_path(path: &Path) -> FileFormat {
    if path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("bdf"))
    {
        FileFormat::Bdf
    } else {
        FileFormat::Edf
    }
}

#[allow(clippy::too_many_arguments)]
fn run_single_deid(
    input: &Path,
    output: Option<&Path>,
    subject_code: &str,
    extra_terms: &[String],
    pii_rules: Option<&Path>,
    date_shift: Option<i64>,
    date_shift_seed: Option<&str>,
    keep_start_time: bool,
    scrub_signal_headers: bool,
    bids_out: Option<&Path>,
    bids_task: &str,
    bids_session: Option<&str>,
    audit_csv: Option<&Path>,
    audit_json: Option<&Path>,
    report_html: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let target_output: PathBuf = match (output, bids_out) {
        (Some(out), _) => out.to_path_buf(),
        (None, Some(bids_root)) => bids_data_file_path(
            bids_root,
            subject_code,
            bids_session,
            bids_task,
            None,
            detect_format_from_path(input),
        ),
        (None, None) => return Err("either --output (-o) or --bids-out must be specified".into()),
    };

    if let Some(parent) = target_output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    let (merged_terms, custom_regexes) = load_pii_rules(extra_terms, pii_rules)?;
    let cfg = DeidConfig {
        subject_code: subject_code.to_string(),
        extra_terms: merged_terms,
        custom_regexes,
        date_shift_days: date_shift,
        date_shift_seed: date_shift_seed.map(str::to_string),
        keep_start_time,
        scrub_signal_headers,
        ..Default::default()
    };

    let reader = BufReader::new(File::open(input)?);
    let writer = BufWriter::new(File::create(&target_output)?);
    let report = deidentify_stream(reader, writer, &cfg)?;

    println!(
        "De-identified: {} -> {}",
        input.display(),
        target_output.display()
    );
    println!("  Subject Code    : {}", report.subject_code);
    println!(
        "  Start Date      : {} -> {}",
        report.original_header.start_date, report.scrubbed_header.start_date
    );
    println!(
        "  TAL Redactions  : {} ({} records modified, {} equal-byte fallbacks)",
        report.tal_findings_total, report.tal_records_modified, report.tal_fallback_count
    );
    if report.signal_headers_scrubbed > 0 {
        println!(
            "  Signal Headers  : {} fields scrubbed",
            report.signal_headers_scrubbed
        );
    }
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

    if let Some(bids_root) = bids_out {
        let bids_data_path = bids_data_file_path(
            bids_root,
            &report.subject_code,
            bids_session,
            bids_task,
            None,
            report.scrubbed_header.format,
        );
        if target_output != bids_data_path {
            if let Some(parent) = bids_data_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
            {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&target_output, &bids_data_path)?;
        }
        let bids_paths = write_bids_sidecars(bids_root, &bids_data_path, bids_task, &report.qc)?;
        println!("  BIDS Export     : {}", bids_paths.data_file.display());
    }

    let row = (
        input.display().to_string(),
        target_output.display().to_string(),
        report.clone(),
    );
    if let Some(csv_path) = audit_csv {
        let csv = format_audit_csv(std::slice::from_ref(&row));
        fs::write(csv_path, csv)?;
        println!("  Audit CSV saved : {}", csv_path.display());
    }

    if let Some(json_path) = audit_json {
        fs::write(json_path, serde_json::to_string_pretty(&report)?)?;
        println!("  Audit JSON saved: {}", json_path.display());
    }

    if let Some(html_path) = report_html {
        if let Some(parent) = html_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            html_path,
            render_deid_report_html(std::slice::from_ref(&row)),
        )?;
        println!("  HTML Report     : {}", html_path.display());
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_batch_deid(
    input_dir: &Path,
    output_dir: Option<&Path>,
    subject_prefix: &str,
    extra_terms: &[String],
    pii_rules: Option<&Path>,
    mapping_csv: Option<&Path>,
    date_shift: Option<i64>,
    date_shift_seed: Option<&str>,
    keep_start_time: bool,
    scrub_signal_headers: bool,
    bids_out: Option<&Path>,
    bids_task: &str,
    bids_session: Option<&str>,
    recursive: bool,
    jobs: Option<usize>,
    dry_run: bool,
    continue_on_error: bool,
    audit_csv: Option<&Path>,
    audit_json: Option<&Path>,
    report_html: Option<&Path>,
) -> Result<bool, Box<dyn std::error::Error>> {
    if !input_dir.is_dir() {
        return Err(format!("batch input is not a directory: {}", input_dir.display()).into());
    }
    if output_dir.is_none() && bids_out.is_none() {
        return Err("either --output (-o) or --bids-out must be specified".into());
    }

    let (base_terms, custom_regexes) = load_pii_rules(extra_terms, pii_rules)?;
    let mapping_rows = match mapping_csv {
        Some(path) => Some(parse_batch_mapping_csv(&fs::read_to_string(path)?)?),
        None => None,
    };
    let edf_files = list_edf_files(input_dir, recursive)?;
    if edf_files.is_empty() {
        return Err(format!("no .edf/.bdf files found in {}", input_dir.display()).into());
    }

    let worker_jobs = resolve_jobs(jobs, edf_files.len())?;

    let base_prefix =
        subject_prefix.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-' || c == '_');
    let prefix = if base_prefix.is_empty() {
        "SUBJ"
    } else {
        base_prefix
    };

    // Build deterministic per-file plan before parallel execution
    let mut dst_counts: HashMap<(PathBuf, String), usize> = HashMap::new();
    let mut plans: Vec<BatchDeidPlan> = Vec::with_capacity(edf_files.len());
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

        let fmt = detect_format_from_path(src_path);
        let out_ext = match fmt {
            FileFormat::Bdf => "bdf",
            FileFormat::Edf => "edf",
        };

        let (dst_path, run_opt) = match (output_dir, bids_out) {
            (Some(out_dir), _) => {
                let target_dir = if recursive {
                    let rel_parent = src_path
                        .strip_prefix(input_dir)
                        .ok()
                        .and_then(|rel| rel.parent())
                        .unwrap_or_else(|| Path::new(""));
                    out_dir.join(rel_parent)
                } else {
                    out_dir.to_path_buf()
                };
                // Avoid clobbering output files when multiple longitudinal visits share the same subject_code
                let count = dst_counts
                    .entry((target_dir.clone(), code.clone()))
                    .or_insert(0);
                *count += 1;
                let run_opt = if *count == 1 { None } else { Some(*count) };
                let out_filename = if *count == 1 {
                    format!("{code}.{out_ext}")
                } else {
                    format!("{code}_{count}.{out_ext}")
                };
                (target_dir.join(out_filename), run_opt)
            }
            (None, Some(bids_root)) => {
                let count = dst_counts
                    .entry((bids_root.to_path_buf(), code.clone()))
                    .or_insert(0);
                *count += 1;
                let run_opt = if *count == 1 { None } else { Some(*count) };
                (
                    bids_data_file_path(bids_root, &code, bids_session, bids_task, run_opt, fmt),
                    run_opt,
                )
            }
            (None, None) => unreachable!(),
        };

        plans.push(BatchDeidPlan {
            src_path: src_path.clone(),
            dst_path,
            run_opt,
            config: DeidConfig {
                subject_code: code,
                extra_terms: file_terms,
                custom_regexes: custom_regexes.clone(),
                date_shift_days: effective_shift,
                date_shift_seed: date_shift_seed.map(str::to_string),
                keep_start_time,
                scrub_signal_headers,
                ..Default::default()
            },
        });
    }

    if dry_run {
        println!(
            "=== DRY-RUN Batch De-ID ({} files, recursive={}, jobs={}) ===",
            plans.len(),
            recursive,
            worker_jobs
        );
        for (idx, plan) in plans.iter().enumerate() {
            println!(
                "[{}/{}] {} -> {} (code={}, date_shift={:?})",
                idx + 1,
                plans.len(),
                plan.src_path.display(),
                plan.dst_path.display(),
                plan.config.subject_code,
                plan.config.date_shift_days
            );
        }
        return Ok(true);
    }

    // Ensure all destination directories exist up-front before parallel workers write files
    if let Some(dir) = output_dir {
        fs::create_dir_all(dir)?;
    }
    if let Some(bids_root) = bids_out {
        fs::create_dir_all(bids_root)?;
    }
    for plan in &plans {
        if let Some(parent) = plan.dst_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
    }

    let outcomes: Vec<Result<DeidReport, String>> = run_parallel(&plans, worker_jobs, |_, plan| {
        let reader = File::open(&plan.src_path)
            .map(BufReader::new)
            .map_err(|e| format!("failed to open {}: {e}", plan.src_path.display()))?;
        let writer = File::create(&plan.dst_path)
            .map(BufWriter::new)
            .map_err(|e| format!("failed to create {}: {e}", plan.dst_path.display()))?;
        match deidentify_stream(reader, writer, &plan.config) {
            Ok(report) => Ok(report),
            Err(e) => {
                let _ = fs::remove_file(&plan.dst_path);
                Err(format!("{}: {e}", plan.src_path.display()))
            }
        }
    });

    let mut rows: Vec<(String, String, DeidReport)> = Vec::with_capacity(plans.len());
    let mut errors: Vec<String> = Vec::new();
    for (idx, (plan, outcome)) in plans.iter().zip(outcomes).enumerate() {
        match outcome {
            Ok(report) => {
                if let Some(bids_root) = bids_out {
                    let bids_data_path = bids_data_file_path(
                        bids_root,
                        &report.subject_code,
                        bids_session,
                        bids_task,
                        plan.run_opt,
                        report.scrubbed_header.format,
                    );
                    if plan.dst_path != bids_data_path {
                        if let Some(parent) = bids_data_path
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                        {
                            fs::create_dir_all(parent)?;
                        }
                        fs::copy(&plan.dst_path, &bids_data_path)?;
                    }
                    write_bids_sidecars(bids_root, &bids_data_path, bids_task, &report.qc)?;
                }
                println!(
                    "[{}/{}] {} -> {} (code={}, TAL redactions={}, QC={})",
                    idx + 1,
                    plans.len(),
                    plan.src_path.display(),
                    plan.dst_path.display(),
                    plan.config.subject_code,
                    report.tal_findings_total,
                    format_qc_status(report.qc.overall_status)
                );
                rows.push((
                    plan.src_path.display().to_string(),
                    plan.dst_path.display().to_string(),
                    report,
                ));
            }
            Err(err) => {
                if !continue_on_error {
                    return Err(err.into());
                }
                eprintln!("[{}/{}] ERROR: {err}", idx + 1, plans.len());
                errors.push(err);
            }
        }
    }

    if let Some(csv_path) = audit_csv {
        if !rows.is_empty() {
            fs::write(csv_path, format_audit_csv(&rows))?;
            println!("Batch Audit CSV saved : {}", csv_path.display());
        }
    }
    if let Some(json_path) = audit_json {
        if !rows.is_empty() {
            let reports: Vec<&DeidReport> = rows.iter().map(|(_, _, r)| r).collect();
            fs::write(json_path, serde_json::to_string_pretty(&reports)?)?;
            println!("Batch Audit JSON saved: {}", json_path.display());
        }
    }
    if let Some(html_path) = report_html {
        if let Some(parent) = html_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(html_path, render_deid_report_html(&rows))?;
        println!("Batch HTML Report saved: {}", html_path.display());
    }

    if !errors.is_empty() {
        eprintln!(
            "Batch completed with {} error(s) out of {} file(s).",
            errors.len(),
            plans.len()
        );
        return Ok(false);
    }

    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn run_single_verify(
    input: &Path,
    extra_terms: &[String],
    pii_rules: Option<&Path>,
    audit_csv: Option<&Path>,
    expected_sha256: Option<String>,
    subject_code: Option<String>,
    allow_non_zero_start_time: bool,
    as_json: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let (merged_terms, custom_regexes) = load_pii_rules(extra_terms, pii_rules)?;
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
        extra_terms: merged_terms,
        custom_regexes,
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

#[allow(clippy::too_many_arguments)]
fn run_batch_verify(
    input_dir: &Path,
    extra_terms: &[String],
    pii_rules: Option<&Path>,
    audit_csv: Option<&Path>,
    allow_non_zero_start_time: bool,
    recursive: bool,
    jobs: Option<usize>,
    continue_on_error: bool,
    as_json: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    if !input_dir.is_dir() {
        return Err(format!("batch input is not a directory: {}", input_dir.display()).into());
    }
    let (merged_terms, custom_regexes) = load_pii_rules(extra_terms, pii_rules)?;
    let edf_files = list_edf_files(input_dir, recursive)?;
    if edf_files.is_empty() {
        return Err(format!("no .edf/.bdf files found in {}", input_dir.display()).into());
    }

    let worker_jobs = resolve_jobs(jobs, edf_files.len())?;
    let audit_entries = load_audit_csv(audit_csv)?;

    let mut verify_plans: Vec<(PathBuf, VerifyConfig)> = Vec::with_capacity(edf_files.len());
    for path in &edf_files {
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
        verify_plans.push((
            path.clone(),
            VerifyConfig {
                extra_terms: merged_terms.clone(),
                custom_regexes: custom_regexes.clone(),
                expected_sha256: matched.map(|m| m.output_sha256.clone()),
                expected_subject_code: matched.map(|m| m.subject_code.clone()),
                allow_non_zero_start_time,
            },
        ));
    }

    let outcomes: Vec<Result<VerifyReport, String>> =
        run_parallel(&verify_plans, worker_jobs, |_, (path, cfg)| {
            let reader = File::open(path)
                .map(BufReader::new)
                .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
            verify_stream(reader, cfg).map_err(|e| format!("{}: {e}", path.display()))
        });

    let mut results: Vec<serde_json::Value> = Vec::with_capacity(verify_plans.len());
    let mut all_passed = true;

    for (idx, ((path, _), outcome)) in verify_plans.iter().zip(outcomes).enumerate() {
        match outcome {
            Ok(report) => {
                if !report.passed {
                    all_passed = false;
                }
                if !as_json {
                    println!(
                        "[{}/{}] {} -> {} (TAL residual={}, issues={})",
                        idx + 1,
                        verify_plans.len(),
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
            Err(err) => {
                if !continue_on_error {
                    return Err(err.into());
                }
                all_passed = false;
                if !as_json {
                    eprintln!("[{}/{}] ERROR: {err}", idx + 1, verify_plans.len());
                }
                results.push(serde_json::json!({
                    "file": path.display().to_string(),
                    "error": err,
                }));
            }
        }
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&results)?);
    }

    Ok(all_passed)
}

fn list_edf_files(dir: &Path, recursive: bool) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut edf_files = Vec::new();
    collect_edf_files(dir, recursive, &mut edf_files)?;
    edf_files.sort();
    Ok(edf_files)
}

fn collect_edf_files(
    dir: &Path,
    recursive: bool,
    out: &mut Vec<PathBuf>,
) -> Result<(), std::io::Error> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            if recursive {
                collect_edf_files(&path, true, out)?;
            }
        } else if path.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("edf") || ext.eq_ignore_ascii_case("bdf")
                })
        {
            out.push(path);
        }
    }
    Ok(())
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
