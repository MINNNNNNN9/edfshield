use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::deid::{DeidReport, InspectReport};
use crate::header::FileFormat;
use crate::qc::{ChannelQc, QcAnomalyKind, QcAnomalySegment, QcStatus, SignalQcReport};

const REPORT_CSS: &str = r#"
:root {
  --bg: #0f172a;
  --panel: #1e293b;
  --surface: #0b1220;
  --border: #334155;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --pass: #22c55e;
  --warn: #f59e0b;
  --fail: #ef4444;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 1.5rem;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.wrap { max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 1rem; }
.header {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 0.5rem;
  border-bottom: 1px solid var(--border);
  padding-bottom: 0.75rem;
}
.header h1 { margin: 0; font-size: 1.45rem; }
.sub { color: var(--muted); font-size: 0.85rem; }
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 0.8rem;
}
.kpi {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.85rem 1rem;
}
.kpi-label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
.kpi-val { font-size: 1.35rem; font-weight: 700; margin-top: 0.2rem; }
.card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1rem 1.2rem;
}
.card h2 { margin: 0 0 0.75rem; font-size: 1.1rem; }
.card h3 { margin: 1rem 0 0.5rem; font-size: 0.95rem; color: var(--accent); }
.privacy-banner {
  background: rgba(34, 197, 94, 0.12);
  border: 1px solid rgba(34, 197, 94, 0.35);
  color: #86efac;
  padding: 0.6rem 0.9rem;
  border-radius: 8px;
  font-size: 0.85rem;
}
table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
th, td { padding: 0.45rem 0.55rem; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; }
.badge {
  display: inline-block;
  padding: 0.12rem 0.45rem;
  border-radius: 4px;
  font-weight: 600;
  font-size: 0.74rem;
}
.badge.PASS { background: rgba(34, 197, 94, 0.2); color: var(--pass); }
.badge.WARN { background: rgba(245, 158, 11, 0.2); color: var(--warn); }
.badge.FAIL { background: rgba(239, 68, 68, 0.2); color: var(--fail); }
.timeline-track {
  position: relative;
  height: 14px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 4px;
  overflow: hidden;
  min-width: 140px;
}
.timeline-seg {
  position: absolute;
  top: 0;
  bottom: 0;
  min-width: 3px;
  opacity: 0.9;
}
.seg-FLATLINE { background: #ef4444; }
.seg-CLIPPING { background: #f97316; }
.seg-MAINS50HZ, .seg-MAINS60HZ { background: #eab308; }
.seg-list { font-size: 0.78rem; color: var(--muted); margin-top: 0.25rem; }
@media print {
  body { background: #fff; color: #111; padding: 0.5rem; }
  .card, .kpi { background: #fff; border-color: #cbd5e1; break-inside: avoid; }
  .privacy-banner { background: #f0fdf4; color: #166534; border-color: #86efac; }
  .timeline-track { background: #f1f5f9; }
}
"#;

/// Render a self-contained, zero-external-dependency, zero-raw-PII HTML audit report
/// for single or batch de-identification outputs.
pub fn render_deid_report_html(rows: &[(String, String, DeidReport)]) -> String {
    let total_files = rows.len();
    let total_redactions: usize = rows.iter().map(|(_, _, r)| r.tal_findings_total).sum();
    let pass_count = rows
        .iter()
        .filter(|(_, _, r)| r.qc.overall_status == QcStatus::Pass)
        .count();
    let warn_count = rows
        .iter()
        .filter(|(_, _, r)| r.qc.overall_status == QcStatus::Warn)
        .count();
    let fail_count = rows
        .iter()
        .filter(|(_, _, r)| r.qc.overall_status == QcStatus::Fail)
        .count();
    let invariant_ok = rows
        .iter()
        .filter(|(_, _, r)| r.input_bytes == r.output_bytes)
        .count();

    let mut out = String::with_capacity(8192);
    write_html_head(&mut out, "EDFShield De-ID & Signal QC Audit Report");

    let _ = writeln!(out, "<div class=\"wrap\">");
    let _ = writeln!(
        out,
        "<header class=\"header\"><h1>EDFShield De-ID &amp; Signal QC Audit Report</h1><span class=\"sub\">100% Offline Single-File Report · Zero External Assets</span></header>"
    );
    let _ = writeln!(
        out,
        "<div class=\"privacy-banner\">Privacy Guarantee: This audit report intentionally omits all raw patient names, IDs, and unredacted header/TAL strings so it can be attached safely to IRB reviews and data delivery packages.</div>"
    );

    let _ = writeln!(out, "<section class=\"kpi-grid\">");
    write_kpi(&mut out, "Processed Files", &total_files.to_string());
    write_kpi(&mut out, "TAL Redactions", &total_redactions.to_string());
    write_kpi(
        &mut out,
        "Byte Invariance",
        &format!("{invariant_ok} / {total_files}"),
    );
    write_kpi(
        &mut out,
        "Signal QC (PASS / WARN / FAIL)",
        &format!("{pass_count} / {warn_count} / {fail_count}"),
    );
    let _ = writeln!(out, "</section>");

    for (idx, (src, dst, rep)) in rows.iter().enumerate() {
        let fmt_label =
            format_file_label(rep.scrubbed_header.format, rep.scrubbed_header.is_edf_plus);
        let qc_badge = status_badge(rep.qc.overall_status);
        let _ = writeln!(out, "<section class=\"card\">");
        let _ = writeln!(
            out,
            "<h2>#{num} · {code} ({fmt}) {badge}</h2>",
            num = idx + 1,
            code = html_escape(&rep.subject_code),
            fmt = fmt_label,
            badge = qc_badge
        );

        let _ = writeln!(out, "<h3>Integrity &amp; Header Scrubbing Summary</h3>");
        let _ = writeln!(
            out,
            "<table><tbody>\
             <tr><th>Source File</th><td><code>{src}</code></td><th>Output File</th><td><code>{dst}</code></td></tr>\
             <tr><th>Input SHA-256</th><td><code>{in_sha}</code></td><th>Output SHA-256</th><td><code>{out_sha}</code></td></tr>\
             <tr><th>Byte Invariance</th><td>{in_b} == {out_b} bytes</td><th>Date Shift</th><td>{shift}</td></tr>\
             <tr><th>Scrubbed Patient ID</th><td><code>{pat}</code></td><th>Scrubbed Recording ID</th><td><code>{rec}</code></td></tr>\
             <tr><th>Scrubbed Start</th><td><code>{sd} {st}</code></td><th>Original PII Fields</th><td><em>[OMITTED FOR PRIVACY]</em></td></tr>\
             </tbody></table>",
            src = html_escape(src),
            dst = html_escape(dst),
            in_sha = html_escape(&rep.input_sha256),
            out_sha = html_escape(&rep.output_sha256),
            in_b = rep.input_bytes,
            out_b = rep.output_bytes,
            shift = rep
                .date_shift_days
                .map_or_else(|| "Fixed baseline (1985-01-01)".to_string(), |d| format!("{d} days")),
            pat = html_escape(&rep.scrubbed_header.patient_id),
            rec = html_escape(&rep.scrubbed_header.recording_id),
            sd = html_escape(&rep.scrubbed_header.start_date),
            st = html_escape(&rep.scrubbed_header.start_time),
        );

        write_tal_summary(
            &mut out,
            rep.tal_findings_total,
            &rep.tal_findings_by_category,
            Some((rep.tal_records_modified, rep.tal_fallback_count)),
        );
        write_qc_section(&mut out, &rep.qc);
        let _ = writeln!(out, "</section>");
    }

    let _ = writeln!(out, "</div></body></html>");
    out
}

/// Render a self-contained, zero-raw-PII HTML report for `edfshield inspect`.
pub fn render_inspect_report_html(source_name: &str, report: &InspectReport) -> String {
    let mut out = String::with_capacity(6144);
    write_html_head(&mut out, "EDFShield Inspect & Signal QC Report");

    let fmt_label = format_file_label(report.header.format, report.header.is_edf_plus);
    let _ = writeln!(out, "<div class=\"wrap\">");
    let _ = writeln!(
        out,
        "<header class=\"header\"><h1>EDFShield Inspect &amp; Signal QC Report</h1><span class=\"sub\">100% Offline Single-File Report · Zero External Assets</span></header>"
    );
    let _ = writeln!(
        out,
        "<div class=\"privacy-banner\">Privacy Guarantee: Raw header patient/recording identifiers and TAL text are intentionally omitted from this HTML report.</div>"
    );

    let _ = writeln!(out, "<section class=\"kpi-grid\">");
    write_kpi(&mut out, "Format", fmt_label);
    write_kpi(
        &mut out,
        "Duration",
        &format!("{:.1} s", report.qc.duration_seconds),
    );
    write_kpi(
        &mut out,
        "TAL PII Hits",
        &report.tal_findings_total.to_string(),
    );
    write_kpi(
        &mut out,
        "Overall QC",
        status_label(report.qc.overall_status),
    );
    let _ = writeln!(out, "</section>");

    let _ = writeln!(out, "<section class=\"card\">");
    let _ = writeln!(
        out,
        "<h2>{} {}</h2>",
        html_escape(source_name),
        status_badge(report.qc.overall_status)
    );
    let _ = writeln!(
        out,
        "<table><tbody>\
         <tr><th>SHA-256</th><td><code>{}</code></td><th>Total Bytes</th><td>{}</td></tr>\
         <tr><th>Records</th><td>{} x {} s</td><th>Channels</th><td>{}</td></tr>\
         <tr><th>Auto-Extracted Header Terms</th><td colspan=\"3\">{} term(s) detected <em>[OMITTED FOR PRIVACY]</em></td></tr>\
         </tbody></table>",
        html_escape(&report.input_sha256),
        report.total_bytes,
        report.header.num_records,
        report.header.record_duration,
        report.header.num_signals,
        report.header_extracted_terms.len(),
    );

    write_tal_summary(
        &mut out,
        report.tal_findings_total,
        &report.tal_findings_by_category,
        None,
    );
    write_qc_section(&mut out, &report.qc);
    let _ = writeln!(out, "</section></div></body></html>");
    out
}

fn write_html_head(out: &mut String, title: &str) {
    let _ = writeln!(
        out,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\" /><meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" /><title>{}</title><style>{}</style></head><body>",
        html_escape(title),
        REPORT_CSS
    );
}

fn write_kpi(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(
        out,
        "<div class=\"kpi\"><div class=\"kpi-label\">{}</div><div class=\"kpi-val\">{}</div></div>",
        html_escape(label),
        html_escape(value)
    );
}

fn write_tal_summary(
    out: &mut String,
    total: usize,
    by_category: &BTreeMap<String, usize>,
    deid_stats: Option<(usize, usize)>,
) {
    let _ = writeln!(out, "<h3>TAL Annotation PII Summary</h3>");
    if total == 0 {
        let _ = writeln!(out, "<p class=\"sub\">No TAL PII matches detected.</p>");
        return;
    }
    let detail = if let Some((recs, fb)) = deid_stats {
        format!(" ({recs} records modified, {fb} equal-byte fallbacks)")
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "<p class=\"sub\">Total matches: <strong>{total}</strong>{detail}</p>"
    );
    let _ = writeln!(
        out,
        "<table><thead><tr><th>Category</th><th>Count</th></tr></thead><tbody>"
    );
    for (cat, count) in by_category {
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td>{}</td></tr>",
            html_escape(cat),
            count
        );
    }
    let _ = writeln!(out, "</tbody></table>");
}

fn write_qc_section(out: &mut String, qc: &SignalQcReport) {
    let _ = writeln!(
        out,
        "<h3>Signal QC &amp; Anomaly Timeline ({:.1} s)</h3>",
        qc.duration_seconds
    );
    let _ = writeln!(
        out,
        "<table><thead><tr><th>Channel</th><th>Rate</th><th>Flatline</th><th>Clipping</th><th>50 / 60 Hz</th><th>Status</th><th>Anomaly Timeline</th></tr></thead><tbody>"
    );
    for ch in &qc.channels {
        write_qc_channel_row(out, ch, qc.duration_seconds);
    }
    let _ = writeln!(out, "</tbody></table>");
}

fn write_qc_channel_row(out: &mut String, ch: &ChannelQc, duration_sec: f64) {
    let m50 = ch
        .mains_50hz_ratio
        .map_or_else(|| "N/A".to_string(), |r| format!("{:.1}%", r * 100.0));
    let m60 = ch
        .mains_60hz_ratio
        .map_or_else(|| "N/A".to_string(), |r| format!("{:.1}%", r * 100.0));

    let mut timeline = String::new();
    if ch.anomalies.is_empty() {
        timeline.push_str("<span class=\"sub\">Clean</span>");
    } else {
        let dur = duration_sec.max(1e-6);
        timeline.push_str("<div class=\"timeline-track\">");
        for seg in &ch.anomalies {
            let left_pct = (seg.start_sec / dur * 100.0).clamp(0.0, 100.0);
            let width_pct =
                ((seg.end_sec - seg.start_sec) / dur * 100.0).clamp(0.5, 100.0 - left_pct);
            let kind_cls = anomaly_kind_code(seg.kind);
            let _ = write!(
                timeline,
                "<div class=\"timeline-seg seg-{kind_cls}\" style=\"left:{left_pct:.2}%;width:{width_pct:.2}%\" title=\"{label} {start}–{end} ({pct:.0}%)\"></div>",
                label = anomaly_kind_label(seg.kind),
                start = format_mmss(seg.start_sec),
                end = format_mmss(seg.end_sec),
                pct = seg.peak_ratio * 100.0
            );
        }
        timeline.push_str("</div><div class=\"seg-list\">");
        for (i, seg) in ch.anomalies.iter().take(6).enumerate() {
            if i > 0 {
                timeline.push_str(", ");
            }
            let _ = write!(
                timeline,
                "{} {}–{}",
                anomaly_kind_label(seg.kind),
                format_mmss(seg.start_sec),
                format_mmss(seg.end_sec)
            );
        }
        if ch.anomalies.len() > 6 {
            let _ = write!(timeline, " (+{} more)", ch.anomalies.len() - 6);
        }
        timeline.push_str("</div>");
    }

    let _ = writeln!(
        out,
        "<tr><td>{}</td><td>{:.1} Hz</td><td>{:.2}%</td><td>{:.2}%</td><td>{} / {}</td><td>{}</td><td>{}</td></tr>",
        html_escape(&ch.label),
        ch.sample_rate_hz,
        ch.flatline_ratio * 100.0,
        ch.clipping_ratio * 100.0,
        m50,
        m60,
        status_badge(ch.status),
        timeline
    );
}

pub fn format_mmss(sec: f64) -> String {
    let total = sec.max(0.0).round() as u64;
    let mins = total / 60;
    let secs = total % 60;
    format!("{mins:02}:{secs:02}")
}

pub fn format_anomaly_summary(anomalies: &[QcAnomalySegment]) -> String {
    anomalies
        .iter()
        .take(5)
        .map(|seg| {
            format!(
                "{} {}–{}",
                anomaly_kind_label(seg.kind),
                format_mmss(seg.start_sec),
                format_mmss(seg.end_sec)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn anomaly_kind_code(kind: QcAnomalyKind) -> &'static str {
    match kind {
        QcAnomalyKind::Flatline => "FLATLINE",
        QcAnomalyKind::Clipping => "CLIPPING",
        QcAnomalyKind::Mains50Hz => "MAINS50HZ",
        QcAnomalyKind::Mains60Hz => "MAINS60HZ",
    }
}

fn anomaly_kind_label(kind: QcAnomalyKind) -> &'static str {
    match kind {
        QcAnomalyKind::Flatline => "Flatline",
        QcAnomalyKind::Clipping => "Clipping",
        QcAnomalyKind::Mains50Hz => "50Hz",
        QcAnomalyKind::Mains60Hz => "60Hz",
    }
}

fn format_file_label(format: FileFormat, is_edf_plus: bool) -> &'static str {
    match (format, is_edf_plus) {
        (FileFormat::Bdf, true) => "BDF+",
        (FileFormat::Bdf, false) => "BDF",
        (FileFormat::Edf, true) => "EDF+",
        (FileFormat::Edf, false) => "EDF",
    }
}

fn status_label(status: QcStatus) -> &'static str {
    match status {
        QcStatus::Pass => "PASS",
        QcStatus::Warn => "WARN",
        QcStatus::Fail => "FAIL",
    }
}

fn status_badge(status: QcStatus) -> String {
    let lbl = status_label(status);
    format!("<span class=\"badge {lbl}\">{lbl}</span>")
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use crate::{deidentify_stream, generate_demo_psg, inspect_stream, DeidConfig};

    use super::*;

    #[test]
    fn test_deid_html_report_has_timeline_and_zero_raw_pii() {
        let raw = generate_demo_psg();
        let cfg = DeidConfig {
            subject_code: "TW-SLEEP-001".into(),
            extra_terms: vec!["陳小明".into()],
            date_shift_days: Some(-365),
            ..Default::default()
        };
        let mut clean = Vec::new();
        let rep = deidentify_stream(Cursor::new(&raw), &mut clean, &cfg).unwrap();

        let html = render_deid_report_html(&[(
            "raw/demo_psg.edf".into(),
            "clean/TW-SLEEP-001.edf".into(),
            rep.clone(),
        )]);

        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains(&rep.output_sha256));
        assert!(html.contains("Flatline 00:18–00:30"));
        assert!(html.contains("Clipping 00:40–00:44"));
        assert!(!html.contains("http://") && !html.contains("https://"));

        // Ensure zero raw PII leaked into HTML report
        for forbidden in [
            "Chen_XiaoMing",
            "TW998877",
            "Tech_Lin",
            "陳小明",
            "A123456789",
            "MRN-884120",
            "0912-345-678",
        ] {
            assert!(
                !html.contains(forbidden),
                "raw PII leaked into HTML report: {forbidden}"
            );
        }
    }

    #[test]
    fn test_inspect_html_report_is_self_contained_and_omits_raw_pii() {
        let raw = generate_demo_psg();
        let rep = inspect_stream(Cursor::new(&raw), &["陳小明".into()]).unwrap();
        let html = render_inspect_report_html("demo_psg.edf", &rep);

        assert!(html.contains("EDFShield Inspect"));
        assert!(html.contains("Flatline 00:18–00:30"));
        assert!(!html.contains("Chen_XiaoMing"));
        assert!(!html.contains("陳小明"));
    }
}
