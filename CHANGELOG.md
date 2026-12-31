# Changelog

All notable changes to **EDFShield** are documented in this file.

## [0.3.0] - 2026-12-31

### Added
- **Deep De-identification & BIDS EEG Export** (#13 / #20):
  - Added Signal Header PII scanning (`InspectReport::signal_header_findings`) and scrubbing (`--scrub-signal-headers`) for `transducer_type`, `prefiltering`, and `reserved` fields while preserving exact byte offsets.
  - Added deterministic per-subject date shifting via `--date-shift-seed <SEED>` (`deterministic_date_shift_days`, SHA-256 mapped to `-30..-365` days) so longitudinal visits preserve exact intervals without storing plaintext offsets.
  - Added zero-extra-dependency BIDS EEG export (`--bids-out`, `--bids-task`, `--bids-session`) generating standard `sub-<label>/[ses-<ses>/]eeg/` layout with `dataset_description.json`, `_channels.tsv`, `_events.tsv` (extracted from de-identified TAL), and `_eeg.json`.
- **Epoch-Level QC Anomaly Timeline & Offline HTML Audit Report** (#15 / #19):
  - Added streaming epoch-level anomaly segmentation (`AnomalySegment`: flatline, clipping, 50/60 Hz mains) in `edfshield-core::qc`.
  - Added self-contained offline HTML audit report generation (`--report-html`) for `inspect`, single `deid`, and `--batch` `deid`.
- **Parallel & Recursive CLI Batch Processing + Verify Custom Rules** (#12 / #17):
  - Added multi-core `--jobs`, `--recursive`, `--dry-run`, and `--continue-on-error` to batch `deid` and `verify`.
  - Added `--pii-rules` custom regex JSON support to `verify`.
- **Offline Browser UI (WASM) Upgrades** (#11 / #16):
  - Added built-in Verify panel, zero-dependency offline ZIP batch download (`web/zip.js`), background Web Worker execution (`web/worker.js`), advanced PII rules / QC threshold UI controls, and fixed `.bdf` output extension handling.
- **Cross-Platform Release Packaging & Examples** (#14 / #18):
  - Added `.github/workflows/release.yml` to build and publish macOS (arm64/x86_64), Linux (x86_64), and Windows (x86_64) binaries with `SHA256SUMS.txt` on `v*` tags.
  - Added `examples/pii_rules.example.json` and `examples/subject_map.example.csv`.

## [0.2.0] - 2026-12-30

### Added
- 24-bit BioSemi BDF/BDF+ streaming de-identification, TAL redaction, and waveform decoding.
- Streaming Goertzel 50/60 Hz mains interference QC with configurable thresholds.
- Custom PII regex rules (`--pii-rules`), batch subject mapping CSV (`--mapping-csv`), and independent `verify` CLI command.
