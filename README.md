# EDFShield

Zero-upload, pure Rust + WebAssembly physiological signal (**EDF / EDF+ / 24-bit BioSemi BDF / BDF+**) de-identification, TAL annotation PII scanning, Signal Quality Control (QC), and offline waveform viewer.

[繁體中文說明 (README.zh-TW.md)](./README.zh-TW.md)

## Key Features

- **Zero-shift streaming EDF+ / BDF+ TAL & Signal Header redaction**: Streams data records in O(1 record) memory, supporting both 16-bit EDF/EDF+ and 24-bit BioSemi BDF/BDF+ while preserving exact byte offsets and TAL timestamps, plus optional Signal Header scrubbing (`--scrub-signal-headers`) and deterministic per-subject date shifting (`--date-shift-seed`).
- **Clinical PII detection (Taiwan + international + custom regex)**: Validates Taiwan National ID and ARC checksums (official MOI algorithm), detects phone numbers, MRNs, bed/room numbers, ROC/Western dates, labeled names, auto-extracted header names/technicians, and custom JSON regex rules (`--pii-rules`).
- **Single-pass Signal QC with 50/60 Hz mains detection, epoch anomaly timelines & HTML audit reports**: Computes per-channel flatline ratio (electrode detachment), digital clipping ratio, streaming Goertzel **50 Hz / 60 Hz mains interference** ratios, merged epoch-level anomaly segments (`start_sec..end_sec`), and offline single-file HTML audit reports (`--report-html`).
- **Parallel batch processing & BIDS EEG export**: Supports multi-core `--jobs`, `--recursive` directory traversal, `--dry-run`, `--continue-on-error`, batch subject mapping CSVs (`--mapping-csv`), and BIDS EEG export (`--bids-out`, `--bids-task`, `--bids-session`) generating `dataset_description.json`, `_channels.tsv`, `_events.tsv`, and `_eeg.json`.
- **Independent zero-residual `verify` gate**: Re-scans de-identified outputs (single or parallel `--batch`) with custom `--pii-rules` for header conformance, zero residual PII, and SHA-256 integrity against the IRB audit CSV (returns non-zero exit code on failure).
- **100% offline browser UI (WASM)**: Background Web Worker processing, drag-and-drop multi-file `.edf`/`.bdf` batch queue with one-click offline ZIP packaging, built-in Verify panel, advanced PII rules/QC threshold controls, TAL findings jump-to-waveform, and 10s/30s/60s Canvas epoch preview.

## Download Prebuilt CLI Binaries

Prebuilt binaries for **macOS (Apple Silicon / Intel)**, **Linux (x86_64)**, and **Windows (x86_64)** are built automatically on every `v*` release tag under the repository's **Releases** tab, together with `SHA256SUMS.txt` for checksum verification:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

## Quick Start (CLI)

```bash
# 1. Run all unit & end-to-end tests
cargo test --workspace

# 2. Generate a synthetic 60-second PSG EDF+ file (with mock PII + flatline/clipping/60Hz artifacts)
cargo run -p edfshield-cli -- demo -o demo_psg.edf

# 3. Inspect header, Signal QC (with epoch anomaly timeline), and export an offline HTML report
cargo run -p edfshield-cli -- inspect demo_psg.edf \
  --flatline-warn 0.03 --flatline-fail 0.15 \
  --mains-warn 0.15 --mains-fail 0.35 \
  --report-html inspect_report.html

# 4. De-identify a single EDF/BDF file with Signal Header scrubbing, seeded date shift & BIDS export
cargo run -p edfshield-cli -- deid demo_psg.edf \
  --subject-code TW-SLEEP-001 \
  --extra-terms "陳小明" \
  --date-shift-seed "study-secret-2026" \
  --scrub-signal-headers \
  --bids-out ./bids_dataset --bids-session 01 --bids-task sleep \
  --audit-csv irb_mapping.csv \
  --report-html deid_report.html

# 5. Parallel recursive batch de-identification with mapping CSV & custom PII regex rules JSON
#    See examples/subject_map.example.csv and examples/pii_rules.example.json
cargo run -p edfshield-cli -- deid ./raw_psg/ -o ./clean_psg/ \
  --batch --recursive --jobs 4 --continue-on-error \
  --mapping-csv examples/subject_map.example.csv \
  --pii-rules examples/pii_rules.example.json \
  --audit-csv batch_mapping.csv \
  --report-html batch_report.html

# 6. Independently verify zero residual PII and SHA-256 integrity (returns non-zero exit code on failure)
cargo run -p edfshield-cli -- verify ./clean_psg/ \
  --batch --recursive --jobs 4 \
  --pii-rules examples/pii_rules.example.json \
  --audit-csv batch_mapping.csv
```

## Quick Start (Offline Browser / WASM)

- **Online zero-upload app (GitHub Pages)**: Once loaded from the repository's GitHub Pages site, you can disconnect from the network and process `.edf` / `.bdf` files 100% locally in your browser.
- **Build & serve locally**:

```bash
# Requires wasm-pack (cargo install wasm-pack)
./scripts/build-web.sh
python3 -m http.server 8080 --directory web
# Open http://localhost:8080
```

## License

MIT
