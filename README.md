# EDFShield

Zero-upload, pure Rust + WebAssembly physiological signal (EDF/EDF+) de-identification, EDF+ Annotations (TAL) PII scanning, Signal Quality Control (QC), and offline waveform viewer.

[繁體中文說明 (README.zh-TW.md)](./README.zh-TW.md)

## Key Features

- **Zero-shift streaming EDF+ TAL redaction**: Streams data records in O(1 record) memory, preserving timekeeping TAL timestamps and exact byte offsets while redacting PII embedded inside technician notes.
- **Clinical PII detection (Taiwan + international)**: Validates Taiwan National ID and ARC checksums (official MOI algorithm), detects phone numbers, MRNs, bed/room numbers, ROC/Western dates, labeled names, and auto-extracted header names/technicians.
- **Single-pass Signal QC**: Computes per-channel flatline ratio (electrode detachment), digital clipping ratio, sampling rate summary, and `PASS`/`WARN`/`FAIL` status.
- **IRB audit trail**: Exports SHA-256 input/output checksums (`audit.json`) and subject code mapping (`irb_mapping.csv`).
- **100% offline browser UI (WASM)**: Drag-and-drop EDF/EDF+ inspection, header diff, 30-second PSG epoch Canvas waveform preview, and local downloads without uploading any files.

## Quick Start (CLI)

```bash
# 1. Run all unit & end-to-end tests
cargo test --workspace

# 2. Generate a synthetic 60-second PSG EDF+ file (with mock PII + flatline/clipping artifacts)
cargo run -p edfshield-cli -- demo -o demo_psg.edf

# 3. Inspect header, Signal QC, and dry-run annotation PII scan
cargo run -p edfshield-cli -- inspect demo_psg.edf

# 4. De-identify single file with IRB mapping CSV & audit JSON
cargo run -p edfshield-cli -- deid demo_psg.edf -o demo_clean.edf \
  --subject-code TW-SLEEP-001 \
  --extra-terms "陳小明" \
  --audit-csv irb_mapping.csv \
  --audit-json audit.json

# 5. Batch de-identify an entire folder with date shifting (-365 days)
cargo run -p edfshield-cli -- deid ./raw_psg/ -o ./clean_psg/ \
  --batch --date-shift=-365 --audit-csv batch_mapping.csv

# 6. Independently verify zero residual PII and SHA-256 integrity (returns non-zero exit code on failure)
cargo run -p edfshield-cli -- verify demo_clean.edf \
  --extra-terms "陳小明" \
  --audit-csv irb_mapping.csv

# 7. Batch de-identify using a subject mapping CSV and custom PII regex rules JSON
cargo run -p edfshield-cli -- deid ./raw_psg/ -o ./clean_psg/ \
  --batch --mapping-csv subject_map.csv --pii-rules pii_rules.json \
  --audit-csv batch_mapping.csv
```

## Quick Start (Offline Browser / WASM)

- **Online zero-upload app (GitHub Pages)**: Once loaded, runs 100% locally in your browser with multi-file batch processing, TAL PII detail jump-to-waveform, channel toggles, and 10s/30s/60s epoch preview.
- **Build & serve locally**:

```bash
# Requires wasm-pack (cargo install wasm-pack)
./scripts/build-web.sh
python3 -m http.server 8080 --directory web
# Open http://localhost:8080
```

## License

MIT
