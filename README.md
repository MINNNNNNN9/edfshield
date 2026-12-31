# EDFShield

Zero-upload, pure Rust + WebAssembly physiological signal (**EDF / EDF+ / 24-bit BioSemi BDF / BDF+**) de-identification, TAL annotation PII scanning, Signal Quality Control (QC), and offline waveform viewer.

[繁體中文說明 (README.zh-TW.md)](./README.zh-TW.md)

## Key Features

- **Zero-shift streaming EDF+ / BDF+ TAL redaction**: Streams data records in O(1 record) memory, supporting both 16-bit EDF/EDF+ and 24-bit BioSemi BDF/BDF+ while preserving exact byte offsets and TAL timestamps.
- **Clinical PII detection (Taiwan + international + custom regex)**: Validates Taiwan National ID and ARC checksums (official MOI algorithm), detects phone numbers, MRNs, bed/room numbers, ROC/Western dates, labeled names, auto-extracted header names/technicians, and custom JSON regex rules (`--pii-rules`).
- **Single-pass Signal QC with 50/60 Hz mains detection**: Computes per-channel flatline ratio (electrode detachment), digital clipping ratio, streaming Goertzel **50 Hz / 60 Hz mains interference** ratios, sampling rate summary, and customizable `PASS`/`WARN`/`FAIL` thresholds.
- **Independent zero-residual `verify` gate**: Re-scans de-identified outputs for header conformance, zero residual PII, and SHA-256 integrity against the IRB audit CSV (returns non-zero exit code on failure).
- **IRB audit trail & longitudinal mapping**: Exports SHA-256 input/output checksums (`audit.json`) and subject code mapping (`irb_mapping.csv`), and supports batch subject mapping CSVs (`--mapping-csv`).
- **100% offline browser UI (WASM)**: Drag-and-drop multi-file `.edf`/`.bdf` batch queue, header diff, TAL findings jump-to-waveform, channel toggles, 10s/30s/60s Canvas epoch preview, and local downloads.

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

# 3. Inspect header, Signal QC (including 50/60 Hz mains noise), and dry-run TAL PII scan
cargo run -p edfshield-cli -- inspect demo_psg.edf \
  --flatline-warn 0.03 --flatline-fail 0.15 \
  --mains-warn 0.15 --mains-fail 0.35

# 4. De-identify a single EDF/BDF file with IRB mapping CSV & audit JSON
cargo run -p edfshield-cli -- deid demo_psg.edf -o demo_clean.edf \
  --subject-code TW-SLEEP-001 \
  --extra-terms "陳小明" \
  --audit-csv irb_mapping.csv \
  --audit-json audit.json

# 5. Batch de-identify an entire folder with date shifting (-365 days)
cargo run -p edfshield-cli -- deid ./raw_psg/ -o ./clean_psg/ \
  --batch --date-shift=-365 --audit-csv batch_mapping.csv

# 6. Batch de-identify using a subject mapping CSV and custom PII regex rules JSON
#    See examples/subject_map.example.csv and examples/pii_rules.example.json
cargo run -p edfshield-cli -- deid ./raw_psg/ -o ./clean_psg/ \
  --batch \
  --mapping-csv examples/subject_map.example.csv \
  --pii-rules examples/pii_rules.example.json \
  --audit-csv batch_mapping.csv

# 7. Independently verify zero residual PII and SHA-256 integrity (returns non-zero exit code on failure)
cargo run -p edfshield-cli -- verify demo_clean.edf \
  --extra-terms "陳小明" \
  --audit-csv irb_mapping.csv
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
