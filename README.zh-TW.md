# EDFShield

純 Rust + WebAssembly 打造的零上傳 **EDF / EDF+ / 24-bit BioSemi BDF / BDF+** 生理訊號去識別化、TAL 標記個資掃描、訊號品管（QC）與離線波形檢視工具。

[English Documentation (README.md)](./README.md)

## 解決什麼臨床與研究痛點？

醫院睡眠中心（PSG）、神經內科（EEG）與生醫實驗室在收案或送審 IRB 時，常面臨三個麻煩：

1. **不只 256 bytes 標頭藏個資**：實務上的 EDF+ / BDF+ 檔案除了 256 bytes 主標頭外，也會在 Signal Header（`transducer_type` / `prefiltering` / `reserved`）與整晚 8 小時的 Annotations（TAL）軌道中夾帶技師備註、序號與個資（中文姓名、身分證字號、病歷號、聯絡電話、床號）。EDFShield 以串流 O(單筆紀錄) 記憶體精準解析 16-bit EDF/EDF+ 與 24-bit BioSemi BDF/BDF+，支援 `--scrub-signal-headers`、`--date-shift-seed` 確定性日期平移與 `--bids-out` BIDS EEG 結構化輸出，完整保留時間戳且保證不破壞檔案 byte offset。
2. **鎖權限院內電腦免安裝、零上傳**：除了提供各平台免安裝預編譯 CLI 執行檔與多核心並行批次處理（`--jobs`、`--recursive`、`--dry-run`、`--continue-on-error`），也透過 Rust 編譯成 WebAssembly 並在瀏覽器 Web Worker 背景離線執行，支援多檔批次 ZIP 打包下載與內建 Verify 驗證面板。
3. **送審前 10 秒自動品管（QC）、異常區段定位與零殘留驗證**：單次串流掃描即產出每個頻道的平線比例、飽和削波比例、**Goertzel 50/60 Hz 工頻雜訊比例**、Epoch 級異常時間區段定位與離線單檔 HTML 稽核報告（`--report-html`），並提供支援 `--pii-rules` 的獨立 `verify` 零殘留稽核閘門與 IRB 對照表（CSV + SHA-256 JSON）。

## 下載免安裝預編譯 CLI 執行檔

醫院或研究工作站若未安裝 Rust，每次推送 `v*` 版本標籤時會於本倉庫 **Releases** 頁面自動提供 **macOS（Apple Silicon / Intel）**、**Linux（x86_64）** 與 **Windows（x86_64）** 預編譯執行檔，並附帶 `SHA256SUMS.txt` 供完整性驗證：

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

## 快速上手（CLI）

```bash
# 1. 執行完整單元與端對端測試
cargo test --workspace

# 2. 產生含模擬台灣個資與平線/削波/60Hz 雜訊測試段的 60 秒 PSG EDF+ 示範檔
cargo run -p edfshield-cli -- demo -o demo_psg.edf

# 3. 檢查標頭、訊號品管（含 Epoch 異常區段定位）並產出離線 HTML 稽核報告
cargo run -p edfshield-cli -- inspect demo_psg.edf \
  --flatline-warn 0.03 --flatline-fail 0.15 \
  --mains-warn 0.15 --mains-fail 0.35 \
  --report-html inspect_report.html

# 4. 單檔深度去識別化：清理 Signal Header、確定性種子日期平移並直接輸出 BIDS EEG 資料集
cargo run -p edfshield-cli -- deid demo_psg.edf \
  --subject-code TW-SLEEP-001 \
  --extra-terms "陳小明" \
  --date-shift-seed "study-secret-2026" \
  --scrub-signal-headers \
  --bids-out ./bids_dataset --bids-session 01 --bids-task sleep \
  --audit-csv irb_mapping.csv \
  --report-html deid_report.html

# 5. 多核心遞迴批次去識別化（搭配受試者對照表 CSV、自訂 PII Regex 規則與單檔 HTML 報告）
#    範例見 examples/subject_map.example.csv 與 examples/pii_rules.example.json
cargo run -p edfshield-cli -- deid ./raw_psg/ -o ./clean_psg/ \
  --batch --recursive --jobs 4 --continue-on-error \
  --mapping-csv examples/subject_map.example.csv \
  --pii-rules examples/pii_rules.example.json \
  --audit-csv batch_mapping.csv \
  --report-html batch_report.html

# 6. 多核心遞迴驗證去識別後檔案是否符合零殘留個資與 SHA-256 稽核完整性（失敗回傳非零 exit code）
cargo run -p edfshield-cli -- verify ./clean_psg/ \
  --batch --recursive --jobs 4 \
  --pii-rules examples/pii_rules.example.json \
  --audit-csv batch_mapping.csv
```

## 快速上手（瀏覽器 WASM 離線版）

- **線上零上傳版（GitHub Pages）**：開啟本倉庫部署的 GitHub Pages 網址，載入後即可斷網 100% 本機離線執行，支援多檔拖放批次去識別、合併 IRB CSV 下載、TAL 個資明細跳轉波形、頻道開關與 10s/30s/60s Epoch 切換。
- **本機自行建置**：

```bash
# 需先安裝 wasm-pack：cargo install wasm-pack
./scripts/build-web.sh
python3 -m http.server 8080 --directory web
# 瀏覽器開啟 http://localhost:8080
```

## 授權

MIT License
