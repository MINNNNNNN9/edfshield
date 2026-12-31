# EDFShield

純 Rust + WebAssembly 打造的零上傳 EDF/EDF+ 生理訊號去識別化、EDF Annotations 個資掃描、訊號品管（QC）與離線波形檢視工具。

## 解決什麼臨床與研究痛點？

醫院睡眠中心（PSG）、神經內科（EEG）與生醫實驗室在收案或送審 IRB 時，常面臨三個麻煩：

1. **不只 256 bytes 標頭藏個資**：實務上的 EDF+ 檔案會在整晚 8 小時的 EDF Annotations（TAL）軌道中夾帶技師備註（中文姓名、身分證字號、病歷號、聯絡電話、床號）。EDFShield 以串流 O(單筆紀錄) 記憶體精準解析 TAL，完整保留時間戳與結構，同時安全遮蔽個資且保證不破壞檔案 byte offset。
2. **鎖權限院內電腦免安裝、零上傳**：透過 Rust 編譯成 WebAssembly，在瀏覽器內 100% 本機離線執行，檔案絕不離開院內電腦。
3. **送審前 10 秒自動品管（QC）**：單次串流掃描即產出每個頻道的平線比例（電極脫落）、飽和削波比例（Clipping）、取樣率摘要，並附帶流暢的多頻道波形預覽與 IRB 稽核對照表（CSV + SHA-256 JSON）。

## 快速上手（CLI）

```bash
# 執行完整單元與端對端測試
cargo test --workspace

# 產生含模擬台灣個資與平線/削波測試段的 60 秒 PSG EDF+ 示範檔
cargo run -p edfshield-cli -- demo -o demo_psg.edf

# 檢查標頭、訊號品管（QC）與 Annotations 個資預掃描
cargo run -p edfshield-cli -- inspect demo_psg.edf

# 單檔去識別化並輸出 IRB 對照表 CSV 與 SHA-256 稽核報告
cargo run -p edfshield-cli -- deid demo_psg.edf -o demo_clean.edf \
  --subject-code TW-SLEEP-001 \
  --extra-terms "陳小明" \
  --audit-csv irb_mapping.csv \
  --audit-json audit.json

# 整個資料夾批次去識別化（日期平移 -365 天，保留同受試者追蹤間隔）
cargo run -p edfshield-cli -- deid ./raw_psg/ -o ./clean_psg/ \
  --batch --date-shift=-365 --audit-csv batch_mapping.csv

# 獨立驗證去識別後檔案是否符合零殘留個資與 SHA-256 稽核完整性（失敗回傳非零 exit code）
cargo run -p edfshield-cli -- verify demo_clean.edf \
  --extra-terms "陳小明" \
  --audit-csv irb_mapping.csv

# 使用受試者 CSV 對照表與自訂 PII Regex 規則檔進行批次去識別化
cargo run -p edfshield-cli -- deid ./raw_psg/ -o ./clean_psg/ \
  --batch --mapping-csv subject_map.csv --pii-rules pii_rules.json \
  --audit-csv batch_mapping.csv
```

## 快速上手（瀏覽器 WASM 離線版）

- **線上零上傳版（GitHub Pages）**：載入後即可斷網 100% 本機離線執行，支援多檔拖放批次去識別、合併 IRB CSV 下載、TAL 個資明細跳轉波形、頻道開關與 10s/30s/60s Epoch 切換。
- **本機自行建置**：

```bash
# 需先安裝 wasm-pack：cargo install wasm-pack
./scripts/build-web.sh
python3 -m http.server 8080 --directory web
# 瀏覽器開啟 http://localhost:8080
```

## 授權

MIT License
