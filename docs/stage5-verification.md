# 第 5 段: 公開前の検証と証拠（ADR 0074 決定 6、Issue #9）

- **日付**: 2026-12-02（JST）
- **対象**: `goodnasubi/sigil-hourglass-time` Issue #9（ブランチ `agy/E/9-pre-release-verification`）
- **実行環境**: Antigravity Remote Agents（Linux x86-64 / Ubuntu 24.04、固定 `SIGIL_COMMIT = 9a4210c7ee5f7fcf9919d8b1af604506de528c24`）
- **注記**: 外部公開の承認（ADR 0020 の G3）は所有者の判断であり、本書は G3 判断の土台となる公開前検証の証拠をまとめたものである。

## 1. 各段の G2 結果サマリ

| 段 | 対象・主な成果物 | G2 検証内容と結果 |
|---|---|---|
| 段 1: 純粋な核 | `packet`・`ntptime`・`leap`・`sample`・`state`・`supply` | 独立 Python 生成の固定ベクタ（`tools/gen_vectors.py --check`）、`hourtest/coretest.sigil`（評価器・ネイティブ = 0）、2036 年境界・うるう秒・異常長・算術上限・状態遷移・オフセット符号を検証済み |
| 段 2: 閉域での相互運用 | `ntpserver`・`ratelimit`・`ntpclient`・`sources`・`ntpnet`・`ntpd`・`ntpq` | `hourtest/nettest.sigil`（評価器・ネイティブ = 0）、状態表 10,000 件境界（ネイティブ = 0）、独立実装 `ntplib 0.4.0` + Python サーバーとの双方向相互運用（`tests/interop.py` = `INTEROP OK`） |
| 段 3: 認証済みの取得と配布 | `aessiv`・`tls_x509`・`tls13`・`ntske`・`nts`・`ntsclient`・`ntsserver`・`ntsnet`・`ntsked`・`ntsd`・`ntsq` | `hourtest/ntstest.sigil`（評価器・ネイティブ = 0）、pyOpenSSL TLS 1.3 + `cryptography.AESSIV` 独立実装との双方向相互運用および 6 種の否定試験（`tests/nts_interop.py` = `NTS INTEROP OK`） |
| 段 4: ホスト時計と観測 | `hostclock`・`observe`・`readiness`、PR #6 P2 修正（P2-1・2・6・10） | `hourtest/hosttest.sigil`・`hourtest/ntsfixtest.sigil`（評価器・ネイティブ = 0）、実機ホスト時計確認（`tools/host_clock_check.py`） |
| 段 5: 公開前の検証 | `secretfile`、P2-3/4/7/8/9 対応、`hourtest/stage5test.sigil`、`hourtest/stage5fuzz.sigil`、`tests/stage5_verify.py` | 本書記載の最大負荷・遅延非対称・長時間オフライン・うるう秒・鍵更新回復・60 秒ネイティブファジング・変異試験 105 件すべて通過 |

## 2. 申し送り P2（PR #6 レビュー残り 5 件）の対応結果

| # | 内容 | 結果 | 実装・試験・根拠 |
|---|---|---|---|
| P2-3 残り | NTS-KE の負荷試験・接続制御 | **対応済み** | `ntsnet.ntske_serve_loop_managed` に接続元別レート制限（既定 20 req/s・状態表 10,000 件）と読み取り期限（2 秒 × 最大 16 回）を組み込み、`ntsked.sigil` から利用。`tests/stage5_verify.py` で遅い接続の 2.003 秒切断・直後の正常回復、5 req/s および既定 20 req/s の 1 秒窓超過即時切断（1.5 ms）と次窓回復を実測 |
| P2-4 | X.509 の検証の fail open 9 項目 | **対応済み** | `tls_x509.sigil` で厳格化し、下の「P2-4 判断表」に各行の判断を記録。`hourtest/stage5test.sigil` Group 1（16 項目）と変異試験 6 件で検出力を確認 |
| P2-7 | TLS 1.3 クライアントの厳密さ（nit） | **対応済み** | `tls13.sigil` に `legacy_session_id_echo` 比較、ServerHello / EncryptedExtensions の重複・未要求拡張拒否、`certificate_request_context` 空必須、Finished 後の余剰バイト拒否、X25519 全 0 共有秘密拒否を実装。`hourtest/stage5test.sigil` Group 2（10 項目）、変異試験 3 件、および独立実装 pyOpenSSL との相互運用（`tests/nts_interop.py`）を確認 |
| P2-8 | 秘密のファイル・FD 渡し、鍵の世代管理、再読み込み契機 | **本リポジトリ範囲内を対応済み** | `secretfile.sigil` を新設し、`ntsked.sigil`・`ntsd.sigil` を `HOURGLASS_NTS_KEY_FILE`・`HOURGLASS_NTS_COOKIE_KEY_FILE`（`/dev/fd/N` 含む）へ移行。単調時計ベースの定期再読み込み（`HOURGLASS_NTS_COOKIE_KEY_RELOAD_S`、既定 300 秒）で `rotate_cookie_key` を接続。`stage5test` Group 3・`tests/stage5_verify.py`（`/dev/fd/N` 渡し＋ライブ鍵ローテーションと回復）で検証。**範囲外**: 起動時の 0600 権限自動検査（OS のファイル権限モード取得は Sigil 標準ライブラリ追加が要るため本リポジトリ外。起動側 `sigil-orchestra` または運用手順で 0600 / FD 渡しを保証する前提） |
| P2-9 | `aessiv` の nit（AD 空 `n = 1` と定数時間 S-box 性能実測） | **対応済み** | AD が空（`ads = []`、RFC 5297 `n = 1`）の 4 ベクタ（0・11・16・35 バイト平文）を独立実装 `cryptography.AESSIV` と照合し `stage5test` Group 4 で一致確認。定数時間 S-box のネイティブ性能は下表のとおり実測し記録 |

### P2-4: X.509 検証の fail open 判断表

`docs/stage4-p2-triage.md` の 9 項目すべてについて判断を確定し、`tls_x509.sigil` と `hourtest/stage5test.sigil` Group 1 に反映した。

| 項目 | 判断 | 実装・仕様上の根拠 | 試験・変異 |
|---|---|---|---|
| 未知の critical 拡張 | **拒否する** | RFC 5280 に従い `UnsupportedCriticalExtension`（17）で拒否。未知の non-critical 拡張は受理 | `stage5test` 102・103、変異 1 件 |
| keyUsage・EKU | **拒否する** | リーフ証明書に `keyUsage` の `digitalSignature` と `EKU` の `serverAuth`（`1.3.6.1.5.5.7.3.1`）を必須とし、欠如・不一致は `InvalidKeyUsage`（19）で拒否。CA 証明書は `keyUsage` が存在する場合 `keyCertSign` を要求 | `stage5test` 105〜108、変異 2 件 |
| pathLen | **拒否する** | `basicConstraints` の `pathLenConstraint` を解析し、配下の中間 CA 数が上限を超えたら `PathLenExceeded`（20）で拒否 | `stage5test` 109 |
| nameConstraints | **拒否する（fail closed）** | 閉域の少数信頼アンカー前提のため `nameConstraints`（`2.5.29.30`）は非対応とし、存在すれば `UnsupportedCriticalExtension`（17）で拒否 | `stage5test` 110、変異 1 件 |
| CRL の thisUpdate・nextUpdate | **拒否する** | 粗時刻の誤差区間 `[lower, upper]` に対して `lower < thisUpdate` または `upper > nextUpdate`（存在時）なら `BadCrl`（14）で拒否 | `stage5test` 111〜113 |
| 発行者の CRL がない | **設定で fail closed を選択可能** | `verify_cert_chain_with_policy(..., require_crl: Bool)` を追加。`require_crl = true` で該当発行者の CRL が無ければ `MissingCrl`（21）で拒否。既定の `verify_cert_chain` は CRL が渡された場合のみ厳密検証し、閉域の短期証明書運用で CRL 未配置を許容する | `stage5test` 111・114、変異 1 件 |
| 信頼アンカーの選択 | **AKI/SKI 照合＋複数候補の署名検証で確定** | 同一 Subject DN を持つ複数アンカーに対し、`try_verify_against_anchors` で AKI/SKI 照合・CA 制約・有効期間・P-256 署名検証がすべて通るアンカーを選択 | `stage5test` 115 |
| 重複する拡張 | **拒否する** | 同一 OID の拡張が 2 回現れたら `DuplicateExtension`（18）で拒否 | `stage5test` 104、変異 1 件 |
| `99991231235959Z` の証明書 | **拒否を仕様とする（fail closed）** | ADR 0074 の時刻換算上限（1970-01-01 以上 2100-01-01 未満）および有限の有効期限管理の方針に従い、無期限証明書は `Asn1Error`（1）で拒否する仕様とする | `stage5test` 116 |

## 3. 第 5 段の公開前検証（実測・試験結果）

### 3.1 想定する最大負荷と性能実測（P2-3・P2-9）

- **NTP UDP 上限（ADR 0074 決定 2）**:
  - 入力長 48〜1,232 バイト、応答長 ≤ 要求長、同時処理 256（257 件目破棄）、受信レート 20 req/s / 接続元、状態表 10,000 件追い出し、時刻源 2〜8（9 源超過）、ポーリング 64〜1,024 秒を `hourtest/nettest.sigil`（評価器・ネイティブ・`table_cap`）で確認済み。
- **NTS-KE TCP 実ソケット負荷試験（`tests/stage5_verify.py`、ネイティブ出力）**:
  - 遅い接続（Slowloris: 1 バイト送信後無応答）: **2.003 秒** でサーバー側タイムアウト切断（設計値 2,000 ms）、直後の正常 NTS-KE 接続で cookie 8 個取得して即回復。
  - 接続元レート制限（5 req/s 設定）: 1 秒窓内で 5 件消費（0.002 秒）後、6 件目を **0.0015 秒** で即時切断。次窓（1.1 秒後）で正常回復。
  - 既定上限（20 req/s）: 1 秒窓内で 20 件消費（0.0063 秒）後、21 件目を即時切断。次窓で完全な TLS 1.3 + NTS-KE ハンドシェイク 3 件連続成功（計 7.482 秒、平均 **2.494 秒/件**）。
- **定数時間 `AEAD_AES_SIV_CMAC_256` 性能実測（P2-9、`hourtest/stage5fuzz.sigil` `bench_aessiv`、ネイティブ出力）**:
  - 入力: AD1=84 バイト（NTP 48 + Unique ID 36）、AD2=16 バイト（nonce）、平文=104 バイト（cookie 相当）。
  - 実測: `seal + open` 200 組（計 400 回）で **22,518 ms** → `seal + open` 1 組あたり **112.6 ms**、片道 1 回あたり **56.3 ms**（約 **17.8 ops/sec**）。
  - **決定 2 上限に対する評価**: 表引きなしの GF(2^8) 乗算ベース定数時間 S-box を現行の Sigil ネイティブ出力で動かす場合、シングルスレッドの NTS NTP 処理（1 要求あたり AES-SIV 4 回 = 約 225 ms、約 4.4 req/s）および NTS-KE 応答（cookie 8 個生成 = 約 450 ms）が CPU 上限となる。1 送信元 20 req/s・同時 256 の上限値自体はレート制限と同時接続制限で保護されるが、高スループット本番運用を行う場合は、将来的にビットスライス定数時間 AES または処理系コード生成最適化による高速化を検討する（本リポジトリの安全上限・定数時間性は維持）。

### 3.2 遅延非対称・長時間オフライン・うるう秒・鍵更新回復

- **遅延非対称（`stage5test` 501〜505）**:
  - 往路 1 ms・復路 201 ms（往復遅延 202 ms、真のオフセット 0 ms、観測オフセット +100 ms）で、誤差上限に `delay/2 = 101 ms` 以上が含まれ、`[offset - bound, offset + bound]` が真値 0 を包含すること、`WARN` 通知が出つつ 500 ms 以下のため供給継続することを確認。
  - 往路 1 ms・復路 1,001 ms（誤差上限 > 500 ms）で直ちに `ERROR`・供給停止（fail-closed）となることを確認。
- **長時間オフラインと回復（`stage5test` 506〜511）**:
  - 初期誤差上限 50 ms・発振器誤差 500 ppm で同期後に `Event.Lost`。
  - 900 秒（15 分ちょうど）はホールドオーバー維持・供給可能、901 秒で未同期・観測器 `ERROR`・供給停止。
  - 24 時間（86,400 秒）オフライン継続中も供給停止を維持。
  - 良好測定（オフセット 20 ms < 80 ms、誤差上限 50 ms <= 400 ms）を 1 回・2 回受けても供給停止のまま、3 回連続で `INFO` 回復・供給再開を確認。
- **うるう秒（`stage5test` 512〜516）**:
  - 6/30・12/31 の LI=1/2 のみ有効（最終分長 61・59 秒）、非うるう日（3/15）の LI=1 拒否、smear 不採用。
  - 複数時刻源で LI が一致すれば配布応答へ LI を反映し、矛盾すれば `LeapMerge.Conflict` で未同期へ落とすことを確認。
- **鍵の更新と回復手順（`stage5test` 517〜520、`tests/stage5_verify.py`）**:
  - **通常更新手順**: 新しい cookie 鍵ファイル（形式 `<key_id>:<64文字hex>`、権限 `0600`）を一時ファイルに書いて原子的リネーム（`mv` / `os.replace`）で差し替える。`ntsked`・`ntsd` は `HOURGLASS_NTS_COOKIE_KEY_RELOAD_S`（既定 300 秒）ごとに再読み込みし、`rotate_cookie_key` で現世代＋前世代の 2 世代を保持する。
  - **回復手順（旧々世代・漏えい時）**: 鍵が 2 世代以上進む、または緊急ローテーションで旧鍵が無効化された場合、`ntsd` は旧 cookie に対して `NTSN` KoD を返す。クライアントは `NtsReply.NeedNtsKe` を受けて NTS-KE を再実行し、現世代の cookie を再取得して自動回復する。
  - **実機結合確認**: `/dev/fd/N` 渡し起動、世代 1 → 世代 2（旧世代 1 cookie 受理）→ 世代 3（旧々世代 1 cookie で `NTSN` 返却）→ NTS-KE 再実行（世代 3 cookie で測定回復）を実プロセス間で検証済み。

### 3.3 長時間ファジング結果（ネイティブ出力）

`sigil/hourtest/stage5fuzz.sigil` をネイティブ出力でビルドし、境界長（0・47・48・52・1,232・1,233 バイト）・0x00/0xFF 偏重・先頭タグ誘導（ASN.1 / TLS / NTPv4）・ランダム入力を 5 パーサへ各 12 秒（計 60.07 秒）投入した。

| 対象関数 | 実行時間 | 反復数 | クラッシュ・異常終了 |
|---|---:|---:|---:|
| `packet.decode_packet` | 12.03 s | 379,904 | 0 件 |
| `ntske.parse_ntske_response` + `ntske.handle_ntske_request` | 12.01 s | 369,920 | 0 件 |
| `nts.parse_nts_request` + `nts.peek_nts_response` | 12.01 s | 286,720 | 0 件 |
| `tls_x509.parse_cert` + `tls_x509.parse_crl` | 12.01 s | 340,480 | 0 件 |
| `tls13.read_one_record` + `tls13.parse_server_hello` | 12.01 s | 531,456 | 0 件 |
| **合計** | **60.07 s** | **1,908,480** | **0 件** |

## 4. PR #817（sigil 本体 ADR 0075）レビュー申し送り 2 点の決定

1. **P2-3: 5 秒測定試験の揺れが出た場合の扱い**:
   - 本環境（Ubuntu 24.04 VM）で `tools/host_clock_check.py 5` を 3 回連続実測した結果、分解能 `1 ns / 1 ns`、`drift_ppb` は `-610`・`-700`・`-542 ppb`（すべて 500 ppm 上限の 1/700 以下）で安定した。
   - **決定**: 5 秒窓で NTP の step・VM の一時停止/ライブマイグレーション等の一過性イベントによる失敗が起きた場合は、最大 1 回の再実行を許し、2 回連続で失敗するか時計分解能が 1 ms 超（jiffies 相当）の環境であれば「時計精度要件を満たさない環境（非対象環境）」として除外・記録する。しきい値（500 ppm）自体は緩めない。
2. **P2-4: `applied_rate_ppb` の往復精度（±1〜2 ppb の許容）**:
   - `rate * 65536 / 1000` → `freq * 1000 / 65536`（0 方向切り捨て整数除算）を全範囲 `[-500,000, +500,000]` ppb で網羅検証したところ、125 の倍数（例: `1000` → `65536` → `1000`）は誤差 `0 ppb` だが、125 の倍数以外（例: `1001` → `65601` → `1000`、`1` → `65` → `0`）では最大 **1 ppb** の切り捨て誤差が生じる。カーネル `adjtimex` 側の内部丸めを含めても誤差は最大 ±2 ppb 以内。
   - **決定**: `applied_rate_ppb` の期待値照合は **±2 ppb 以内を許容** する（0.002 ppm であり、500 ppm 上限の 1/250,000、15 分ホールドオーバー時の累積誤差も 1.8 マイクロ秒未満で 500 ms 予算に影響しない）。※ Sigil 本体側の試験変更は本リポジトリの範囲外のため、本決定を Issue #9 へ報告する。

## 5. 範囲外事項（本リポジトリでは変更せず報告）

- Sigil 本体への標準ライブラリ追加（サブ秒取得・時計補正入口・OS ファイル権限モード取得による P2-8 の起動時 0600 自動検査）。
- 決定 5 の供給契約を利用側部品（`sigil-rune-auth`・`sigil-shield-tls` 等）が消費する側の仕様・実装。
- 外部公開の承認（ADR 0020 の G3、所有者の判断）。
