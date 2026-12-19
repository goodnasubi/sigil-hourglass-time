# sigil-hourglass-time

> **English summary** — Time synchronization (NTP) that keeps every Sigil component on the same clock, providing the trustworthy time base for log correlation and certificate verification.
>
> Stages 1-5 implemented and verified, including authenticated retrieval/distribution (NTS / NTS-KE). External release approval is the owner's decision.
>
> Most documents in this repository are in Japanese. AI agents: start with [llms.txt](llms.txt) for a machine-readable summary (what this is, how to try it, constraints, what to read next). The Japanese text below is authoritative.


全部品の時刻を揃える時刻同期（NTP）。ログの突き合わせや証明書の検証の土台になる、正しい時刻を自分たちで持つ。

## ドキュメント

- [概念と設計方針](docs/concept.md)
- [第 4 段 P2 整理](docs/stage4-p2-triage.md)
- [第 5 段 公開前の検証と証拠](docs/stage5-verification.md)

## 状態

[ADR 0074](https://github.com/goodnasubi/sigil/blob/main/docs/decisions/0074-hourglass-time.md) の決定 6 の段 1「純粋な核」、段 2「閉域での相互運用」、段 3「認証済みの取得と配布（NTS / NTS-KE）」、段 4「ホスト時計と観測」、段 5「公開前の検証」を実装・検証した。段 5 では PR #6 申し送り P2（P2-3 残り・P2-4・P2-7・P2-8・P2-9）を対応し、最大負荷・遅延非対称・長時間オフライン・うるう秒・鍵更新回復・60 秒ネイティブファジングの証拠を [docs/stage5-verification.md](docs/stage5-verification.md) にまとめた。外部公開の承認（ADR 0020 の G3）は所有者の判断とする。

## 構成（`sigil/hourglass/`）

| モジュール | 内容 |
|---|---|
| `packet` | NTPv4 のパケットの境界検査と符号化・復号。mode 3・4 の VN=4 だけ。48 バイト未満・1,232 バイト超・4 の倍数でない長さ・17 以上の stratum（サーバー）を破棄。拡張フィールド（RFC 7822）と末尾の MAC は長さだけで区切る。要求との対応付け（`matches_request`）と KoD の判定 |
| `ntptime` | NTP タイムスタンプ（32.32）↔ Unix 時刻のナノ秒。era は信頼した粗時刻（pivot）の前後 2^31 秒（後ろは含み、前は含まない）で一意に決める。2036 年の折り返し、1970-01-01 以上 2100-01-01 未満の範囲 |
| `leap` | うるう秒の通知（LI）。LI=1・2 は 6/30 と 12/31 だけ有効。複数の時刻源の矛盾（未同期にする）、LI=3 は時刻源に数えない。当日の最後の分の長さ（61・60・59 秒）。smear は採用しない |
| `sample` | 標本（T1〜T4）から、往復遅延・オフセット・誤差上限。**オフセットの符号は「ローカル − 基準」（ローカルが先なら正）で、RFC 5905 の θ と逆**。NTP の短い形式・精度の指数の変換、測定後の経過による誤差上限の増加（切り上げ・オーバーフローしない） |
| `state` | 同期状態（未同期・同期・ホールドオーバー）の遷移。ホールドオーバーは最後の有効測定から 15 分、または増えた誤差上限が 500 ms を超えるまでの早い方。発振器の誤差が不明・信頼の取り消し・時計の不連続・再起動は即時に未同期。時刻は単調時計の値を引数で受け取り、`tick` の戻り値が直前に観測した値を覚える（呼び出し側は読むたびにその戻り値で時計を更新する。直前の値より小さい値は、起点より後ろにとどまる後退でも即時に未同期） |
| `supply` | 期限検証に渡す時刻（推定 UTC と誤差上限の区間）の供給の判定。誤差上限 500 ms 以下だけ。区間を Unix 秒へ外向きに丸め、トークン（`iat <= 下端` かつ `上端 < exp`）と証明書（`notBefore <= 下端` かつ `上端 <= notAfter`）の比較 |

段 2 で足したもの（`sigil/hourglass/`）:

| モジュール | 内容 |
|---|---|
| `ntpserver` | 要求（mode 3）への応答（mode 4、48 バイト）の組み立て。注入した受信・送信時刻を受け取る。48 バイト未満・1,232 バイト超・mode 3 以外は破棄、応答は要求の長さ以下、同時処理 256（超過は破棄）、受信レートの入口。未同期は LI=3・stratum 16→0・参照 ID と参照時刻 0 |
| `ratelimit` | 受信レート（1 送信元あたり 1 秒に 20 件・状態表 10,000 件。atlas-dns の RRL と同じ形） |
| `ntpclient` | 要求の作成、応答の検証（要求との対応）、ポーリングの状態機械。間隔 64 秒 → 2 倍 → 上限 1,024 秒、失敗で 2 倍、有効な応答で 64 秒。送信は 64 秒より早くしない。KoD: `RATE` は間隔 2 倍、`DENY`・`RSTR` は時刻源を無効にして ERROR を記録、`NTSN` は NTS-KE の再実行を要求。応答は 1 回だけ・期限（5 秒）内だけ対応 |
| `sources` | 複数の時刻源の集約。2〜8 源は区間の交差（空なら矛盾＝信頼の取り消し）、1 源は誤差上限に 250 ms を足して劣化、9 源以上は上限超過 |
| `ntpnet` | UDP の入出力（`serve_loop`・`ask_once`）。`ntpd`（サーバー。既定 127.0.0.1:5123）と `ntpq`（問い合わせ 1 回）は、その薄い入口 |

段 3 で足したもの（`sigil/hourglass/`）:

| モジュール | 内容 |
|---|---|
| `aessiv` | 定数時間（テーブル参照なし）の AES-128・AES-CMAC・S2V・AES-CTR による `AEAD_AES_SIV_CMAC_256`（RFC 5297） |
| `tls_x509` | DER ASN.1 / X.509 v3 証明書・X.509 v2 CRL の復号と検証。信頼アンカー・SAN 一致・粗時刻の誤差区間全体での有効期間検証（検証省略経路なし）・CRL 失効検査 |
| `tls13` | TLS 1.3（RFC 8446）1-RTT ハンドシェイク（クライアント/サーバー、X25519、ECDSA P-256、ALPN `ntske/1` 必須）と TLS Exporter（RFC 8915 §5.1） |
| `ntske` | NTS-KE（RFC 8915 §4）レコード符号化・復号、未知 critical 拒否、NTP サーバーの信頼範囲検証、cookie 鍵ローテーション（現世代・前世代） |
| `nts` | NTS 認証済み NTPv4 拡張フィールド（Unique ID・Cookie・Placeholder・Authenticator）、応答長 ≤ 要求長、`NTSN` KoD 生成 |
| `ntsclient` | NTS クライアント状態機械（cookie 補充優先 `< 4`、尽きる・認証子不正・`NTSN` で NTS-KE 再実行、再接続バックオフ 1 分〜1 時間、平文降格と再送の拒否） |
| `ntsserver` | NTS 認証済みサーバー応答（平文要求は拒否、不正 cookie は `NTSN` KoD、未同期は認証済み LI=3・stratum=0） |
| `ntsnet` | TCP/TLS 1.3 の NTS-KE 入出力と UDP の NTS 入出力。`ntsked`・`ntsd`（既定 127.0.0.1:5123、起動側が 4460/123 へ転送）・`ntsq` はその薄い入口 |

注意: 標準ライブラリの壁時計は秒単位なので、実機の `ntpd`・`ntpq` の時刻は秒の精度になる（`ntpq` は秒の中央を使い、量子化の不確かさとして誤差上限へ 1 秒を足す。このため実機の測定は、供給の上限 500 ms を満たさない）。実機の `ntpd` は、同じ理由で応答に精度 1 秒（指数 0）と 1 秒以上の root dispersion を載せる（`honest_config`）。`ask_once` は、無効・応答待ち・間隔の前の状態では送信せず、送信の失敗は応答待ちを消して間隔を 2 倍にする。ミリ秒以下の精度が要るのはホスト時計を扱う段 4 の課題。試験は注入時計で行う。

細則（ADR に文面のない、段 1 で決めた点）: VN は 4 だけを受け付ける（VN 3 以下は対象外）。MAC は、48 バイトの後ろの残りがちょうど 20 または 24 バイトのときに限って MAC とする（RFC 7822 の区別。拡張フィールドの途中の 20・24 バイトは区別できない）。符号化（`encode_packet`）は、復号で MAC に変わってしまうパケット（MAC のない最後の拡張フィールドの長さが 20・24 バイト）を作らず、BadExtension にする。

段 4 で足したもの（`sigil/hourglass/`）:

| モジュール | 内容 |
|---|---|
| `hostclock` | ホスト時計の補正の方針と境界（入出力なし）。**既定は補正しない**（見積もりだけ）。補正を有効にしても、待ち受けのプロセス（`Listener`）は拒否し、権限を持つ補正主体（`Corrector`）だけが計画できる。step は稼働前（`PreService`）の 128 ms 以上のずれだけ、稼働中（`InService`）は slew（±500 ppm）だけで、step が要るほどのずれは未同期にして再取得（`Reacquire`）。slew 中の壁時計は後退しない。壁時計の不連続の検知と、発振器の誤差の仮定（500 ppm）を壁時計の分解能を含めて確かめる関数 |
| `observe` | Argus 形式の観測（ADR 0067 決定 2・3）。WARN は絶対オフセット 100 ms 以上、ERROR は残留誤差上限 500 ms 超・品質不明・信頼喪失（供給停止）、INFO は回復（有効な測定が 3 回連続・80 ms 未満・400 ms 以下）。状態遷移だけを UTF-8 の NDJSON 1 行（`ts`・`component`・`level`・`fields`・`msg`）にし、ゲージ 3 つ（`hourglass_time_clock_offset_seconds`・`hourglass_time_clock_error_bound_seconds`・`hourglass_time_clock_trusted`）の行を作る。不明な値はゼロにせず行を出さない。出力は固定の語と数値だけで、トークン・cookie・未検証の入力を含まない。`argus_observe` への依存は足さず、同じ形式を自前で組み立てる |
| `readiness` | 起動と時刻準備完了の分離（0 未起動・1 起動済み・2 時刻準備完了）。再起動は時計と観測器を作り直し、改めて測定を得るまで検証用の時刻を供給しない。観測器が信頼を取り消している間も供給しない（fail-closed） |

注意（OS の境界）: Sigil の標準ライブラリの壁時計は秒単位で、サブ秒の取得や `adjtimex`・`clock_settime` の入口がない（標準ライブラリの追加が要る。本リポジトリの範囲外なので Issue #7 で報告した）。このため、補正は計画（`hostclock.plan`）の判断までを実装・試験し、OS を実際に動かす補正主体は実装していない。`tools/host_clock_check.py` は、実機でサブ秒の時計が取れること、壁時計と単調時計の速さの差が 500 ppm 以内であることを確かめる（水晶の絶対誤差の測定ではない）。

## 検査

```bash
# sigil を固定先のコミットでチェックアウトしておく（SIGIL_COMMIT と同じコミット）。
git clone https://github.com/goodnasubi/sigil ../sigil
git -C ../sigil checkout "$(cat SIGIL_COMMIT)"
scripts/check.sh            # SIGIL_SRC=<sigil のチェックアウト> で場所を変えられる
```

`scripts/check.sh` は、固定先の確認、整形・検査、固定ベクタの照合、試験（評価器とネイティブ）、相互運用試験、変異試験を行う。CI（`.github/workflows/ci.yml`）も同じスクリプトを実行する。

- **固定ベクタ**（`sigil/hourtest/vectors.sigil`）は、Sigil の実装とは独立に Python（`tools/gen_vectors.py`）が計算した期待値で、手で編集しない。NTP パケットは struct で組み立て、時刻は fractions の厳密な有理数、日付は datetime で計算し、同期状態と供給は別の実装（Python）で期待値を出している。`python3 tools/gen_vectors.py --check` で、コミットしたファイルが生成器の出力と一致することを確かめる。
- **試験**（`sigil/hourtest/coretest.sigil`）は、2036 年の境界、うるう秒、異常長（48 バイト未満・1,232 バイト超）、mode 3・4 以外、算術の上限、状態遷移（未同期→同期→ホールドオーバー→未同期と即時の未同期）、オフセットの符号を固定ベクタで確かめる。落ちたときは「グループ × 10000 + 行の番号」を返す。
- **段 2 の試験**（`sigil/hourtest/nettest.sigil`）は、注入時計の下で、決定 2 の表の境界（入力 47・48・1,232・1,233 バイト、応答 ≤ 要求、同時処理 256・257、受信 20・21 件と窓の境界、状態表 10,000 件、源 0・1・2・8・9、送信は 64 秒ちょうどから）、ポーリングの系列（64 → … → 1,024、失敗で 2 倍、64 に戻る）、KoD、要求との対応（1 度だけ・期限内）、途絶えとホールドオーバー、未同期の応答を確かめる。状態表 10,000 件の境界は評価器が遅いためネイティブ出力だけで実行する。
- **段 3 の試験**（`sigil/hourtest/ntstest.sigil`）は、`AEAD_AES_SIV_CMAC_256`（RFC 5297 ベクタと改ざん検出）、X.509 チェーン・SAN・粗時刻誤差区間・CRL 失効・時計初期化失敗、TLS 1.3 ハンドシェイクと TLS Exporter、NTS-KE レコード・信頼範囲検証・cookie 鍵ローテーション、NTS 認証済み NTPv4（正常・認証子不正・再送・平文降格・応答長 ≤ 要求長・未同期・`NTSN`）、cookie 補充優先（`< 4`）とバックオフ（1 分〜1 時間）を確かめる。
- **相互運用試験**（`tests/interop.py`・`tests/nts_interop.py`）は、127.0.0.1 の非特権ポートで、段 2（ntplib 0.4.0・Python サーバー）および段 3（pyOpenSSL TLS 1.3 + cryptography AESSIV の独立実装と `ntsked`・`ntsd`・`ntsq` の双方向、6 種の否定試験を含む）を確かめる。
- **第 5 段の試験**（`sigil/hourtest/stage5test.sigil`・`sigil/hourtest/stage5fuzz.sigil`・`tests/stage5_verify.py`）は、P2-3 残り（NTS-KE 遅い接続切断・レート制限・連続負荷）、P2-4（X.509 fail open 9 項目）、P2-7（TLS 1.3 厳密さ）、P2-8（秘密のファイル・FD 渡し・ライブ鍵更新と `NTSN` 回復）、P2-9（`aessiv` AD 空ベクタと性能実測）、遅延非対称・長時間オフラインと回復・うるう秒・60 秒ネイティブファジングを確かめる。
- **変異試験**（`tools/mutation_check.py`）は、実装を 105 か所壊して、そのたびに試験が落ちることを確かめる（試験の検出力）。
