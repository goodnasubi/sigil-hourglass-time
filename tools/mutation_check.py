#!/usr/bin/env python3
"""変異試験（試験の検出力の確認）。実装の 1 か所を意図的に壊した複製で、試験が落ちる（0 以外を返す）ことを確かめる。
壊した複製でも試験が 0 を返したら、その変異を検出できていない（試験が弱い）ので失敗にする。
使い方: tools/mutation_check.py <sigil の実行ファイル>
"""
import os
import platform
import shutil
import subprocess
import sys
import tempfile

STAGE2 = {"ntpnet.sigil", "ntpserver.sigil", "ntpclient.sigil", "ratelimit.sigil", "sources.sigil"}
STAGE4 = {"hostclock.sigil", "observe.sigil", "readiness.sigil"}
STAGE3 = {"aessiv.sigil", "tls_x509.sigil", "tls13.sigil", "ntske.sigil", "nts.sigil", "ntsclient.sigil", "ntsserver.sigil"}

# (ファイル, 元の記述, 壊した記述, 守っている規則)
MUTATIONS = [
    ("hourglass/sample.sigil", "let sum = s.t1 - s.t2 + (s.t4 - s.t3);", "let sum = s.t2 - s.t1 + (s.t3 - s.t4);", "オフセットの符号（ローカル − 基準。RFC 5905 の θ と逆）"),
    ("hourglass/sample.sigil", "let mut offset = sum / 2;", "let mut offset = (sum + 1) / 2;", "オフセットの丸め（0 に向かって切り捨て）"),
    ("hourglass/sample.sigil", "if delay > max_delay_ns {", "if delay >= max_delay_ns {", "往復遅延の上限の境界"),
    ("hourglass/sample.sigil", "let bound = s.root_dispersion_ns + (s.root_delay_ns + delay + 1) / 2 + s.precision_ns;", "let bound = s.root_dispersion_ns + (s.root_delay_ns + delay) / 2 + s.precision_ns;", "誤差上限の切り上げ"),
    ("hourglass/sample.sigil", "return Ok((v * 1953125 + 127) / 128);", "return Ok((v * 1953125) / 128);", "短い形式の切り上げ"),
    ("hourglass/sample.sigil", "let growth = whole * osc_ppb + (rest * osc_ppb + 999999999) / 1000000000;", "let growth = whole * osc_ppb + (rest * osc_ppb) / 1000000000;", "経過による誤差上限の増加の切り上げ"),
    ("hourglass/ntptime.sigil", "let era = (base - t.secs + 2147483648) / 4294967296;", "let era = (base - t.secs) / 4294967296;", "era を pivot に最も近いものに決める"),
    ("hourglass/ntptime.sigil", "let mut ns = (t.frac * 1000000000 + 2147483648) / 4294967296;", "let mut ns = (t.frac * 1000000000) / 4294967296;", "小数部の四捨五入"),
    ("hourglass/ntptime.sigil", "if unix < 0 || unix >= 4102444800 {", "if unix < 0 || unix > 4102444800 {", "UTC の上限（2100-01-01）の境界"),
    ("hourglass/packet.sigil", "if n > 1232 {", "if n > 1233 {", "1,232 バイト超の破棄"),
    ("hourglass/packet.sigil", "if n % 4 != 0 {", "if false {", "長さが 4 の倍数でない破棄"),
    ("hourglass/packet.sigil", "if mode != 3 && mode != 4 {", "if mode != 3 {", "mode 3・4 以外の破棄"),
    ("hourglass/packet.sigil", "  if vn != 4 {", "  if vn > 4 {", "VN が 4 でないものの破棄"),
    ("hourglass/packet.sigil", "if remaining == 20 || remaining == 24 {", "if false {", "復号で MAC に変わる拡張フィールドの末尾は作らない"),
    ("hourglass/packet.sigil", "if p.mode != 4 || p.stratum != 0 {", "if p.mode != 4 || p.stratum != 1 {", "KoD の判定"),
    ("hourglass/state.sigil", "if elapsed > 900000000000 {", "if elapsed >= 900000000000 {", "ホールドオーバー 15 分の境界"),
    ("hourglass/state.sigil", "if b > 500000000 {", "if b >= 500000000 {", "ホールドオーバー中の 500 ms の境界"),
    ("hourglass/state.sigil", "  if c.osc_ppb.is_none() {", "  if false {", "発振器の誤差が不明なら途絶えで即時に未同期"),
    ("hourglass/state.sigil", "if elapsed < 0 || mono_now < c.last_mono_ns {", "if elapsed < 0 {", "直前に観測した単調時計より小さい値（起点より後ろにとどまる後退）は未同期"),
    ("hourglass/state.sigil", "osc_ppb: c.osc_ppb.clone(), last_mono_ns: mono_now };\n}\n\n// 事象による遷移", "osc_ppb: c.osc_ppb.clone(), last_mono_ns: c.last_mono_ns };\n}\n\n// 事象による遷移", "tick が観測した単調時計の値を覚える"),
    ("hourglass/supply.sigil", "if bound > max_error_ns() {", "if bound >= max_error_ns() {", "供給の 500 ms の境界"),
    ("hourglass/supply.sigil", "if lower < 0 || upper > max_utc_ns() {", "if lower < 0 || upper > max_utc_ns() + 1 {", "供給の区間の上限"),
    ("hourglass/supply.sigil", "return (iv.upper_ns + 999999999) / 1000000000;", "return iv.upper_ns / 1000000000;", "区間の上端は外向き（切り上げ）"),
    ("hourglass/supply.sigil", "return iat <= lower_secs(&iv) && upper_secs(&iv) < exp;", "return iat <= lower_secs(&iv) && upper_secs(&iv) <= exp;", "トークンの期限（猶予 0 秒）"),
    ("hourglass/leap.sigil", "return (m == 6 && d == 30) || (m == 12 && d == 31);", "return (m == 6 && d == 29) || (m == 12 && d == 31);", "うるう秒が入りうる日"),
    ("hourglass/leap.sigil", "    return is_leap_day(unix_secs);", "    return true;", "月末でない日の LI=1・2 は無効"),
    # 第 2 段（試験は hourtest/nettest.sigil）
    ("hourglass/ntpserver.sigil", "if f.count >= f.limit {", "if f.count > f.limit {", "同時処理 256 の上限（257 件目は破棄）"),
    ("hourglass/ntpserver.sigil", "    li = 3;\n    stratum = 0;", "    li = 3;\n    stratum = 16;", "未同期の応答は stratum 16 を 0 に写す"),
    ("hourglass/ntpserver.sigil", "    li = 3;\n    stratum = 0;", "    li = 0;\n    stratum = 0;", "未同期の応答は LI=3"),
    ("hourglass/ntpserver.sigil", "if req.mode != 3 {", "if req.mode != 4 {", "mode 3 以外の入力は応答しない"),
    ("hourglass/ratelimit.sigil", "allowed = e.count <= limit;", "allowed = e.count < limit;", "受信レート 20 件目は受理"),
    ("hourglass/ratelimit.sigil", "if now - e.start >= window || now < e.start {", "if now - e.start > window || now < e.start {", "窓の境界"),
    ("hourglass/ntpclient.sigil", "if d > 1024 {", "if d > 2048 {", "ポーリング間隔の上限 1,024 秒"),
    ("hourglass/ntpclient.sigil", "return now_mono_ns - p.last_send_mono_ns >= p.interval_s * 1000000000;", "return now_mono_ns - p.last_send_mono_ns > p.interval_s * 1000000000;", "送信は間隔（64 秒）ちょうどから"),
    ("hourglass/ntpclient.sigil", "return now_mono_ns - p.last_send_mono_ns >= p.interval_s * 1000000000;", "return now_mono_ns - p.last_send_mono_ns >= p.interval_s * 500000000;", "間隔より早く送らない"),
    ("hourglass/ntpclient.sigil", "SourceStatus.Active, 64, false, p.last_send_mono_ns, None), Action.Accepted(m)", "SourceStatus.Active, p.interval_s, false, p.last_send_mono_ns, None), Action.Accepted(m)", "有効な応答で 64 秒に戻る"),
    ("hourglass/ntpclient.sigil", "if k == \"DENY\" || k == \"RSTR\" {", "if k == \"DENY\" {", "RSTR も無効化する"),
    ("hourglass/ntpclient.sigil", "if k == \"RATE\" {", "if k == \"RAT3\" {", "RATE は間隔を 2 倍にする"),
    ("hourglass/ntpclient.sigil", "if k == \"NTSN\" {", "if k == \"NTS3\" {", "NTSN は NTS-KE の再実行を要求する"),
    ("hourglass/ntpclient.sigil", "Action.Disabled(code) => \"ERROR\",", "Action.Disabled(code) => \"WARN\",", "DENY・RSTR の無効化は ERROR"),
    ("hourglass/ntpclient.sigil", "if now_mono_ns > q.deadline_mono_ns {", "if now_mono_ns > q.deadline_mono_ns + 1000000000 {", "期限後の応答は採用しない"),
    ("hourglass/ntpclient.sigil", "if code == reject_unmatched() {", "if code == reject_bad_time() {", "対応しない応答は無視し、応答待ちを残す"),
    ("hourglass/ntpclient.sigil", "return (failed_poll(&p), Action.Failed(code));", "return (poll_copy(&p), Action.Failed(code));", "送信の失敗は応答待ちを消して間隔を 2 倍にする"),
    ("hourglass/sample.sigil", "error_bound_ns: m.error_bound_ns + add };", "error_bound_ns: m.error_bound_ns };", "時計の量子化の不確かさを誤差上限へ足す"),
    ("hourglass/ntpclient.sigil", "return t1_utc_ns + e;", "return t1_utc_ns + 1000;", "受信の時刻は単調時計の経過から作る"),
    ("hourglass/ntpnet.sigil", "d.root_dispersion = d.root_dispersion + 65536;", "d.root_dispersion = d.root_dispersion;", "実機の応答は秒単位の時計の不確かさを root dispersion に含める"),
    ("hourglass/ntpnet.sigil", "if d.precision < 0 {", "if d.precision < -30 {", "実機の応答は精度 1 秒を名乗る"),
    ("hourglass/sources.sigil", "if s.count > max_sources() {", "if s.count > max_sources() + 1 {", "源は 8 まで（9 は上限超過）"),
    ("hourglass/sources.sigil", "if s.count == 1 {", "if s.count == 0 {", "1 源は劣化して採用"),
    ("hourglass/sources.sigil", "return 250000000;", "return 0;", "単一源の上乗せ"),
    ("hourglass/sources.sigil", "empty: s.empty || nlo > nhi,", "empty: s.empty,", "交差が空なら矛盾"),
    # 第 3 段（試験は hourtest/ntstest.sigil）
    ("hourglass/aessiv.sigil", "if !ct_eq(&v, &expected) {", "if false {", "AEAD_AES_SIV_CMAC_256 のタグ検証"),
    ("hourglass/tls_x509.sigil", "if clk.lower_unix_secs < cert.not_before {", "if false {", "粗時刻の下端による notBefore 検証"),
    ("hourglass/tls_x509.sigil", "if clk.upper_unix_secs > cert.not_after {", "if false {", "粗時刻の上端による notAfter 検証"),
    ("hourglass/tls_x509.sigil", "if match_hostname(&san, &expected_host) {", "if true {", "証明書の SAN ホスト名検証"),
    ("hourglass/tls_x509.sigil", "  if clock_opt.is_none() {\n    return Err(X509Error.ClockInitFailed);\n  }\n  let clk = clock_opt.clone().unwrap_or(CoarseClock { lower_unix_secs: 0, upper_unix_secs: 0 });\n  if clk.lower_unix_secs <= 0 || clk.upper_unix_secs < clk.lower_unix_secs {\n    return Err(X509Error.ClockInitFailed);\n  }", "  let clk = clock_opt.clone().unwrap_or(CoarseClock { lower_unix_secs: 1780272000, upper_unix_secs: 1780272000 });", "時計初期化失敗時は証明書検証を拒否"),
    ("hourglass/tls_x509.sigil", "          return Err(X509Error.CertRevoked);", "          return Ok(0);", "CRL による失効証明書の拒否"),
    ("hourglass/ntske.sigil", "if s.byte_len() == 0 || !is_allowed_host(&s, &allowed_hosts) {", "if s.byte_len() == 0 {", "NTS-KE の NTP サーバー指示を信頼範囲内に限定"),
    ("hourglass/nts.sigil", "  if n == 48 {\n    return Err(NtsPacketError.PlaintextDowngrade);", "  if n == 47 {\n    return Err(NtsPacketError.PlaintextDowngrade);", "平文 NTPv4 応答の降格を拒否"),
    ("hourglass/ntsclient.sigil", "if remaining_cookies < cookie_low_watermark() {", "if remaining_cookies <= cookie_low_watermark() {", "cookie 補充優先の境界（残り 4 個未満）"),
    ("hourglass/ntsclient.sigil", "if next_b > ntske_backoff_max_s() {", "if next_b > ntske_backoff_max_s() + 1000 {", "NTS-KE 再接続バックオフの上限 3,600 秒"),
    ("hourglass/ntsclient.sigil", "        NtsPacketError.PlaintextDowngrade => (c.clone(), NtsReply.Rejected(nts_reason_plaintext_downgrade())),", "        NtsPacketError.PlaintextDowngrade => (c.clone(), NtsReply.Rejected(nts_reason_bad_packet())),", "平文降格の理由コード"),
    # 第 4 段（試験は hourtest/hosttest.sigil。PR #6 の P2 修正は hourtest/ntsfixtest.sigil）
    ("hourglass/hostclock.sigil", "if !p.enabled || offset_ns == 0 {", "if offset_ns == 0 {", "既定は補正しない"),
    ("hourglass/hostclock.sigil", "    Authority.Listener => {\n      return Plan.Denied;", "    Authority.Listener => {\n      return Plan.Estimate;", "待ち受けのプロセスには補正の権限を与えない"),
    ("hourglass/hostclock.sigil", "let big = abs(offset_ns) >= p.step_threshold_ns;", "let big = abs(offset_ns) > p.step_threshold_ns;", "step のしきい値（128 ms）の境界"),
    ("hourglass/hostclock.sigil", "      if big {\n        return Plan.Reacquire;", "      if big {\n        return Plan.Step(0 - offset_ns);", "稼働中は step しない（再取得へ）"),
    ("hourglass/hostclock.sigil", "  if offset_ns >= saturation {\n    return 0 - p.max_slew_ppb;", "  if offset_ns >= saturation {\n    return 0 - p.max_slew_ppb - 1;", "slew の速さの上限 500 ppm"),
    ("hourglass/hostclock.sigil", "return abs(wall_ns - prev_wall_ns - (mono_ns - prev_mono_ns)) > tolerance_ns;", "return abs(wall_ns - prev_wall_ns - (mono_ns - prev_mono_ns)) >= tolerance_ns;", "壁時計の不連続の許容の境界"),
    ("hourglass/hostclock.sigil", "  let saturation = p.slew_window_ns * p.max_slew_ppb / 1000000000;", "  let saturation = p.slew_window_ns * p.max_slew_ppb;", "slew の速さは乗算の前に飽和を判定する（桁あふれしない）"),
    ("hourglass/readiness.sigil", "let mut revoke = sync_state_code(&b.clock.state) != 0 && sync_state_code(&ticked.state) == 0;", "let mut revoke = false;", "不連続（読み取り・事象の入口）は観測器の信頼も取り消す"),
    ("hourglass/readiness.sigil", "  let (s, log) = settle(&b, mono_now, &ts);\n  return (Boot { started: s.started, clock: apply(&s.clock, &Event.Lost, mono_now), observer: s.observer.clone() }, log);", "  return (Boot { started: b.started, clock: apply(&b.clock, &Event.Lost, mono_now), observer: b.observer.clone() }, \"\");", "on_lost も先に不連続を検出する"),
    ("hourglass/readiness.sigil", "  let (s, log) = settle(&b, mono_now, &ts);\n  let ck = apply(", "  let s = b.clone();\n  let log = \"\";\n  let ck = apply(", "on_measurement も先に不連続を検出する"),
    ("hourglass/readiness.sigil", "        if bound > max_error_ns() {\n          revoke = true;", "        if false {\n          revoke = true;", "経過で誤差上限が 500 ms を超えたら観測器も ERROR にする"),
    ("hourglass/hostclock.sigil", "  return diff / secs;", "  return diff / (secs + secs);", "長い観測窓のずれの換算（桁あふれしない）"),
    ("hourglass/hostclock.sigil", "if resolution_ns < 0 || resolution_ns > 9000000000 {", "if resolution_ns < 0 {", "分解能が大きすぎる入力は確かめられない"),
    ("hourglass/hostclock.sigil", "return abs(drift) + uncertainty <= assumed_ppb;", "return abs(drift) <= assumed_ppb;", "発振器の仮定の確認に壁時計の分解能を含める"),
    ("hourglass/observe.sigil", "if off >= warn_offset_ns() {", "if off > warn_offset_ns() {", "WARN は 100 ms 以上"),
    ("hourglass/observe.sigil", "if bound > error_bound_ns() {", "if bound >= error_bound_ns() {", "ERROR は残留誤差上限 500 ms 超"),
    ("hourglass/observe.sigil", "if streak >= recover_streak() {", "if streak > recover_streak() {", "回復は有効な測定が 3 回連続"),
    ("hourglass/observe.sigil", "let good = off < recover_offset_ns() && bound <= recover_bound_ns();", "let good = off <= recover_offset_ns() && bound <= recover_bound_ns();", "回復の絶対オフセットは 80 ms 未満"),
    ("hourglass/observe.sigil", "let good = off < recover_offset_ns() && bound <= recover_bound_ns();", "let good = off < recover_offset_ns() && bound < recover_bound_ns();", "回復の残留誤差上限は 400 ms 以下"),
    ("hourglass/observe.sigil", "  if !good {\n    return Observation { next: Observer { state: o.state, good_streak: 0 }", "  if false {\n    return Observation { next: Observer { state: o.state, good_streak: 0 }", "回復の連続は途切れたら数え直す（ヒステリシス）"),
    ("hourglass/observe.sigil", "let z = days + 719468;", "let z = days + 719467;", "暦の換算（1970-01-01 起点）"),
    ("hourglass/observe.sigil", "out.extend(&pad(v % 1000000000, 9));", "out.extend(&pad(v % 1000000000, 8));", "ゲージの値は秒の小数 9 桁"),
    ("hourglass/observe.sigil", "  if o.state != 3 {\n    line = log_line(&ts, \"ERROR\", reason, msg, None, None);", "  if true {\n    line = log_line(&ts, \"ERROR\", reason, msg, None, None);", "同じ ERROR の行を繰り返さない"),
    ("hourglass/observe.sigil", "    if o.state == 3 {\n      return Observation { next: Observer { state: 3, good_streak: 0 }, log: \"\", offset_ns: Some(offset)", "    if false {\n      return Observation { next: Observer { state: 3, good_streak: 0 }, log: \"\", offset_ns: Some(offset)", "ERROR は回復の条件を満たすまで、WARN の分岐でも解除しない"),
    ("hourglass/readiness.sigil", "clock: ticked, observer: ob }, log);", "clock: b.clock.clone(), observer: ob }, log);", "読み取りで時計の tick を保持する（単調時計の後退の検出）"),
    ("hourglass/readiness.sigil", "  if !trusted(&b.observer) {\n    return Supply.NotAvailable(Unavailable.QualityUnknown);", "  if false {\n    return Supply.NotAvailable(Unavailable.QualityUnknown);", "観測器が信頼を取り消している間は供給しない"),
    ("hourglass/readiness.sigil", "return Boot { started: true, clock: new_clock(), observer: observer_new() };", "return Boot { started: true, clock: b.clock.clone(), observer: observer_new() };", "再起動後は改めて同期を確認する（以前の同期を引き継がない）"),
    ("hourglass/nts.sigil", "      if pos + flen != n {", "      if false {", "P2-2: Authenticator の後ろの拡張を拒否する"),
    ("hourglass/ntsclient.sigil", "        if answers_pending(&wire, &pend) {", "        if true {", "P2-1: 認証子不正は対応する応答のときだけ NTS-KE を再実行する"),
    ("hourglass/ntsclient.sigil", "if code == \"RATE\" {", "if code == \"RAT3\" {", "P2-6: 認証済みの RATE は間隔を 2 倍にする"),
    ("hourglass/ntsclient.sigil", "if code == \"DENY\" || code == \"RSTR\" {", "if code == \"DENY\" {", "P2-6: 認証済みの RSTR も無効にする"),
    ("hourglass/ntsclient.sigil", "  if c.disabled {\n    return Err(NtsClientError.Disabled);", "  if false {\n    return Err(NtsClientError.Disabled);", "P2-6: 無効にした時刻源へは要求を作らない"),
    ("hourglass/ntsclient.sigil", "with_interval(&next_c, 64, next_c.disabled)", "with_interval(&next_c, next_c.interval_s, next_c.disabled)", "P2-6: 有効な測定で間隔が 64 に戻る"),
    # 第 5 段（P2-4・P2-7・P2-8。試験は hourtest/stage5test.sigil）
    ("hourglass/tls_x509.sigil", "      if critical {\n        return Err(X509Error.UnsupportedCriticalExtension);\n      }", "      if false {\n        return Err(X509Error.UnsupportedCriticalExtension);\n      }", "第5段: P2-4 未知の critical 拡張を拒否する"),
    ("hourglass/tls_x509.sigil", "    if oid_list_contains(&seen_oids, &oid) {\n      return Err(X509Error.DuplicateExtension);", "    if false {\n      return Err(X509Error.DuplicateExtension);", "第5段: P2-4 重複する拡張を拒否する"),
    ("hourglass/tls_x509.sigil", "  if !leaf.has_key_usage || !leaf.ku_digital_sig {", "  if false {", "第5段: P2-4 リーフ証明書の keyUsage(digitalSignature) を要求する"),
    ("hourglass/tls_x509.sigil", "  if !leaf.has_eku || !leaf.eku_server_auth {", "  if false {", "第5段: P2-4 リーフ証明書の EKU(serverAuth) を要求する"),
    ("hourglass/tls_x509.sigil", "    } else if bytes_eq(&oid, &oid_name_constraints()) {\n      // 閉域の少数 CA 前提のため nameConstraints は非対応とし、存在すれば fail closed で拒否する\n      return Err(X509Error.UnsupportedCriticalExtension);", "    } else if bytes_eq(&oid, &oid_name_constraints()) {\n      // mutated: allow nameConstraints", "第5段: P2-4 nameConstraints を fail closed で拒否する"),
    ("hourglass/tls_x509.sigil", "  if require_crl && !matched_crl {\n    return Err(X509Error.MissingCrl);", "  if false && !matched_crl {\n    return Err(X509Error.MissingCrl);", "第5段: P2-4 require_crl=true で CRL 不在を拒否する"),
    ("hourglass/tls13.sigil", "  if !bytes_eq(&echo_sid, &expected_sid) {", "  if false {", "第5段: P2-7 ServerHello の legacy_session_id_echo を検証する"),
    ("hourglass/tls13.sigil", "  if ctx_len != 0 {", "  if false {", "第5段: P2-7 Certificate の certificate_request_context を空に限定する"),
    ("hourglass/tls13.sigil", "    } else {\n      // 要求していない拡張を拒否\n      return Err(TlsError.BadHandshake);\n    }", "    } else {\n      // mutated: ignore unsolicited extension\n    }", "第5段: P2-7 EncryptedExtensions の未要求拡張を拒否する"),
    ("hourglass/secretfile.sigil", "      if new_id == ring.current.key_id && ct_eq(&new_key, &cur_bytes) {", "      if false {", "第5段: P2-8 同鍵の再読み込みでは世代交代しない"),
]


def run_test(sigil, work, test, use_native):
    if use_native:
        exe = os.path.join(work, "mut_test_bin")
        b = subprocess.run([sigil, "build", "--root", ".", test, "run", "-o", exe], cwd=work, capture_output=True, text=True, timeout=600)
        if b.returncode != 0:
            return "BUILD_ERR"
        r = subprocess.run([exe], cwd=work, capture_output=True, text=True, timeout=600)
    else:
        r = subprocess.run([sigil, "run", "--root", ".", test, "run"], cwd=work, capture_output=True, text=True, timeout=600)
    return r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""


def main():
    sigil = os.path.abspath(sys.argv[1])
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sigil")
    can_native = platform.system() == "Linux" and platform.machine() == "x86_64" and shutil.which("cc") is not None
    survived, applied = [], 0
    for f, a, b, why in MUTATIONS:
        with tempfile.TemporaryDirectory() as tmp:
            work = os.path.join(tmp, "sigil")
            shutil.copytree(root, work)
            p = os.path.join(work, f)
            s = open(p, encoding="utf-8").read()
            if a not in s:
                sys.exit("変異の元の記述が見つからない（実装を変えたら tools/mutation_check.py も直す）: %s: %s" % (f, a))
            open(p, "w", encoding="utf-8").write(s.replace(a, b, 1))
            base = os.path.basename(f)
            if why.startswith("第5段:"):
                test = "hourtest/stage5test.sigil"
                out = run_test(sigil, work, test, can_native)
            elif base in STAGE4:
                test = "hourtest/hosttest.sigil"
                out = run_test(sigil, work, test, False)
            elif why.startswith("P2-"):
                test = "hourtest/ntsfixtest.sigil"
                out = run_test(sigil, work, test, can_native)
            elif base in STAGE3:
                test = "hourtest/ntstest.sigil"
                out = run_test(sigil, work, test, can_native)
            elif base in STAGE2 or "量子化" in why:
                test = "hourtest/nettest.sigil"
                out = run_test(sigil, work, test, False)
            else:
                test = "hourtest/coretest.sigil"
                out = run_test(sigil, work, test, False)
            applied += 1
            if out == "0":
                survived.append((f, a, why))
    if survived:
        for f, a, why in survived:
            print("検出できなかった変異: %s: %s（%s）" % (f, a, why))
        sys.exit(1)
    print("変異試験: %d 件の変異のすべてで、試験が落ちた" % applied)


main()
