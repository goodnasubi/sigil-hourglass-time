#!/usr/bin/env python3
"""変異試験（試験の検出力の確認）。実装の 1 か所を意図的に壊した複製で、試験が落ちる（0 以外を返す）ことを確かめる。
壊した複製でも試験が 0 を返したら、その変異を検出できていない（試験が弱い）ので失敗にする。
使い方: tools/mutation_check.py <sigil の実行ファイル>
"""
import os
import shutil
import subprocess
import sys
import tempfile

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
]


def main():
    sigil = os.path.abspath(sys.argv[1])
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sigil")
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
            r = subprocess.run([sigil, "run", "--root", ".", "hourtest/coretest.sigil", "run"], cwd=work, capture_output=True, text=True, timeout=600)
            out = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
            applied += 1
            if out == "0":
                survived.append((f, a, why))
    if survived:
        for f, a, why in survived:
            print("検出できなかった変異: %s: %s（%s）" % (f, a, why))
        sys.exit(1)
    print("変異試験: %d 件の変異のすべてで、試験が落ちた" % applied)


main()
