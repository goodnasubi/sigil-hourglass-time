#!/usr/bin/env python3
"""ホスト時計の確認（ADR 0074 決定 6 第 4 段）。実機で次を確かめて、結果を JSON で出す。
  1. サブ秒の壁時計・単調時計が OS から取れるか（Python の time.clock_gettime。Sigil の標準ライブラリは秒単位だけ）と、その分解能。
  2. 壁時計と単調時計の速さのずれ（ppb）。同じ秒数 SECONDS の間の両者の経過の差から求める。
     注意: これは壁時計（CLOCK_REALTIME）と単調時計（CLOCK_MONOTONIC）の速さの差で、OS が時刻同期（adjtimex の slew）をしていればその分が入る。
     水晶そのものの絶対誤差ではない。ADR 0074 の「発振器の誤差の上限 500 ppm」の仮定は、このずれが 500 ppm を十分下回ること（実機で壁時計が不連続に変わっていないこと）の確認にだけ使う。
使い方: tools/host_clock_check.py [秒数。既定 5]
"""
import json
import sys
import time

secs = float(sys.argv[1]) if len(sys.argv) > 1 else 5.0
res_rt = time.clock_getres(time.CLOCK_REALTIME)
res_mono = time.clock_getres(time.CLOCK_MONOTONIC)
w0, m0 = time.clock_gettime_ns(time.CLOCK_REALTIME), time.clock_gettime_ns(time.CLOCK_MONOTONIC)
time.sleep(secs)
w1, m1 = time.clock_gettime_ns(time.CLOCK_REALTIME), time.clock_gettime_ns(time.CLOCK_MONOTONIC)
dw, dm = w1 - w0, m1 - m0
drift_ppb = (dw - dm) * 10**9 // dm
print(json.dumps({
    "realtime_resolution_ns": int(res_rt * 1e9),
    "monotonic_resolution_ns": int(res_mono * 1e9),
    "sub_second_wall_clock": (w0 % 10**9) != 0 or (w1 % 10**9) != 0,
    "interval_s": dm / 1e9,
    "wall_minus_mono_ns": dw - dm,
    "drift_ppb": drift_ppb,
    "within_500ppm": abs(drift_ppb) <= 500000,
}, ensure_ascii=False))
