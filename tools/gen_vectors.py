#!/usr/bin/env python3
"""固定ベクタの生成（ADR 0074 決定 2・4・5、第 1 段）。

Sigil の実装とは独立に、Python（標準ライブラリだけ）で期待値を計算して、`sigil/hourtest/vectors.sigil` を書く。
- NTP パケットは struct で組み立てる（RFC 5905・RFC 7822）。
- 時刻の変換は fractions の厳密な有理数で計算し、日付は datetime で計算する。
- 同期状態・供給の判定は、決定 1・5 の文面から Python で書き直した別の実装で期待値を出す。
使い方: tools/gen_vectors.py [出力先]   （引数なしなら sigil/hourtest/vectors.sigil に書く。`--check` で、書かずに、いまのファイルと一致するかだけを確かめる）
"""
import datetime
import random
import struct
import sys
from fractions import Fraction

OFF = 2208988800            # NTP の秒 − Unix の秒
ERA = 2 ** 32
MAXU = 4102444800           # 2100-01-01（含まない）
NS = 10 ** 9
MAXNS = MAXU * NS


def rnd_half_up(x):
    return int((x + Fraction(1, 2)) // 1)


def ntp_to_unix_ns(secs, frac, pivot):
    """pivot の前後 2^31 秒（後ろは含み、前は含まない）の era を選ぶ。"""
    if pivot < 0 or pivot >= MAXU:
        return (1, 0)
    unix = None
    for era in range(-2, 4):
        u = secs + era * ERA - OFF
        if pivot - 2 ** 31 < u <= pivot + 2 ** 31:
            unix = u
            break
    ns = rnd_half_up(Fraction(frac * NS, ERA))
    if ns >= NS:
        ns -= NS
        unix += 1
    if unix < 0 or unix >= MAXU:
        return (2, 0)
    return (0, unix * NS + ns)


def unix_ns_to_ntp(ns):
    if ns < 0 or ns >= MAXNS:
        return (2, 0, 0)
    whole = ns // NS + OFF
    rem = ns % NS
    frac = rnd_half_up(Fraction(rem * ERA, NS))
    if frac >= ERA:
        frac -= ERA
        whole += 1
    return (0, whole % ERA, frac)


def ts_bytes(secs, frac):
    return struct.pack(">II", secs, frac)


def build_packet(li=0, vn=4, mode=4, stratum=2, poll=6, prec=-20, rdelay=0x00010000, rdisp=0x00008000,
                 refid=b"\x7f\x7f\x01\x00", ref=(0, 0), orig=(0, 0), recv=(0, 0), xmit=(0, 0), tail=b""):
    b0 = (li << 6) | (vn << 3) | mode
    head = struct.pack(">BBbbII", b0, stratum, poll, prec, rdelay, rdisp) + refid
    head += ts_bytes(*ref) + ts_bytes(*orig) + ts_bytes(*recv) + ts_bytes(*xmit)
    assert len(head) == 48
    return head + tail


def ext(ftype, body_len):
    """拡張フィールド（ヘッダー 4 バイト + 本体 body_len バイト）。"""
    return struct.pack(">HH", ftype, 4 + body_len) + bytes((i * 7 + 3) % 256 for i in range(body_len))


def rows_packet():
    out = []  # (hex, [code, li, vn, mode, stratum, poll, precision, root_delay, root_dispersion, xmit_secs, xmit_frac, nfields, maclen])

    def ok(pkt, li=0, vn=4, mode=4, stratum=2, poll=6, prec=-20, rdelay=0x00010000, rdisp=0x00008000, xmit=(0, 0), nf=0, mac=-1):
        out.append((pkt.hex(), [0, li, vn, mode, stratum, poll, prec, rdelay, rdisp, xmit[0], xmit[1], nf, mac]))

    def bad(pkt, code):
        out.append((pkt.hex(), [code] + [0] * 12))

    x1 = (3_900_000_000, 0x80000000)
    ok(build_packet(mode=4, xmit=x1, orig=(3_900_000_000 - 1, 5), recv=(3_900_000_000, 7)), xmit=x1)
    ok(build_packet(mode=3, stratum=0, poll=3, prec=-6, rdelay=0, rdisp=0, refid=b"\0\0\0\0", xmit=x1), mode=3, stratum=0, poll=3, prec=-6, rdelay=0, rdisp=0, xmit=x1)
    ok(build_packet(mode=4, li=1, stratum=1, refid=b"GPS\0", xmit=x1), li=1, stratum=1, xmit=x1)
    ok(build_packet(mode=4, li=2, stratum=16, xmit=x1), li=2, stratum=16, xmit=x1)
    ok(build_packet(mode=4, li=3, stratum=0, refid=b"RATE", xmit=x1), li=3, stratum=0, xmit=x1)           # KoD
    ok(build_packet(mode=4, poll=-128, prec=-128, rdelay=0xFFFFFFFF, rdisp=0xFFFFFFFF, xmit=(0xFFFFFFFF, 0xFFFFFFFF)), poll=-128, prec=-128, rdelay=0xFFFFFFFF, rdisp=0xFFFFFFFF, xmit=(0xFFFFFFFF, 0xFFFFFFFF))
    ok(build_packet(mode=4, poll=127, prec=127, xmit=(0, 0)), poll=127, prec=127)
    # 拡張フィールドと MAC
    ok(build_packet(tail=ext(0x0104, 12), xmit=x1), xmit=x1, nf=1)
    ok(build_packet(tail=ext(0x0104, 12) + ext(0x0204, 28), xmit=x1), xmit=x1, nf=2)
    ok(build_packet(tail=bytes(range(20)), xmit=x1), xmit=x1, mac=20)      # 鍵 ID 4 + MD5 16
    ok(build_packet(tail=bytes(range(24)), xmit=x1), xmit=x1, mac=24)      # 鍵 ID 4 + SHA-1 20
    ok(build_packet(tail=ext(0x0104, 28) + bytes(range(24)), xmit=x1), xmit=x1, nf=1, mac=24)
    # ちょうど 1,232 バイト（拡張フィールド 1 つで 1,184 バイト）
    ok(build_packet(tail=ext(0x0104, 1180), xmit=x1), xmit=x1, nf=1)
    # 長さ
    bad(b"", 1)
    bad(build_packet()[:47], 1)
    bad(build_packet()[:1], 1)
    bad(build_packet() + b"\0", 3)                          # 49 バイト
    bad(build_packet() + b"\0" * 2, 3)
    bad(build_packet() + b"\0" * 3, 3)
    bad(build_packet(tail=ext(0x0104, 1184)), 2)            # 1,236 バイト
    bad(build_packet(tail=b"\0" * 1185), 2)                 # 1,233 バイト
    bad(build_packet(tail=b"\0" * 4000), 2)
    # VN
    for vn in (0, 1, 2, 3, 5, 6, 7):
        bad(build_packet(vn=vn), 4)
    # mode（3・4 以外は対象外）
    for mode in (0, 1, 2, 5, 6, 7):
        bad(build_packet(mode=mode), 5)
    # stratum
    for st in (17, 18, 100, 255):
        bad(build_packet(mode=4, stratum=st), 6)
    ok(build_packet(mode=3, stratum=17), mode=3, stratum=17)  # クライアントの stratum は検査しない
    # 拡張フィールドの区切り
    bad(build_packet(tail=b"\0" * 4), 7)                    # 余り 4
    bad(build_packet(tail=b"\0" * 8), 7)
    bad(build_packet(tail=b"\0" * 12), 7)
    bad(build_packet(tail=struct.pack(">HH", 1, 12) + b"\0" * 8 + b"\0" * 4), 7)         # 長さ 12（16 未満）
    bad(build_packet(tail=struct.pack(">HH", 1, 18) + b"\0" * 24), 7)                   # 長さ 18（4 の倍数でない。全体は 4 の倍数）
    bad(build_packet(tail=struct.pack(">HH", 1, 40) + b"\0" * 12), 7)                   # 残りより長い
    bad(build_packet(tail=struct.pack(">HH", 1, 0) + b"\0" * 12), 7)                    # 長さ 0
    bad(build_packet(tail=ext(0x0104, 28) + b"\0" * 8), 7)                              # 後ろに 8 バイトの余り（20・24 バイトなら MAC と区別できない）
    bad(build_packet(tail=ext(0x0104, 28) + b"\0" * 4), 7)
    return out


def rows_time():
    rows = []
    P26 = 1_795_000_000   # 2026-11 ごろ
    cases = [
        (OFF, 0, P26), (OFF + 1, 0, P26), (3155673600, 0, P26),          # 1970-01-01, 1970-01-01 00:00:01, 2000-01-01
        (4294967295, 0, P26), (0, 0, P26), (1, 0, P26),                 # 2036 の折り返し
        (0, 0, 1_000_000_000), (0, 0, 0), (4294967295, 0, 0),
        (OFF + 2085978495 - 0, 0, P26),                                  # era 1 の途中
        (3_700_000_000, 0x80000000, P26), (3_700_000_000, 1, P26), (3_700_000_000, 0xFFFFFFFF, P26),
        (3_700_000_000, 0x7FFFFFFF, P26), (3_700_000_000, 0x00000001, P26),
        (2_000_000_000, 0, 0),                                          # 1970 年より前
        (OFF - 1, 0, 0),                                                # 1969-12-31 23:59:59
        (OFF - 1, 0xFFFFFFFF, P26),
        (OFF - 1, 0xFFFFFFFF, 0),
        (1000, 0, 100),
        (0, 0, 4102444799), (0, 0, 4102444800), (0, 0, -1),               # 2100 年の境界・pivot の範囲外
        (3_000_000_000, 0, 2 ** 31 - 1 + 0), (3_000_000_000, 0, 4102444799),
        (OFF + 4102444799, 0, 4102444799 - 0), (OFF + 4102444800 - ERA, 0, P26),  # 2100 年の直前・直後（era 1 の中）
        (3_900_000_000, 0, P26 + 2 ** 31 - 1), (3_900_000_000, 0, P26 - 2 ** 31),
    ]
    cases += [(2016466304, 0, 2_000_000_000), (2016466303, 0, 2_000_000_000), (2016466304, 1, 2_000_000_000), (2016466303, 0xFFFFFFFF, 2_000_000_000), (2016466303, 0x80000000, 2_000_000_000)]  # 2100-01-01 の直前・ちょうど
    for secs, frac, pivot in cases:
        if secs < 0 or secs >= ERA:
            continue
        code, ns = ntp_to_unix_ns(secs, frac, pivot)
        rows.append([secs, frac, pivot, code, ns])
    # pivot の前後 2^31 秒のちょうどの境界（前は含まず、後ろは含む）
    for pivot in (1_700_000_000, 2_000_000_000):
        for era in (0, 1):
            for d in (-2 ** 31 - 1, -2 ** 31, -2 ** 31 + 1, 2 ** 31 - 1, 2 ** 31, 2 ** 31 + 1):
                u = pivot + d
                secs = (u + OFF) % ERA
                code, ns = ntp_to_unix_ns(secs, 0, pivot)
                rows.append([secs, 0, pivot, code, ns])
    rnd = random.Random(20261201)
    for _ in range(120):
        secs = rnd.randrange(ERA)
        frac = rnd.randrange(ERA)
        pivot = rnd.randrange(0, MAXU)
        code, ns = ntp_to_unix_ns(secs, frac, pivot)
        rows.append([secs, frac, pivot, code, ns])
    return rows


def rows_unix():
    rows = []
    rnd = random.Random(20261202)
    nss = [0, 1, 999_999_999, 10 ** 9, 2_085_978_495 * NS, 2_085_978_496 * NS, 2_085_978_496 * NS - 1, 2_085_978_496 * NS + 1,
           946_684_800 * NS, 946_684_800 * NS + 500_000_000, 1_795_000_000 * NS + 123_456_789,
           MAXNS - 1, MAXNS, MAXNS + 1, -1, -NS, 4_294_967_295 * NS, (4294967296 - OFF + 5) * NS]
    nss += [rnd.randrange(0, MAXNS) for _ in range(120)]
    for ns in nss:
        code, secs, frac = unix_ns_to_ntp(ns)
        rows.append([ns, code, secs, frac])
    return rows


def sample(t1, t2, t3, t4, rd, rdisp, prec, maxd):
    """返り値: (code, offset, delay, bound)。決定 2・4。"""
    lim = MAXNS
    if not all(0 <= t <= lim for t in (t1, t2, t3, t4)):
        return (1, 0, 0, 0)
    q = 10 ** 15
    if not (0 <= rd <= q and 0 <= rdisp <= q and 1 <= prec <= q):
        return (1, 0, 0, 0)
    if t4 < t1 or t3 < t2:
        return (2, 0, 0, 0)
    delay = (t4 - t1) - (t3 - t2)
    if delay < 0:
        return (2, 0, 0, 0)
    if delay > maxd:
        return (3, 0, 0, 0)
    s = (t1 - t2) + (t4 - t3)
    off = s // 2 if s >= 0 else -((-s) // 2)
    bound = rdisp + (-(-(rd + delay) // 2)) + prec
    return (0, off, delay, bound)


def rows_sample():
    rows = []

    def add(t1, t2, t3, t4, rd=0, rdisp=0, prec=1, maxd=10 ** 10):
        c, off, d, b = sample(t1, t2, t3, t4, rd, rdisp, prec, maxd)
        rows.append([t1, t2, t3, t4, rd, rdisp, prec, maxd, c, off, d, b])

    def sim(local_off, d_up, d_down, proc, r0=1_795_000_000 * NS, rd=0, rdisp=0, prec=1, maxd=10 ** 10):
        """基準の時刻軸 r0 で、往路 d_up・復路 d_down・サーバーの処理 proc。ローカルは基準より local_off 進んでいる。"""
        t1 = r0 + local_off
        t2 = r0 + d_up
        t3 = t2 + proc
        t4 = r0 + d_up + proc + d_down + local_off
        add(t1, t2, t3, t4, rd, rdisp, prec, maxd)

    sim(0, 10_000_000, 10_000_000, 50_000)                                  # 同期済み
    sim(250_000_000, 10_000_000, 10_000_000, 50_000)                        # ローカルが 250 ms 進んでいる（符号は正）
    sim(-1_500_000_000, 10_000_000, 10_000_000, 50_000)                     # ローカルが 1.5 s 遅れている（符号は負）
    sim(1, 5, 5, 0, rd=0, rdisp=0, prec=1)
    sim(-1, 5, 5, 0)
    sim(0, 10_000_000, 90_000_000, 0)                                       # 非対称な経路: オフセットは (d_up − d_down)/2 だけ偏る
    sim(0, 90_000_000, 10_000_000, 0)
    sim(100_000_000, 20_000_000, 20_000_000, 1_000_000, rd=65536 * 15259, rdisp=7_629_395, prec=953_675)
    # 奇数の合計（0 に向かって切り捨て）
    add(1000, 1000 + 1, 1000 + 1, 1000 + 2)             # (T1−T2)+(T4−T3) = -1 + 1 = 0
    add(1000, 1000, 1000, 1003, maxd=10)                # 合計 3 → オフセット 1
    add(1003, 1000, 1000, 1000 + 0 - 0 + 3 - 0, maxd=10)  # 合計 3 + (3-0)... 往復遅延 0（T4=1003）
    add(1000, 1003, 1003, 1000 + 3 + 0)                 # 合計 -3 + (T4−T3 = 0) → -3 → -1
    add(5, 8, 8, 6)                                     # T4 < T3 でも T4 ≥ T1 なら有効（負の復路ではなく、遅延 = 1 − 0 = 1）
    # 往復遅延の境界
    add(1_000, 1_100, 1_200, 1_400, maxd=300)           # 遅延 300（ちょうど上限）
    add(1_000, 1_100, 1_200, 1_401, maxd=300)           # 301 > 上限
    add(1_000, 1_100, 1_200, 1_400, maxd=299)
    add(1_000, 1_000, 1_000, 1_000, maxd=0)             # 遅延 0 がちょうど上限
    # 負の遅延
    add(1000, 500, 600, 999)                            # T4 < T1
    add(1000, 600, 500, 2000)                           # T3 < T2
    add(1000, 100, 900, 1500)                           # 遅延 = 500 − 800 < 0
    # 範囲外
    add(-1, 5, 5, 5)
    add(5, -1, 5, 5)
    add(5, 5, MAXNS + 1, MAXNS + 1)
    add(MAXNS, MAXNS, MAXNS, MAXNS)                     # ちょうど上限は有効
    add(0, 0, 0, 0, prec=0)                             # 精度 0 は不正
    add(0, 0, 0, 0, rd=-1)
    add(0, 0, 0, 0, rdisp=10 ** 15 + 1)
    add(0, 0, 0, 0, rd=10 ** 15, rdisp=10 ** 15, prec=10 ** 15)
    # 算術上限: 上限どうしの差・和がオーバーフローしない
    add(0, MAXNS, MAXNS, 0)
    add(MAXNS, 0, 0, MAXNS)
    add(0, 0, 0, MAXNS, maxd=MAXNS)
    add(0, MAXNS, MAXNS, MAXNS, maxd=MAXNS)
    rnd = random.Random(20261203)
    for _ in range(150):
        r0 = rnd.randrange(10 ** 18, 4 * 10 ** 18)
        lo = rnd.randrange(-3 * 10 ** 9, 3 * 10 ** 9)
        du, dd, pr = rnd.randrange(0, 10 ** 9), rnd.randrange(0, 10 ** 9), rnd.randrange(0, 10 ** 7)
        sim(lo, du, dd, pr, r0=r0, rd=rnd.randrange(0, 2 * 10 ** 9), rdisp=rnd.randrange(0, 2 * 10 ** 9), prec=rnd.randrange(1, 10 ** 6), maxd=rnd.choice([10 ** 9, 2 * 10 ** 9, 10 ** 10]))
    return rows


def ceil_div(a, b):
    return -(-a // b)


def rows_short():
    rows = []
    for v in (0, 1, 2, 3, 65535, 65536, 65537, 0x00010000 * 3, 0x00008000, 0x7FFFFFFF, 0x80000000, 4294967294, 4294967295, 4294967296, -1):
        if 0 <= v <= 4294967295:
            rows.append([v, 0, ceil_div(v * NS, 65536)])
        else:
            rows.append([v, 1, 0])
    return rows


def rows_prec():
    rows = []
    for p in list(range(-70, 4)):
        if -64 <= p <= 0:
            rows.append([p, 0, max(1, ceil_div(NS, 2 ** (-p)))])
        else:
            rows.append([p, 1, 0])
    return rows


def rows_age():
    rows = []

    def add(bound, el, ppb):
        if not (0 <= bound <= 10 ** 15):
            rows.append([bound, el, ppb, 1, 0])
        elif not (0 <= el <= 86400 * NS and 0 <= ppb <= 10 ** 6):
            rows.append([bound, el, ppb, 4, 0])
        else:
            rows.append([bound, el, ppb, 0, bound + ceil_div(el * ppb, NS)])

    for args in [(0, 0, 0), (0, 0, 500_000), (10_000_000, 900 * NS, 100_000), (0, 900 * NS, 500_000), (0, 1, 1), (0, 1, 0), (0, NS, 1), (0, NS + 1, 1),
                 (5, 999_999_999, 1), (0, 86400 * NS, 10 ** 6), (0, 86400 * NS + 1, 10 ** 6), (0, 1000, 10 ** 6 + 1), (-1, 0, 0), (10 ** 15, 0, 0),
                 (10 ** 15 + 1, 0, 0), (0, -1, 0), (0, 5, -1), (0, 500 * NS, 10 ** 6), (0, 500 * NS + 1, 10 ** 6), (123, 456_789_012, 777)]:
        add(*args)
    rnd = random.Random(20261204)
    for _ in range(60):
        add(rnd.randrange(0, 10 ** 12), rnd.randrange(0, 86400 * NS), rnd.randrange(0, 10 ** 6 + 1))
    return rows


def leap_day(u):
    d = datetime.datetime.fromtimestamp(u, datetime.timezone.utc)
    return (d.month == 6 and d.day == 30) or (d.month == 12 and d.day == 31)


def ts(y, m, d, h=0, mi=0, s=0):
    return int(datetime.datetime(y, m, d, h, mi, s, tzinfo=datetime.timezone.utc).timestamp())


def rows_leap():
    days = [ts(2016, 12, 31, 12), ts(2016, 12, 31, 23, 59, 59), ts(2017, 1, 1), ts(2015, 6, 30), ts(2015, 6, 30, 23, 59, 59), ts(2015, 7, 1),
            ts(2015, 6, 29, 23, 59, 59), ts(2012, 6, 30), ts(2016, 2, 29), ts(2000, 2, 29), ts(1970, 1, 1), ts(1972, 6, 30), ts(1972, 12, 31),
            ts(2099, 12, 31, 23, 59, 59), ts(2099, 6, 30), ts(2099, 12, 30), ts(2024, 5, 31), ts(2024, 11, 30), ts(2023, 12, 31), ts(2026, 12, 1), ts(2100, 1, 1) - 1]
    day_rows = [[u, 1 if leap_day(u) else 0] for u in days]
    rnd = random.Random(20261205)
    day_rows += [[u, 1 if leap_day(u) else 0] for u in (rnd.randrange(0, MAXU) for _ in range(300))]
    notice = []
    for u in (ts(2016, 12, 31, 12), ts(2015, 6, 30, 1), ts(2017, 1, 1), ts(2026, 12, 1), ts(2016, 6, 30), ts(2099, 12, 31)):
        for li in (0, 1, 2, 3, 4, -1):
            v = 0
            if li == 0:
                v = 1
            elif li in (1, 2):
                v = 1 if leap_day(u) else 0
            notice.append([li, u, v])
    merge = []
    for u in (ts(2016, 12, 31, 12), ts(2026, 12, 1)):
        for lis in ([0], [0, 0], [1], [1, 1], [2, 2], [0, 1], [1, 2], [3], [3, 3], [3, 0], [3, 1], [], [4], [0, 4], [-1], [0, 0, 1], [1, 3, 1]):
            valid = [x for x in lis if x != 3]
            if any(x < 0 or x > 3 for x in lis):
                e = 10
            elif not valid:
                e = 11
            elif len(set(valid)) > 1:
                e = 10
            else:
                x = valid[0]
                ok_day = (x == 0) or leap_day(u)
                e = x if ok_day else 10
            merge.append([u, e] + lis)
    minute = []
    for u in (ts(2016, 12, 31, 23, 59, 30), ts(2015, 6, 30, 12), ts(2015, 6, 29, 12), ts(2016, 12, 31), ts(2017, 1, 1)):
        for li in (0, 1, 2, 3):
            valid = li == 0 or (li in (1, 2) and leap_day(u))
            n = 60
            if valid and li == 1:
                n = 61
            if valid and li == 2:
                n = 59
            minute.append([li, u, n])
    return day_rows, notice, merge, minute


# ---- 同期状態（決定 1）と供給（決定 5）の、別の実装 ----
HOLD = 900 * NS
MAXERR = 500_000_000


class Clk:
    def __init__(self):
        self.reset()

    def reset(self):
        self.st, self.am, self.au, self.b, self.osc, self.last = 0, 0, 0, 0, None, 0

    def bound(self, mono):
        el = mono - self.am
        if el < 0 or self.osc is None:
            return None
        if not (0 <= el <= 86400 * NS and 0 <= self.osc <= 10 ** 6) or not (0 <= self.b <= 10 ** 15):
            return None
        return self.b + ceil_div(el * self.osc, NS)

    def tick(self, mono):
        if self.st == 0:
            return
        el = mono - self.am
        if el < 0 or mono < self.last:
            self.reset()
            return
        if self.st == 2:
            if el > HOLD:
                self.reset()
                return
            b = self.bound(mono)
            if b is None or b > MAXERR:
                self.reset()
                return
        self.last = mono

    def event(self, kind, mono, utc, bound, osc):
        self.tick(mono)
        if kind == 0:
            if utc < 0 or utc > MAXNS or bound < 0 or bound > 10 ** 15 or mono < 0:
                self.reset()
            else:
                self.st, self.am, self.au, self.b, self.osc, self.last = 1, mono, utc, bound, (None if osc < 0 else osc), mono
        elif kind == 1:
            if self.st == 1:
                if self.osc is None:
                    self.reset()
                else:
                    self.st = 2
        elif kind in (2, 3, 4):
            self.reset()
        # kind 5: tick だけ

    def supply(self, mono, rerr):
        """(code, lower, upper)。code 0 は供給できる。1 未同期・2 誤差上限の超過・3 品質が不明・4 範囲外。"""
        if rerr < 0 or rerr > NS:
            return (3, 0, 0)
        self.tick(mono)
        if self.st == 0:
            return (1, 0, 0)
        b = self.bound(mono)
        if b is None:
            return (3, 0, 0)
        b += rerr
        if b > MAXERR:
            return (2, 0, 0)
        est = self.au + (mono - self.am)
        lo, up = est - b, est + b
        if lo < 0 or up > MAXNS:
            return (4, 0, 0)
        return (0, lo, up)


def rows_state():
    rows = []   # [scenario, kind, mono, utc, bound, osc, expect_state, expect_bound]
    U = 1_795_000_000 * NS
    scen = []

    def S(*steps):
        scen.append(steps)

    # kind: 0 測定, 1 途絶え, 2 信頼の取り消し, 3 不連続, 4 再起動, 5 時間の経過だけ
    S((5, 0, 0, 0, -1), (1, 5 * NS, 0, 0, -1), (2, 6 * NS, 0, 0, -1), (3, 7 * NS, 0, 0, -1), (4, 8 * NS, 0, 0, -1))                # 未同期のまま
    S((0, 10 * NS, U, 10_000_000, 100_000), (5, 11 * NS, 0, 0, -1), (1, 20 * NS, 0, 0, -1), (5, 10 * NS + HOLD, 0, 0, -1),
      (5, 10 * NS + HOLD + 1, 0, 0, -1))                                                                                 # 15 分の境界
    S((0, 10 * NS, U, 0, 1_000_000), (1, 11 * NS, 0, 0, -1), (5, 10 * NS + 500 * NS, 0, 0, -1), (5, 10 * NS + 500 * NS + 1, 0, 0, -1))  # 500 ms の境界（増えた誤差上限）
    S((0, 10 * NS, U, 0, 1_000_000), (1, 11 * NS, 0, 0, -1), (5, 10 * NS + 500 * NS - 1, 0, 0, -1))
    S((0, 10 * NS, U, 100_000_000, 1_000_000), (1, 11 * NS, 0, 0, -1), (5, 10 * NS + 400 * NS, 0, 0, -1), (5, 10 * NS + 400 * NS + 1, 0, 0, -1))
    S((0, 10 * NS, U, 10_000_000, -1), (1, 11 * NS, 0, 0, -1), (5, 12 * NS, 0, 0, -1))                                   # 発振器の誤差が不明: 途絶えで即時に未同期
    S((0, 10 * NS, U, 10_000_000, 50_000), (2, 11 * NS, 0, 0, -1), (5, 12 * NS, 0, 0, -1))                              # 信頼の取り消し
    S((0, 10 * NS, U, 10_000_000, 50_000), (3, 11 * NS, 0, 0, -1))                                                       # 不連続
    S((0, 10 * NS, U, 10_000_000, 50_000), (4, 11 * NS, 0, 0, -1), (0, 12 * NS, U, 1, 1), (4, 13 * NS, 0, 0, -1))        # 再起動
    S((0, 100 * NS, U, 10_000_000, 50_000), (5, 99 * NS, 0, 0, -1), (0, 100 * NS, U, 10_000_000, 50_000), (1, 101 * NS, 0, 0, -1), (5, 50 * NS, 0, 0, -1))  # 単調時計の後退
    S((0, 10 * NS, U, 10_000_000, 50_000), (1, 11 * NS, 0, 0, -1), (0, 12 * NS, U, 20_000_000, 50_000), (1, 13 * NS, 0, 0, -1), (1, 14 * NS, 0, 0, -1),
      (0, 15 * NS, U, 20_000_000, 50_000))                                                                               # ホールドオーバーからの回復・途絶えの重複
    S((0, 10 * NS, MAXNS + 1, 0, 1), (0, 11 * NS, U, 10 ** 15 + 1, 1), (0, 12 * NS, U, 10 ** 15, 1), (0, 13 * NS, MAXNS, 0, 1), (0, 14 * NS, -1, 0, 1))  # 範囲外の測定
    S((0, 10 * NS, U, 10_000_000, 50_000), (0, 9 * NS, U, 10_000_000, 50_000))                                           # 単調時計が戻ったあとの測定
    S((0, 100 * NS, U, 10_000_000, 50_000), (5, 200 * NS, 0, 0, -1), (5, 150 * NS, 0, 0, -1))                          # 起点より後ろにとどまる後退（同期）
    S((0, 100 * NS, U, 10_000_000, 50_000), (1, 101 * NS, 0, 0, -1), (5, 200 * NS, 0, 0, -1), (5, 150 * NS, 0, 0, -1))  # 同（ホールドオーバー）
    S((0, 100 * NS, U, 10_000_000, 50_000), (5, 100 * NS, 0, 0, -1), (5, 100 * NS, 0, 0, -1), (5, 100 * NS + 1, 0, 0, -1), (5, 100 * NS, 0, 0, -1))  # 同じ値は後退ではない・1 ナノ秒の後退は後退
    S((0, 100 * NS, U, 10_000_000, 50_000), (5, 300 * NS, 0, 0, -1), (0, 200 * NS, U, 10_000_000, 50_000))              # 後退のあとの測定は、新しい起点
    for i, steps in enumerate(scen):
        c = Clk()
        for kind, mono, utc, bound, osc in steps:
            # 測定の引数は (kind, mono, utc, bound, osc)。ほかは utc などを使わない
            if kind == 0:
                pass
            c.event(kind, mono, utc, bound, osc)
            rows.append([i, kind, mono, utc, bound, osc, c.st, -1 if c.bound(mono) is None else c.bound(mono)])
    return rows


def rows_supply():
    rows = []   # [mono0, utc, bound, osc, lost, now, rerr, mid, code, lower, upper]
    U = 1_795_000_000 * NS

    def add(mono0, utc, bound, osc, lost, now, rerr=0, mid=-1):
        c = Clk()
        c.event(0, mono0, utc, bound, osc)
        if lost:
            c.event(1, mono0 + 1, 0, 0, -1)
        if mid >= 0:
            c.event(5, mid, 0, 0, -1)
        code, lo, up = c.supply(now, rerr)
        rows.append([mono0, utc, bound, osc, 1 if lost else 0, now, rerr, mid, code, lo, up])

    add(1000 * NS, U, 100_000_000, 50_000, False, 1000 * NS)
    add(1000 * NS, U, 100_000_000, 50_000, False, 1002 * NS)
    add(1000 * NS, U, 500_000_000, 0, False, 1000 * NS)                    # ちょうど 500 ms
    add(1000 * NS, U, 500_000_001, 0, False, 1000 * NS)
    add(1000 * NS, U, 499_999_999, 0, False, 1000 * NS, rerr=1)
    add(1000 * NS, U, 499_999_999, 0, False, 1000 * NS, rerr=2)
    add(1000 * NS, U, 100_000_000, -1, False, 1000 * NS)                   # 発振器の誤差が不明: 品質が不明
    add(1000 * NS, U, 100_000_000, 50_000, True, 1000 * NS + 5 * NS)       # ホールドオーバー
    add(1000 * NS, U, 100_000_000, 50_000, True, 1000 * NS + HOLD)
    add(1000 * NS, U, 100_000_000, 50_000, True, 1000 * NS + HOLD + 1)
    add(1000 * NS, U, 0, 1_000_000, True, 1000 * NS + 500 * NS)
    add(1000 * NS, U, 0, 1_000_000, True, 1000 * NS + 500 * NS + 1)
    add(1000 * NS, U, 100_000_000, 50_000, False, 999 * NS)                # 単調時計の後退
    add(1000 * NS, U, 100_000_000, 50_000, False, 1100 * NS, mid=1200 * NS)  # 起点より後ろにとどまる後退（供給の直前に、より大きい値を観測している）
    add(1000 * NS, U, 100_000_000, 50_000, True, 1100 * NS, mid=1200 * NS)
    add(1000 * NS, U, 100_000_000, 50_000, False, 1100 * NS, mid=1050 * NS)  # 後退していない
    add(1000 * NS, U, 100_000_000, 50_000, False, 1100 * NS, mid=1100 * NS)  # 同じ値
    add(1000 * NS, U, 100_000_000, 50_000, False, 1000 * NS, rerr=-1)
    add(1000 * NS, U, 100_000_000, 50_000, False, 1000 * NS, rerr=NS)
    add(1000 * NS, U, 100_000_000, 50_000, False, 1000 * NS, rerr=NS + 1)
    add(1000 * NS, 100_000_000, 100_000_000, 0, False, 1000 * NS)          # 下端が 0 ちょうど
    add(1000 * NS, 99_999_999, 100_000_000, 0, False, 1000 * NS)           # 下端が負
    add(1000 * NS, MAXNS - 100_000_000, 100_000_000, 0, False, 1000 * NS)  # 上端が上限ちょうど
    add(1000 * NS, MAXNS - 99_999_999, 100_000_000, 0, False, 1000 * NS)   # 上端が上限超
    add(1000 * NS, U + 400_000_000, 0, 0, False, 1000 * NS)                # 秒への外向きの丸め（下端 .4 → 切り下げ、上端 .4 → 切り上げ）
    add(1000 * NS, U + 999_999_999, 1, 0, False, 1000 * NS)
    add(1000 * NS, U, 1, 0, False, 1000 * NS)
    rnd = random.Random(20261206)
    for _ in range(80):
        m0 = rnd.randrange(0, 10 ** 12)
        add(m0, rnd.randrange(10 ** 18, 4 * 10 ** 18), rnd.randrange(0, 600_000_000), rnd.choice([-1, 0, 100_000, 500_000, 1_000_000]), rnd.random() < 0.4,
            m0 + rnd.randrange(0, 1000 * NS), rnd.choice([0, 0, 1_000, 1_000_000]))
    return rows


def rows_interval():
    rows = []   # [lower, upper, iat, exp, token_ok, nb, na, cert_ok]

    def add(lo, up, iat, exp, nb, na):
        ls, us = lo // NS, ceil_div(up, NS)
        rows.append([lo, up, iat, exp, 1 if (iat <= ls and us < exp) else 0, nb, na, 1 if (nb <= ls and us <= na) else 0])

    base = 1_800_000_000
    lo, up = base * NS + 400_000_000, (base + 1) * NS + 600_000_000      # 下端の秒 = base、上端の秒 = base + 2
    for iat in (base - 1, base, base + 1):
        for exp in (base + 1, base + 2, base + 3):
            add(lo, up, iat, exp, iat, exp)
    add(base * NS, base * NS, base, base + 1, base, base)                # 幅 0 で秒の境界ちょうど
    add(base * NS, base * NS, base, base, base, base)
    add(base * NS + 1, base * NS + 1, base, base + 1, base, base + 1)
    add(base * NS - 1, base * NS - 1, base, base + 1, base, base + 1)
    add(0, 0, 0, 1, 0, 0)
    return rows


def emit_rows(name, doc, rows):
    lines = ["// " + doc, "pub fn %s() -> List<String>" % name, '  intent "%s"' % doc, "  requires none", "  ensures none", "  effects none", "{", "  let mut out = List.new();"]
    for r in rows:
        lines.append('  out.push("%s");' % (",".join(str(x) for x in r),))
    lines += ["  return out;", "}", ""]
    return "\n".join(lines)


def emit_packets(rows):
    lines = ["// NTP パケットの固定ベクタ（16 進）。packet_expect() の同じ位置に期待値がある。",
             "pub fn packet_hex() -> List<String>", '  intent "NTP パケットの固定ベクタ（16 進）"', "  requires none", "  ensures none", "  effects none", "{", "  let mut out = List.new();"]
    for h, _ in rows:
        lines.append('  out.push("%s");' % h)
    lines += ["  return out;", "}", ""]
    lines.append(emit_rows("packet_expect", "NTP パケットの期待値（code・li・vn・mode・stratum・poll・precision・root_delay・root_dispersion・xmit の秒と小数部・拡張フィールドの数・MAC の長さ）", [r for _, r in rows]))
    return "\n".join(lines)


def build():
    parts = ["// 固定ベクタ（tools/gen_vectors.py が生成する。手で編集しない）。Sigil の実装とは独立に、Python で期待値を計算している。",
             "// 各行はコンマ区切りの整数（dns.support 相当の ints で読む）。",
             "", "module hourtest.vectors", "  targets server", "  trust none", ""]
    parts.append(emit_packets(rows_packet()))
    parts.append(emit_rows("time_rows", "NTP タイムスタンプ → Unix ナノ秒（secs・frac・pivot・code・ns）", rows_time()))
    parts.append(emit_rows("unix_rows", "Unix ナノ秒 → NTP タイムスタンプ（ns・code・secs・frac）", rows_unix()))
    parts.append(emit_rows("sample_rows", "標本（t1・t2・t3・t4・root_delay・root_dispersion・precision・最大遅延・code・offset・delay・bound）", rows_sample()))
    parts.append(emit_rows("short_rows", "短い形式 → ナノ秒（v・code・ns）", rows_short()))
    parts.append(emit_rows("precision_rows", "精度の指数 → ナノ秒（p・code・ns）", rows_prec()))
    parts.append(emit_rows("age_rows", "誤差上限の増加（bound・elapsed・ppb・code・結果）", rows_age()))
    day, notice, merge, minute = rows_leap()
    parts.append(emit_rows("leap_day_rows", "うるう秒が入りうる日か（unix 秒・0 か 1）", day))
    parts.append(emit_rows("leap_notice_rows", "LI の通知の有効性（li・unix 秒・0 か 1）", notice))
    parts.append(emit_rows("leap_merge_rows", "複数の時刻源の通知（unix 秒・期待・li…。期待は 0〜2 が一致、10 が矛盾、11 が時刻源なし）", merge))
    parts.append(emit_rows("leap_minute_rows", "当日の最後の分の長さ（li・unix 秒・秒数）", minute))
    parts.append(emit_rows("state_rows", "同期状態の遷移（シナリオ・種類・単調時計・UTC・誤差上限・発振器・期待の状態・期待の誤差上限）", rows_state()))
    parts.append(emit_rows("supply_rows", "供給の判定（測定の単調時計・UTC・誤差上限・発振器・途絶え・現在の単調時計・読み取り誤差・code・下端・上端）", rows_supply()))
    parts.append(emit_rows("interval_rows", "区間と期限の比較（下端・上端・iat・exp・トークン・notBefore・notAfter・証明書）", rows_interval()))
    return "\n".join(parts)


def main():
    text = build()
    if len(sys.argv) > 1 and sys.argv[1] == "--check":
        cur = open("sigil/hourtest/vectors.sigil", encoding="utf-8").read()
        if cur != text:
            sys.exit("vectors.sigil が tools/gen_vectors.py の出力と違う")
        print("ok: vectors.sigil は生成物と一致")
        return
    out = sys.argv[1] if len(sys.argv) > 1 else "sigil/hourtest/vectors.sigil"
    open(out, "w", encoding="utf-8").write(text)


main()
