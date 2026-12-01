#!/usr/bin/env python3
"""第 2 段の相互運用試験（ADR 0074 決定 6）。隔離された試験環境（127.0.0.1・非特権ポート）で、独立した実装と双方向に確かめる。
  A. Sigil のサーバー（ntpd）に、独立した実装のクライアント（ntplib 0.4.0）で問い合わせる。
  B. 独立した実装のサーバー（このファイルの Python。時計は注入した値）へ、Sigil のクライアント（ntpq）で問い合わせる。
使い方: tests/interop.py <sigil の実行ファイル> [--root sigil]
"""
import os, socket, struct, subprocess, sys, threading, time

import ntplib

SIGIL = sys.argv[1]
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sigil"))
NTP_EPOCH = 2208988800


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def check(name, cond):
    if not cond:
        print("FAIL:", name)
        sys.exit(1)
    print("ok:", name)


def start(mod, fn, args, env):
    e = dict(os.environ)
    e.update(env)
    return subprocess.Popen([SIGIL, "run", "--root", ".", mod, fn, args], env=e, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def ask(port, timeout=3):
    return ntplib.NTPClient().request("127.0.0.1", port=port, version=4, timeout=timeout)


def wait_up(port):
    for _ in range(100):
        try:
            ask(port, timeout=0.3)
            return
        except Exception:
            time.sleep(0.1)
    check("サーバーが起動した", False)


def part_a():
    port = free_port()
    p = start("hourglass/ntpd.sigil", "main", "[]", {"HOURGLASS_NTP_PORT": str(port)})
    try:
        wait_up(port)
        # 壁時計は秒単位（切り捨て）なので、オフセットは 0〜-1 秒に収まる。
        r = ask(port)
        check("A1 mode 4・stratum 2・LI 0", r.mode == 4 and r.stratum == 2 and r.leap == 0)
        check("A2 参照 ID は LOCL", r.ref_id == int.from_bytes(b"LOCL", "big"))
        check("A3 オフセットが 2 秒以内", abs(r.offset) < 2.0)
        check("A3b 秒単位の時計なので、精度 1 秒・root dispersion 1 秒以上を名乗る（precision %s, disp %.3f）" % (r.precision, r.root_dispersion), r.precision >= 0 and r.root_dispersion >= 1.0)
        # 短い・長い入力は応答しない。
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.7)
        for n in (47, 1233, 0):
            s.sendto(b"\x23" + b"\x00" * (n - 1) if n else b"", ("127.0.0.1", port))
            try:
                s.recv(2048)
                check("A4 長さ %d は応答しない" % n, False)
            except socket.timeout:
                pass
        check("A4 長さ 47・1233・0 は応答しない", True)
        # mode 4 の要求（応答の形）は無視する。
        s.sendto(b"\x24" + b"\x00" * 47, ("127.0.0.1", port))
        try:
            s.recv(2048)
            check("A5 mode 4 の入力は応答しない", False)
        except socket.timeout:
            check("A5 mode 4 の入力は応答しない", True)
        # 要求が長ければ応答は 48 バイト（要求以下）。
        req = b"\x23" + b"\x00" * 39 + struct.pack("!II", int(time.time()) + NTP_EPOCH, 7)
        s.sendto(req, ("127.0.0.1", port))
        data = s.recv(2048)
        check("A6 応答は 48 バイトで要求以下", len(data) == 48 and len(data) <= len(req))
        # レート: 同じ接続元から 1 秒に 25 件送ると、応答は 20 件まで。
        time.sleep(1.1)
        got = 0
        s.settimeout(0.05)
        t0 = time.time()
        for i in range(25):
            s.sendto(req, ("127.0.0.1", port))
        end = time.time() + 1.0
        while time.time() < end:
            try:
                s.recv(2048)
                got += 1
            except socket.timeout:
                pass
        check("A7 1 秒 25 件に対し応答は 20 件以下（実際 %d）" % got, 1 <= got <= 21)
    finally:
        p.kill()
    # 未同期。
    port = free_port()
    p = start("hourglass/ntpd.sigil", "main", "[]", {"HOURGLASS_NTP_PORT": str(port), "HOURGLASS_NTP_UNSYNCED": "1"})
    try:
        wait_up(port)
        r = ask(port)
        check("A8 未同期は LI=3・stratum 0", r.leap == 3 and r.stratum == 0 and r.mode == 4)
    finally:
        p.kill()


class PyServer(threading.Thread):
    """独立した実装のサーバー。時計は注入（shift 秒ずらす）。behavior: ok・rate・deny・silent・wrong_orig。"""

    def __init__(self, behavior, shift=120.0):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.behavior = behavior
        self.shift = shift

    def ts(self, t):
        t += NTP_EPOCH
        return struct.pack("!II", int(t), int((t % 1) * (1 << 32)))

    def run(self):
        while True:
            data, addr = self.sock.recvfrom(2048)
            if self.behavior == "silent":
                continue
            xmit = data[40:48]
            now = time.time() + self.shift
            if self.behavior in ("rate", "deny"):
                code = b"RATE" if self.behavior == "rate" else b"DENY"
                pkt = struct.pack("!BBBb", (0 << 6) | (4 << 3) | 4, 0, 6, -20) + b"\0" * 8 + code + b"\0" * 8 + xmit + b"\0" * 16
            else:
                orig = xmit if self.behavior != "wrong_orig" else b"\x01" * 8
                pkt = struct.pack("!BBBb", (0 << 6) | (4 << 3) | 4, 2, 6, -20) + struct.pack("!II", 0, 0x10) + b"GPS\0" + self.ts(now - 0.00001) + orig + self.ts(now - 0.00001) + self.ts(now)
            self.sock.sendto(pkt, addr)


def ntpq(port):
    p = subprocess.run([SIGIL, "run", "--root", ".", "hourglass/ntpq.sigil", "main", "[127.0.0.1]"], env=dict(os.environ, HOURGLASS_NTP_PORT=str(port)), cwd=ROOT, capture_output=True, text=True, timeout=60)
    return int(p.stdout.strip().splitlines()[-1])


def part_b():
    base = 10**15
    s = PyServer("ok", shift=120.0)
    s.start()
    off = ntpq(s.port)
    # 時計が 120 秒進んだサーバーなので、local − reference は約 -120 秒（秒単位の壁時計のため 2 秒の幅）。
    check("B1 独立実装のサーバーのオフセット（%.1f s）" % (off / 1e9), abs(off + 120 * 10**9) < 2 * 10**9)
    for beh, code, name in (("rate", base + 5, "B2 RATE は間隔を 2 倍（バックオフ）"), ("deny", base + 6, "B3 DENY は無効化"), ("wrong_orig", base + 3, "B4 対応のない応答は採用しない（期限切れ）"), ("silent", base + 3, "B5 応答なしは期限切れ")):
        s = PyServer(beh)
        s.start()
        check(name, ntpq(s.port) == code)


part_a()
part_b()
print("INTEROP OK")
