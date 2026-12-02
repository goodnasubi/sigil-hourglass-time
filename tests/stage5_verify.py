#!/usr/bin/env python3
"""第 5 段（公開前の検証: ADR 0074 決定 6、Issue #9）の結合・負荷・鍵更新検証。

検証項目:
  1. P2-3 残り: NTS-KE 遅い接続（Slowloris）の 2 秒タイムアウト切断と直後の正常接続回復
  2. P2-3 残り: NTS-KE 接続元レート制限超過による即時切断と 1 秒窓経過後の回復
  3. P2-3 残り: NTS-KE 既定上限（20 req/s）の連続負荷とレイテンシ実測
  4. P2-8: /dev/fd/N（FD 渡し）による秘密鍵・cookie 鍵の読み込みでの NTS-KE + NTS 稼働
  5. P2-8 + 鍵更新・回復手順: 定期再読み込みによる 2 世代保持、旧々世代の NTSN KoD、NTS-KE 再実行による回復

使い方: python3 tests/stage5_verify.py <sigil の実行ファイル> [--json-out <パス>]
"""
import datetime
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESSIV
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from OpenSSL import SSL

SIGIL = os.path.abspath(sys.argv[1])
JSON_OUT = None
if len(sys.argv) >= 4 and sys.argv[2] == "--json-out":
    JSON_OUT = sys.argv[3]

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SIGIL_ROOT = os.path.join(ROOT, "sigil")
KEY1 = bytes(range(0x10, 0x30))
KEY2 = bytes(range(0x30, 0x50))
KEY3 = bytes(range(0x50, 0x70))


def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp(port, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"TCP port {port} did not open")


def gen_pki():
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Hourglass Stage5 CA")])
    now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    end = now + datetime.timedelta(days=30)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(1001)
        .not_valid_before(now).not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ntske.stage5.test")])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name).issuer_name(ca_name)
        .public_key(srv_key.public_key()).serial_number(2001)
        .not_valid_before(now).not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("ntske.stage5.test")]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return {
        "ca_pem": ca_cert.public_bytes(serialization.Encoding.PEM),
        "srv_der": srv_cert.public_bytes(serialization.Encoding.DER),
        "srv_key_raw": srv_key.private_numbers().private_value.to_bytes(32, "big"),
    }


def ssl_call(raw, fn, deadline):
    import select
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("TLS operation timed out")
        try:
            return fn()
        except SSL.WantReadError:
            r, _, _ = select.select([raw], [], [], rem)
            if not r:
                raise TimeoutError("TLS read timed out")
        except SSL.WantWriteError:
            _, w, _ = select.select([], [raw], [], rem)
            if not w:
                raise TimeoutError("TLS write timed out")


def ntske_client_exchange(port, ca_pem_path, timeout=5.0):
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_alpn_protos([b"ntske/1"])
    ctx.load_verify_locations(cafile=ca_pem_path)
    ctx.set_verify(SSL.VERIFY_PEER, lambda c, cert, errnum, depth, ok: ok)
    deadline = time.monotonic() + timeout
    raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    raw.setblocking(False)
    conn = SSL.Connection(ctx, raw)
    conn.set_tlsext_host_name(b"ntske.stage5.test")
    conn.set_connect_state()
    try:
        ssl_call(raw, conn.do_handshake, deadline)
        assert conn.get_alpn_proto_negotiated() == b"ntske/1"
        req = (
            struct.pack("!HHH", 0x8001, 2, 0)
            + struct.pack("!HHH", 0x8004, 2, 15)
            + struct.pack("!HH", 0x8000, 0)
        )
        ssl_call(raw, lambda: conn.sendall(req), deadline)
        resp = b""
        while True:
            try:
                chunk = ssl_call(raw, lambda: conn.recv(4096), deadline)
                if not chunk:
                    break
                resp += chunk
                # End of Message (type 0) が見えたら終了
                p = 0
                got_eom = False
                while p + 4 <= len(resp):
                    rt, rl = struct.unpack("!HH", resp[p:p + 4])
                    if p + 4 + rl > len(resp):
                        break
                    if (rt & 0x7FFF) == 0:
                        got_eom = True
                        break
                    p += 4 + rl
                if got_eom:
                    break
            except SSL.ZeroReturnError:
                break
            except SSL.SysCallError:
                break
        c2s = conn.export_keying_material(b"EXPORTER-network-time-security", 32, b"\x00\x00\x00\x0f\x00")
        s2c = conn.export_keying_material(b"EXPORTER-network-time-security", 32, b"\x00\x00\x00\x0f\x01")
    finally:
        try:
            conn.close()
        except Exception:
            pass
        try:
            raw.close()
        except Exception:
            pass
    pos = 0
    cookies = []
    ntp_port = None
    while pos + 4 <= len(resp):
        rt, rl = struct.unpack("!HH", resp[pos:pos + 4])
        body = resp[pos + 4:pos + 4 + rl]
        pos += 4 + rl
        t = rt & 0x7FFF
        if t == 5:
            cookies.append(body)
        elif t == 7 and rl == 2:
            ntp_port = struct.unpack("!H", body)[0]
        elif t == 0:
            break
    assert len(cookies) >= 1, f"no cookies in NTS-KE response ({len(resp)} bytes)"
    return c2s, s2c, cookies, ntp_port


def pad4(b):
    r = len(b) % 4
    return b if r == 0 else b + b"\x00" * (4 - r)


def ef(ftype, body):
    body = pad4(body)
    return struct.pack("!HH", ftype, 4 + len(body)) + body


def build_nts_ntp_req(c2s, cookie, uid):
    hdr = bytearray(48)
    hdr[0] = (0 << 6) | (4 << 3) | 3
    hdr[40:48] = struct.pack("!II", 3989000000, 0x12345678)
    aad = bytes(hdr) + ef(0x0104, uid) + ef(0x0204, cookie)
    nonce = os.urandom(16)
    ct = AESSIV(c2s).encrypt(b"", [aad, nonce])
    auth_body = struct.pack("!HH", len(nonce), len(ct)) + pad4(nonce) + pad4(ct)
    return aad + ef(0x0404, auth_body)


def nts_ntp_ask(port, c2s, s2c, cookie):
    uid = os.urandom(32)
    req = build_nts_ntp_req(c2s, cookie, uid)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        u.settimeout(3.0)
        u.sendto(req, ("127.0.0.1", port))
        resp, _ = u.recvfrom(2048)
    assert len(resp) <= len(req), f"amplification: {len(resp)} > {len(req)}"
    stratum = resp[1]
    refid = resp[12:16]
    if stratum == 0 and refid == b"NTSN":
        return ("NTSN", resp)
    # 認証済み応答を検証
    pos = 48
    auth_pos = None
    got_uid = None
    while pos + 4 <= len(resp):
        ft, fl = struct.unpack("!HH", resp[pos:pos + 4])
        if ft == 0x0104:
            got_uid = resp[pos + 4:pos + fl]
        elif ft == 0x0404:
            auth_pos = pos
            break
        pos += fl
    assert got_uid == uid, "uid mismatch"
    assert auth_pos is not None, "missing authenticator"
    body = resp[auth_pos + 4:auth_pos + fl]
    nlen, clen = struct.unpack("!HH", body[:4])
    nonce = body[4:4 + nlen]
    npad = (nlen + 3) & ~3
    ct = body[4 + npad:4 + npad + clen]
    pt = AESSIV(s2c).decrypt(ct, [resp[:auth_pos], nonce])
    # 新しい cookie が含まれていれば回収
    new_cookies = []
    p2 = 0
    while p2 + 4 <= len(pt):
        ft2, fl2 = struct.unpack("!HH", pt[p2:p2 + 4])
        if ft2 == 0x0204:
            new_cookies.append(pt[p2 + 4:p2 + fl2])
        p2 += fl2
    return ("OK", new_cookies)


def prepare_bins(tmpdir):
    use_native = platform.system() == "Linux" and platform.machine() == "x86_64" and shutil.which("cc")
    if use_native:
        ntsked = os.path.join(tmpdir, "ntsked")
        ntsd = os.path.join(tmpdir, "ntsd")
        subprocess.run([SIGIL, "build", "--root", ".", "hourglass/ntsked.sigil", "main", "-o", ntsked], cwd=SIGIL_ROOT, check=True)
        subprocess.run([SIGIL, "build", "--root", ".", "hourglass/ntsd.sigil", "main", "-o", ntsd], cwd=SIGIL_ROOT, check=True)
        return [ntsked, "[]"], [ntsd, "[]"]
    return (
        [SIGIL, "run", "--root", SIGIL_ROOT, os.path.join(SIGIL_ROOT, "hourglass", "ntsked.sigil"), "main", "[]"],
        [SIGIL, "run", "--root", SIGIL_ROOT, os.path.join(SIGIL_ROOT, "hourglass", "ntsd.sigil"), "main", "[]"],
    )


def write_secret_files(tmpdir, pki, ckey_text):
    ca_pem_path = os.path.join(tmpdir, "ca.pem")
    cert_path = os.path.join(tmpdir, "srv_cert.hex")
    key_path = os.path.join(tmpdir, "srv_key.hex")
    ckey_path = os.path.join(tmpdir, "cookie.key")
    open(ca_pem_path, "wb").write(pki["ca_pem"])
    open(cert_path, "w").write(pki["srv_der"].hex() + "\n")
    open(key_path, "w").write(pki["srv_key_raw"].hex() + "\n")
    os.chmod(key_path, 0o600)
    open(ckey_path, "w").write(ckey_text)
    os.chmod(ckey_path, 0o600)
    return ca_pem_path, cert_path, key_path, ckey_path


def atomic_write(path, content):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def test_p2_3_slow_conn(tmpdir, pki, ntsked_cmd):
    ca_pem, cert_p, key_p, ckey_p = write_secret_files(tmpdir, pki, "1:" + KEY1.hex() + "\n")
    port = free_tcp_port()
    env = dict(os.environ)
    env.update({
        "HOURGLASS_NTSKE_HOST": "127.0.0.1",
        "HOURGLASS_NTSKE_PORT": str(port),
        "HOURGLASS_NTS_CERT_FILE": cert_p,
        "HOURGLASS_NTS_KEY_FILE": key_p,
        "HOURGLASS_NTS_COOKIE_KEY_FILE": ckey_p,
        "HOURGLASS_NTSKE_RATE_PER_SEC": "20",
        "HOURGLASS_NTSKE_BUDGET": "4",
    })
    p = subprocess.Popen(ntsked_cmd, cwd=SIGIL_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        wait_tcp(port)
        # 1. Slowloris: 1 バイトだけ送って黙る → 約 2 秒で切断されること
        t0 = time.monotonic()
        s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        s.settimeout(6.0)
        s.sendall(b"\x16")
        try:
            data = s.recv(64)
            closed = (data == b"")
        except (ConnectionResetError, BrokenPipeError):
            closed = True
        finally:
            s.close()
        elapsed = time.monotonic() - t0
        assert closed, "slow connection was not closed by server"
        assert 1.5 <= elapsed <= 5.0, f"unexpected slow-conn disconnect time: {elapsed:.3f}s"

        # 2. 直後の正常接続が成功すること
        c2s, s2c, cookies, _ = ntske_client_exchange(port, ca_pem)
        assert len(cookies) == 8
        return {"slow_disconnect_s": round(elapsed, 3), "recovery_cookies": len(cookies)}
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()


def send_quick_tls_alert(port, timeout=2.0):
    """レート枠を 1 件消費しつつ handle_one_ntske_conn を即座に終了させる軽量接続"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    try:
        # TLS Alert レコード (type 21) を送ると server_process_client_hello が即座に UnexpectedMessage で終了する
        s.sendall(b"\x15\x03\x03\x00\x02\x02\x00")
        try:
            s.recv(64)
        except OSError:
            pass
    finally:
        s.close()


def test_p2_3_rate_limit(tmpdir, pki, ntsked_cmd):
    ca_pem, cert_p, key_p, ckey_p = write_secret_files(tmpdir, pki, "1:" + KEY1.hex() + "\n")
    port = free_tcp_port()
    env = dict(os.environ)
    env.update({
        "HOURGLASS_NTSKE_HOST": "127.0.0.1",
        "HOURGLASS_NTSKE_PORT": str(port),
        "HOURGLASS_NTS_CERT_FILE": cert_p,
        "HOURGLASS_NTS_KEY_FILE": key_p,
        "HOURGLASS_NTS_COOKIE_KEY_FILE": ckey_p,
        "HOURGLASS_NTSKE_RATE_PER_SEC": "5",
        "HOURGLASS_NTSKE_BUDGET": "20",
    })
    p = subprocess.Popen(ntsked_cmd, cwd=SIGIL_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        wait_tcp(port)
        # wait_tcp が 1 接続を消費しているので、1.1 秒待って新しい 1 秒窓から開始する
        time.sleep(1.1)
        t0 = time.monotonic()
        for _ in range(5):
            send_quick_tls_alert(port)
        consume_s = time.monotonic() - t0
        assert consume_s < 0.8, f"5 quick connections took too long: {consume_s:.3f}s"

        # 同一 1 秒窓内の 6 件目は rate_allow == false で即座に切断されること
        t_rej0 = time.monotonic()
        rejected = False
        try:
            ntske_client_exchange(port, ca_pem, timeout=5.0)
        except Exception:
            rejected = True
        rej_s = time.monotonic() - t_rej0
        assert rejected, "6th connection within 1s window was not rate-limited"
        assert rej_s < 1.0, f"rate-limited connection was not closed immediately: {rej_s:.3f}s"

        # 1.1 秒待って次の 1 秒窓で本物の NTS-KE 交換が回復すること
        time.sleep(1.1)
        _, _, cookies, _ = ntske_client_exchange(port, ca_pem, timeout=10.0)
        assert len(cookies) == 8
        return {
            "limit_per_sec": 5,
            "consume_5_s": round(consume_s, 4),
            "rejected_6th_immediately": rejected,
            "reject_latency_s": round(rej_s, 4),
            "recovered_next_window_cookies": len(cookies),
        }
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()


def test_p2_3_default_load(tmpdir, pki, ntsked_cmd):
    ca_pem, cert_p, key_p, ckey_p = write_secret_files(tmpdir, pki, "1:" + KEY1.hex() + "\n")
    port = free_tcp_port()
    env = dict(os.environ)
    env.update({
        "HOURGLASS_NTSKE_HOST": "127.0.0.1",
        "HOURGLASS_NTSKE_PORT": str(port),
        "HOURGLASS_NTS_CERT_FILE": cert_p,
        "HOURGLASS_NTS_KEY_FILE": key_p,
        "HOURGLASS_NTS_COOKIE_KEY_FILE": ckey_p,
        "HOURGLASS_NTSKE_BUDGET": "30",
    })
    p = subprocess.Popen(ntsked_cmd, cwd=SIGIL_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        wait_tcp(port)
        time.sleep(1.1)
        # 既定上限（20 req/s）の境界確認: 1 秒窓内で 20 件消費→21 件目が即時拒否
        t0 = time.monotonic()
        for _ in range(20):
            send_quick_tls_alert(port)
        burst_s = time.monotonic() - t0
        assert burst_s < 0.85, f"20 quick connections took too long: {burst_s:.3f}s"
        rejected_21st = False
        try:
            ntske_client_exchange(port, ca_pem, timeout=5.0)
        except Exception:
            rejected_21st = True
        assert rejected_21st, "21st connection within 1s was not rate-limited by default 20/s limit"

        # 次の窓で完全な TLS 1.3 + NTS-KE 交換を 3 回連続実行し平均レイテンシを実測
        time.sleep(1.1)
        t_hs0 = time.monotonic()
        for _ in range(3):
            _, _, cookies, _ = ntske_client_exchange(port, ca_pem, timeout=10.0)
            assert len(cookies) == 8
        hs_elapsed = time.monotonic() - t_hs0
        return {
            "default_limit_per_sec": 20,
            "burst_20_s": round(burst_s, 4),
            "rejected_21st_within_1s": rejected_21st,
            "full_handshakes": 3,
            "full_handshakes_total_s": round(hs_elapsed, 3),
            "avg_s_per_full_handshake": round(hs_elapsed / 3.0, 3),
        }
    finally:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()


def test_p2_8_fd_passing(tmpdir, pki, ntsked_cmd, ntsd_cmd):
    ca_pem, cert_p, key_p, ckey_p = write_secret_files(tmpdir, pki, "1:" + KEY1.hex() + "\n")
    ke_port = free_tcp_port()
    ntp_port = free_udp_port()

    # パイプ経由の /dev/fd/N で秘密鍵と cookie 鍵を渡す
    r_key, w_key = os.pipe()
    os.write(w_key, (pki["srv_key_raw"].hex() + "\n").encode())
    os.close(w_key)

    r_ck_ke, w_ck_ke = os.pipe()
    os.write(w_ck_ke, ("1:" + KEY1.hex() + "\n").encode())
    os.close(w_ck_ke)

    r_ck_ntp, w_ck_ntp = os.pipe()
    os.write(w_ck_ntp, ("1:" + KEY1.hex() + "\n").encode())
    os.close(w_ck_ntp)

    env_ke = dict(os.environ)
    env_ke.update({
        "HOURGLASS_NTSKE_HOST": "127.0.0.1",
        "HOURGLASS_NTSKE_PORT": str(ke_port),
        "HOURGLASS_NTS_CERT_FILE": cert_p,
        "HOURGLASS_NTS_KEY_FILE": f"/dev/fd/{r_key}",
        "HOURGLASS_NTS_COOKIE_KEY_FILE": f"/dev/fd/{r_ck_ke}",
        "HOURGLASS_NTS_COOKIE_KEY_RELOAD_S": "0",
        "HOURGLASS_NTS_NTP_PORT": str(ntp_port),
    })
    env_ntp = dict(os.environ)
    env_ntp.update({
        "HOURGLASS_NTP_HOST": "127.0.0.1",
        "HOURGLASS_NTP_PORT": str(ntp_port),
        "HOURGLASS_NTS_COOKIE_KEY_FILE": f"/dev/fd/{r_ck_ntp}",
        "HOURGLASS_NTS_COOKIE_KEY_RELOAD_S": "0",
    })
    p_ke = subprocess.Popen(ntsked_cmd, cwd=SIGIL_ROOT, env=env_ke, pass_fds=(r_key, r_ck_ke), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    p_ntp = subprocess.Popen(ntsd_cmd, cwd=SIGIL_ROOT, env=env_ntp, pass_fds=(r_ck_ntp,), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    os.close(r_key)
    os.close(r_ck_ke)
    os.close(r_ck_ntp)
    try:
        wait_tcp(ke_port)
        time.sleep(0.2)
        c2s, s2c, cookies, got_port = ntske_client_exchange(ke_port, ca_pem)
        assert got_port == ntp_port
        status, new_cookies = nts_ntp_ask(ntp_port, c2s, s2c, cookies[0])
        assert status == "OK" and len(new_cookies) >= 1
        return {"fd_passing": "ok", "cookies_received": len(cookies)}
    finally:
        for p in (p_ke, p_ntp):
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()


def test_p2_8_live_key_rotation(tmpdir, pki, ntsked_cmd, ntsd_cmd):
    ca_pem, cert_p, key_p, ckey_p = write_secret_files(tmpdir, pki, "1:" + KEY1.hex() + "\n")
    ke_port = free_tcp_port()
    ntp_port = free_udp_port()
    env_ke = dict(os.environ)
    env_ke.update({
        "HOURGLASS_NTSKE_HOST": "127.0.0.1",
        "HOURGLASS_NTSKE_PORT": str(ke_port),
        "HOURGLASS_NTS_CERT_FILE": cert_p,
        "HOURGLASS_NTS_KEY_FILE": key_p,
        "HOURGLASS_NTS_COOKIE_KEY_FILE": ckey_p,
        "HOURGLASS_NTS_COOKIE_KEY_RELOAD_S": "1",
        "HOURGLASS_NTS_NTP_PORT": str(ntp_port),
    })
    env_ntp = dict(os.environ)
    env_ntp.update({
        "HOURGLASS_NTP_HOST": "127.0.0.1",
        "HOURGLASS_NTP_PORT": str(ntp_port),
        "HOURGLASS_NTS_COOKIE_KEY_FILE": ckey_p,
        "HOURGLASS_NTS_COOKIE_KEY_RELOAD_S": "1",
    })
    p_ke = subprocess.Popen(ntsked_cmd, cwd=SIGIL_ROOT, env=env_ke, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    p_ntp = subprocess.Popen(ntsd_cmd, cwd=SIGIL_ROOT, env=env_ntp, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        wait_tcp(ke_port)
        time.sleep(0.2)

        # 世代 1: NTS-KE で cookie 8 個取得、cookie[0] で測定成功
        c2s_1, s2c_1, cookies_1, got_port = ntske_client_exchange(ke_port, ca_pem)
        assert got_port == ntp_port
        st0, _ = nts_ntp_ask(ntp_port, c2s_1, s2c_1, cookies_1[0])
        assert st0 == "OK"

        # 世代 2 へ原子的リネームで更新し、1.2 秒待つ
        atomic_write(ckey_p, "2:" + KEY2.hex() + "\n")
        time.sleep(1.2)
        # 世代 1 の cookie[1] が 2 世代保持により引き続き受理されること（同時に ntsd が世代 2 を読み込む）
        st1, _ = nts_ntp_ask(ntp_port, c2s_1, s2c_1, cookies_1[1])
        assert st1 == "OK", f"gen1 cookie failed during 2-gen window: {st1}"

        # 世代 3 へ原子的リネームで更新し、1.2 秒待つ
        atomic_write(ckey_p, "3:" + KEY3.hex() + "\n")
        time.sleep(1.2)
        # 世代 1 の cookie[2] は旧々世代となり NTSN KoD を返すこと
        st2, _ = nts_ntp_ask(ntp_port, c2s_1, s2c_1, cookies_1[2])
        assert st2 == "NTSN", f"expected NTSN for gen1 cookie after 2 rotations, got {st2}"

        # NTSN を受けて NTS-KE を再実行し、世代 3 の cookie で測定が回復すること
        c2s_3, s2c_3, cookies_3, _ = ntske_client_exchange(ke_port, ca_pem)
        st3, _ = nts_ntp_ask(ntp_port, c2s_3, s2c_3, cookies_3[0])
        assert st3 == "OK", f"recovery with gen3 cookie failed: {st3}"
        return {
            "gen1_initial": st0,
            "gen1_after_rot_to_gen2": st1,
            "gen1_after_rot_to_gen3": st2,
            "gen3_after_ntske_recovery": st3,
        }
    finally:
        for p in (p_ke, p_ntp):
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()


def test_p2_8_async_reload_window(tmpdir, pki, ntsked_cmd, ntsd_cmd):
    """P2-1: ntsked が先に鍵更新を読み込み、ntsd の定期リロード間隔（300 秒）内でも
    ntsd が未知 cookie に対してオンデマンド再読み込みして即座に受理することを検証する。
    あわせて hex-only 鍵ファイル（P2-2）でも旧鍵 cookie の 2 世代猶予が保たれることを検証する。"""
    ca_pem, cert_p, key_p, ckey_p = write_secret_files(tmpdir, pki, KEY1.hex() + "\n")
    ke_port = free_tcp_port()
    ntp_port = free_udp_port()
    env_ke = dict(os.environ)
    env_ke.update({
        "HOURGLASS_NTSKE_HOST": "127.0.0.1",
        "HOURGLASS_NTSKE_PORT": str(ke_port),
        "HOURGLASS_NTS_CERT_FILE": cert_p,
        "HOURGLASS_NTS_KEY_FILE": key_p,
        "HOURGLASS_NTS_COOKIE_KEY_FILE": ckey_p,
        "HOURGLASS_NTS_COOKIE_KEY_RELOAD_S": "1",
        "HOURGLASS_NTS_NTP_PORT": str(ntp_port),
    })
    env_ntp = dict(os.environ)
    env_ntp.update({
        "HOURGLASS_NTP_HOST": "127.0.0.1",
        "HOURGLASS_NTP_PORT": str(ntp_port),
        "HOURGLASS_NTS_COOKIE_KEY_FILE": ckey_p,
        "HOURGLASS_NTS_COOKIE_KEY_RELOAD_S": "300",
    })
    p_ke = subprocess.Popen(ntsked_cmd, cwd=SIGIL_ROOT, env=env_ke, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    p_ntp = subprocess.Popen(ntsd_cmd, cwd=SIGIL_ROOT, env=env_ntp, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        wait_tcp(ke_port)
        time.sleep(0.2)

        # 世代 1（hex-only）で cookie 取得・測定
        c2s_1, s2c_1, cookies_1, got_port = ntske_client_exchange(ke_port, ca_pem)
        assert got_port == ntp_port
        st_init, _ = nts_ntp_ask(ntp_port, c2s_1, s2c_1, cookies_1[0])
        assert st_init == "OK"

        # 鍵ファイルを hex-only の KEY2 へ置き換え、ntsked の 1 秒間隔だけ待つ（ntsd は 300 秒間隔のまま）
        atomic_write(ckey_p, KEY2.hex() + "\n")
        time.sleep(1.2)
        c2s_2, s2c_2, cookies_2, _ = ntske_client_exchange(ke_port, ca_pem)

        # ntsd は 300 秒定期リロード前だが、新世代 cookie を受けてオンデマンド再読み込みし OK を返すこと
        st_new, _ = nts_ntp_ask(ntp_port, c2s_2, s2c_2, cookies_2[0])
        assert st_new == "OK", f"ntsd failed to on-demand reload for new cookie: {st_new}"

        # 同一 default_key_id の hex-only 更新でも、旧世代（KEY1）の cookie が 2 世代猶予で受理されること
        st_prev, _ = nts_ntp_ask(ntp_port, c2s_1, s2c_1, cookies_1[1])
        assert st_prev == "OK", f"hex-only previous-generation cookie rejected: {st_prev}"

        return {
            "hex_only_gen1_initial": st_init,
            "async_ntsd_300s_new_cookie": st_new,
            "hex_only_gen1_grace_after_rot": st_prev,
        }
    finally:
        for p in (p_ke, p_ntp):
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()


def main():
    pki = gen_pki()
    with tempfile.TemporaryDirectory() as tmpdir:
        ntsked_cmd, ntsd_cmd = prepare_bins(tmpdir)
        results = {}
        results["p2_3_slow_conn"] = test_p2_3_slow_conn(tmpdir, pki, ntsked_cmd)
        results["p2_3_rate_limit"] = test_p2_3_rate_limit(tmpdir, pki, ntsked_cmd)
        results["p2_3_default_load"] = test_p2_3_default_load(tmpdir, pki, ntsked_cmd)
        results["p2_8_fd_passing"] = test_p2_8_fd_passing(tmpdir, pki, ntsked_cmd, ntsd_cmd)
        results["p2_8_live_key_rotation"] = test_p2_8_live_key_rotation(tmpdir, pki, ntsked_cmd, ntsd_cmd)
        results["p2_8_async_reload_window"] = test_p2_8_async_reload_window(tmpdir, pki, ntsked_cmd, ntsd_cmd)
        if JSON_OUT:
            with open(JSON_OUT, "w") as f:
                json.dump(results, f, indent=2, ensure_ascii=False)
        print(json.dumps(results, ensure_ascii=False))
        print("第 5 段結合・負荷・鍵更新試験（P2-3・P2-8 6 項目）通過")


if __name__ == "__main__":
    main()
