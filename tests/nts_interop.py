#!/usr/bin/env python3
"""第 3 段の相互運用試験・否定試験（ADR 0074 決定 3・6）。
隔離された試験環境（127.0.0.1・非特権ポート）で、独立した TLS 1.3 + AES-SIV 実装（pyOpenSSL + cryptography）と双方向に確かめる。
  A. Sigil の NTS-KE（ntsked）と NTS サーバー（ntsd）へ、独立した Python クライアントで問い合わせる。
  B. 独立した Python の NTS-KE・NTS サーバー（注入時計）へ、Sigil のクライアント（ntsq）で問い合わせ、
     正常系と 6 種の否定試験（失効・名前不一致・認証子不正・再送・時計初期化失敗・平文降格）を確かめる。
使い方: tests/nts_interop.py <sigil の実行ファイル>
"""
import datetime
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESSIV
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from OpenSSL import SSL

SIGIL = os.path.abspath(sys.argv[1])
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sigil"))
NTP_EPOCH = 2208988800
COOKIE_KEY = bytes.fromhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
EXPORTER_LABEL = b"EXPORTER-network-time-security"
EXPORTER_CTX_C2S = b"\x00\x00\x00\x0f\x00"
EXPORTER_CTX_S2C = b"\x00\x00\x00\x0f\x01"


def check(name, cond):
    if not cond:
        print("FAIL:", name, flush=True)
        sys.exit(1)
    print("ok:", name, flush=True)


def free_tcp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def gen_pki():
    now = datetime.datetime(2025, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    end = datetime.datetime(2030, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Hourglass Interop CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1001)
        .not_valid_before(now)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ntske.test")])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(2002)
        .not_valid_before(now)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("ntske.test")]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now)
        .next_update(end)
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(2002)
            .revocation_date(datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc))
            .build()
        )
        .sign(ca_key, hashes.SHA256())
    )
    srv_priv_raw = srv_key.private_numbers().private_value.to_bytes(32, "big")
    return {
        "ca_der": ca_cert.public_bytes(serialization.Encoding.DER),
        "ca_pem": ca_cert.public_bytes(serialization.Encoding.PEM),
        "srv_der": srv_cert.public_bytes(serialization.Encoding.DER),
        "srv_pem": srv_cert.public_bytes(serialization.Encoding.PEM),
        "srv_key_pem": srv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        "srv_key_raw": srv_priv_raw,
        "crl_der": crl.public_bytes(serialization.Encoding.DER),
    }


def build_or_cmd(tmpdir, mod, name):
    if platform.system() == "Linux" and platform.machine() == "x86_64" and shutil.which("cc"):
        exe = os.path.join(tmpdir, name)
        r = subprocess.run([SIGIL, "build", "--root", ".", mod, "main", "-o", exe], cwd=ROOT, capture_output=True, text=True)
        if r.returncode == 0:
            return [exe, "[]"]
    return [SIGIL, "run", "--root", ".", mod, "main", "[]"]


def ntske_rec(critical, rtype, body):
    hdr = (0x8000 if critical else 0) | rtype
    return struct.pack("!HH", hdr, len(body)) + body


def parse_ntske_recs(data):
    pos = 0
    recs = []
    while pos + 4 <= len(data):
        hdr, rlen = struct.unpack("!HH", data[pos : pos + 4])
        pos += 4
        body = data[pos : pos + rlen]
        pos += rlen
        recs.append((bool(hdr & 0x8000), hdr & 0x7FFF, body))
        if (hdr & 0x7FFF) == 0:
            break
    return recs


def ntp_ef(eftype, body):
    total = 4 + len(body)
    pad = (4 - (total % 4)) % 4
    return struct.pack("!HH", eftype, total + pad) + body + (b"\x00" * pad)


def build_py_nts_request(cookie, c2s, uid, xmit_secs):
    hdr = bytearray(48)
    hdr[0] = (0 << 6) | (4 << 3) | 3  # LI=0, VN=4, Mode=3
    hdr[2] = 6
    struct.pack_into("!II", hdr, 40, xmit_secs, 0x12345678)
    ad = bytes(hdr) + ntp_ef(0x0104, uid) + ntp_ef(0x0204, cookie)
    nonce = os.urandom(16)
    ct = AESSIV(c2s).encrypt(b"", [ad, nonce])
    auth_body = struct.pack("!HH", len(nonce), len(ct)) + nonce + ct
    return ad + ntp_ef(0x0404, auth_body)


def parse_and_verify_py_nts_response(wire, s2c):
    pkt = wire[:48]
    li = (pkt[0] >> 6) & 3
    vn = (pkt[0] >> 3) & 7
    mode = pkt[0] & 7
    stratum = pkt[1]
    ref_id = pkt[12:16]
    orig_secs, orig_frac = struct.unpack("!II", pkt[24:32])
    pos = 48
    uid = None
    auth_pos = None
    auth_body = None
    while pos + 4 <= len(wire):
        eft, efl = struct.unpack("!HH", wire[pos : pos + 4])
        body = wire[pos + 4 : pos + efl]
        if eft == 0x0104:
            uid = body
        elif eft == 0x0404:
            auth_pos = pos
            auth_body = body
            break
        pos += efl
    if auth_pos is None:
        return {"li": li, "vn": vn, "mode": mode, "stratum": stratum, "ref_id": ref_id, "uid": uid, "authenticated": False}
    nlen, clen = struct.unpack("!HH", auth_body[:4])
    nonce = auth_body[4 : 4 + nlen]
    ct = auth_body[4 + nlen : 4 + nlen + clen]
    pt = AESSIV(s2c).decrypt(ct, [wire[:auth_pos], nonce])
    cookies = []
    p2 = 0
    while p2 + 4 <= len(pt):
        eft, efl = struct.unpack("!HH", pt[p2 : p2 + 4])
        if eft == 0x0204:
            cookies.append(pt[p2 + 4 : p2 + efl])
        p2 += efl
    return {
        "li": li,
        "vn": vn,
        "mode": mode,
        "stratum": stratum,
        "ref_id": ref_id,
        "orig_secs": orig_secs,
        "orig_frac": orig_frac,
        "uid": uid,
        "cookies": cookies,
        "authenticated": True,
    }


def ssl_call(conn, fn, timeout=5.0):
    import select
    end = time.time() + timeout
    while True:
        try:
            return fn()
        except SSL.WantReadError:
            rem = end - time.time()
            if rem <= 0:
                raise TimeoutError("TLS read timeout")
            select.select([conn], [], [], rem)
        except SSL.WantWriteError:
            rem = end - time.time()
            if rem <= 0:
                raise TimeoutError("TLS write timeout")
            select.select([], [conn], [], rem)


def py_ntske_client(port, ca_pem_path):
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
    ctx.load_verify_locations(ca_pem_path)
    ctx.set_verify(SSL.VERIFY_PEER, lambda conn, cert, errnum, depth, ok: bool(ok))
    ctx.set_alpn_protos([b"ntske/1"])

    raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    conn = SSL.Connection(ctx, raw_sock)
    conn.set_tlsext_host_name(b"ntske.test")
    conn.set_connect_state()
    ssl_call(conn, conn.do_handshake)
    alpn = conn.get_alpn_proto_negotiated()
    check("A0 OpenSSL TLS 1.3 + ALPN ntske/1 で Sigil ntsked と接続", alpn == b"ntske/1")

    req = ntske_rec(True, 1, b"\x00\x00") + ntske_rec(True, 4, b"\x00\x0f") + ntske_rec(True, 0, b"")
    ssl_call(conn, lambda: conn.sendall(req))
    buf = b""
    while True:
        try:
            chunk = ssl_call(conn, lambda: conn.recv(4096))
            if not chunk:
                break
            buf += chunk
            if any(rt == 0 for _, rt, _ in parse_ntske_recs(buf)):
                break
        except SSL.ZeroReturnError:
            break
    c2s = conn.export_keying_material(EXPORTER_LABEL, 32, EXPORTER_CTX_C2S)
    s2c = conn.export_keying_material(EXPORTER_LABEL, 32, EXPORTER_CTX_S2C)
    try:
        conn.shutdown()
    except Exception:
        pass
    raw_sock.close()
    recs = parse_ntske_recs(buf)
    cookies = [b for _, rt, b in recs if rt == 5]
    ports = [struct.unpack("!H", b)[0] for _, rt, b in recs if rt == 7]
    return c2s, s2c, cookies, ports


def wait_tcp(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def part_a(tmpdir, pki, ntsked_cmd, ntsd_cmd):
    ca_pem_path = os.path.join(tmpdir, "ca.pem")
    open(ca_pem_path, "wb").write(pki["ca_pem"])
    cert_hex_path = os.path.join(tmpdir, "srv_cert.hex")
    key_hex_path = os.path.join(tmpdir, "srv_key.hex")
    ckey_path = os.path.join(tmpdir, "cookie.key")
    open(cert_hex_path, "w").write(pki["srv_der"].hex() + "\n")
    open(key_hex_path, "w").write(pki["srv_key_raw"].hex() + "\n")
    os.chmod(key_hex_path, 0o600)
    open(ckey_path, "w").write("1:" + COOKIE_KEY.hex() + "\n")
    os.chmod(ckey_path, 0o600)

    ke_port = free_tcp_port()
    ntp_port = free_udp_port()
    env_ke = dict(os.environ)
    env_ke.update({
        "HOURGLASS_NTSKE_HOST": "127.0.0.1",
        "HOURGLASS_NTSKE_PORT": str(ke_port),
        "HOURGLASS_NTS_CERT_FILE": cert_hex_path,
        "HOURGLASS_NTS_KEY_FILE": key_hex_path,
        "HOURGLASS_NTS_COOKIE_KEY_FILE": ckey_path,
        "HOURGLASS_NTS_NTP_PORT": str(ntp_port),
    })
    env_ntp = dict(os.environ)
    env_ntp.update({
        "HOURGLASS_NTP_HOST": "127.0.0.1",
        "HOURGLASS_NTP_PORT": str(ntp_port),
        "HOURGLASS_NTS_COOKIE_KEY_FILE": ckey_path,
    })
    p_ke = subprocess.Popen(ntsked_cmd, cwd=ROOT, env=env_ke, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    p_ntp = subprocess.Popen(ntsd_cmd, cwd=ROOT, env=env_ntp, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        check("A0b ntsked が起動した", wait_tcp(ke_port))
        time.sleep(0.2)
        c2s, s2c, cookies, ports = py_ntske_client(ke_port, ca_pem_path)
        check("A1 NTS-KE が 8 個の cookie と NTP ポートを返した", len(cookies) == 8 and ports == [ntp_port])

        # 正常な NTS 問い合わせ
        uid = os.urandom(32)
        xmit_secs = int(time.time()) + NTP_EPOCH
        req = build_py_nts_request(cookies[0], c2s, uid, xmit_secs)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(3.0)
        udp.sendto(req, ("127.0.0.1", ntp_port))
        resp = udp.recv(2048)
        check("A2 応答長 <= 要求長（増幅防止）", len(resp) <= len(req))
        v = parse_and_verify_py_nts_response(resp, s2c)
        check(
            "A3 Sigil ntsd の認証済み応答を Python AESSIV で検証（mode 4・stratum 2・LI 0・UID 一致・新 cookie）",
            v["authenticated"] and v["mode"] == 4 and v["stratum"] == 2 and v["li"] == 0 and v["ref_id"] == b"LOCL" and v["uid"] == uid and v["orig_secs"] == xmit_secs and len(v["cookies"]) >= 1,
        )

        # 平文要求には応答しない
        plain_req = b"\x23" + b"\x00" * 47
        udp.settimeout(0.6)
        udp.sendto(plain_req, ("127.0.0.1", ntp_port))
        try:
            udp.recv(2048)
            check("A4 Sigil ntsd は平文 NTPv4 要求に応答しない", False)
        except socket.timeout:
            check("A4 Sigil ntsd は平文 NTPv4 要求に応答しない", True)

        # 不正 cookie には NTSN KoD を返す
        bad_cookie = bytes([cookies[1][0] ^ 1]) + cookies[1][1:]
        req_bad_c = build_py_nts_request(bad_cookie, c2s, uid, xmit_secs)
        udp.settimeout(3.0)
        udp.sendto(req_bad_c, ("127.0.0.1", ntp_port))
        resp_ntsn = udp.recv(2048)
        v_ntsn = parse_and_verify_py_nts_response(resp_ntsn, s2c)
        check("A5 不正 cookie に対し NTSN KoD を返す", v_ntsn["mode"] == 4 and v_ntsn["stratum"] == 0 and v_ntsn["ref_id"] == b"NTSN" and v_ntsn["uid"] == uid)
        udp.close()
    finally:
        p_ke.kill()
        p_ntp.kill()

    # 未同期サーバーは認証済み LI=3, stratum=0 を返す
    ntp_port2 = free_udp_port()
    env_ntp2 = dict(env_ntp)
    env_ntp2["HOURGLASS_NTP_PORT"] = str(ntp_port2)
    env_ntp2["HOURGLASS_NTP_UNSYNCED"] = "1"
    p_ntp2 = subprocess.Popen(ntsd_cmd, cwd=ROOT, env=env_ntp2, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        time.sleep(0.3)
        uid2 = os.urandom(32)
        req2 = build_py_nts_request(cookies[2], c2s, uid2, int(time.time()) + NTP_EPOCH)
        udp2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp2.settimeout(3.0)
        udp2.sendto(req2, ("127.0.0.1", ntp_port2))
        resp2 = udp2.recv(2048)
        v2 = parse_and_verify_py_nts_response(resp2, s2c)
        check("A6 未同期 Sigil ntsd は認証済みの LI=3・stratum=0 を返す", v2["authenticated"] and v2["li"] == 3 and v2["stratum"] == 0)
        udp2.close()
    finally:
        p_ntp2.kill()


class PyNtsKeServer(threading.Thread):
    def __init__(self, srv_pem_path, key_pem_path, ntp_port, state):
        super().__init__(daemon=True)
        self.ntp_port = ntp_port
        self.state = state
        self.ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
        self.ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
        self.ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
        self.ctx.use_certificate_file(srv_pem_path)
        self.ctx.use_privatekey_file(key_pem_path)
        self.ctx.set_alpn_select_callback(lambda conn, protos: b"ntske/1" if b"ntske/1" in protos else b"")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.stop_flag = False

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop_flag:
            try:
                cli, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn = SSL.Connection(self.ctx, cli)
                conn.set_accept_state()
                conn.do_handshake()
                conn.recv(4096)
                c2s = conn.export_keying_material(EXPORTER_LABEL, 32, EXPORTER_CTX_C2S)
                s2c = conn.export_keying_material(EXPORTER_LABEL, 32, EXPORTER_CTX_S2C)
                resp = ntske_rec(True, 1, b"\x00\x00") + ntske_rec(True, 4, b"\x00\x0f")
                resp += ntske_rec(False, 7, struct.pack("!H", self.ntp_port))
                for _ in range(8):
                    nonce = os.urandom(16)
                    ct = AESSIV(COOKIE_KEY).encrypt(c2s + s2c, [b"\x00\x00\x00\x01", nonce])
                    cookie = b"\x00\x00\x00\x01" + nonce + ct
                    resp += ntske_rec(False, 5, cookie)
                resp += ntske_rec(True, 0, b"")
                conn.sendall(resp)
                try:
                    conn.shutdown()
                except Exception:
                    pass
            except Exception:
                pass
            finally:
                try:
                    cli.close()
                except Exception:
                    pass

    def close(self):
        self.stop_flag = True
        self.sock.close()


class PyNtsUdpServer(threading.Thread):
    def __init__(self, shift=120.0):
        super().__init__(daemon=True)
        self.shift = shift
        self.behavior = "ok"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.stop_flag = False

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stop_flag:
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 48:
                continue
            xmit_ts = data[40:48]
            pos = 48
            uid = None
            cookie = None
            auth_pos = None
            auth_body = None
            while pos + 4 <= len(data):
                eft, efl = struct.unpack("!HH", data[pos : pos + 4])
                body = data[pos + 4 : pos + efl]
                if eft == 0x0104:
                    uid = body
                elif eft == 0x0204:
                    cookie = body
                elif eft == 0x0404:
                    auth_pos = pos
                    auth_body = body
                    break
                pos += efl
            if uid is None or cookie is None or auth_pos is None:
                continue
            # cookie を復号して c2s/s2c を取り出す
            key_id = cookie[:4]
            cnonce = cookie[4:20]
            cct = cookie[20:]
            keys = AESSIV(COOKIE_KEY).decrypt(cct, [key_id, cnonce])
            c2s, s2c = keys[:32], keys[32:64]
            # 要求の認証子を検証
            nlen, clen = struct.unpack("!HH", auth_body[:4])
            rnonce = auth_body[4 : 4 + nlen]
            rct = auth_body[4 + nlen : 4 + nlen + clen]
            AESSIV(c2s).decrypt(rct, [data[:auth_pos], rnonce])

            t = time.time() + self.shift + NTP_EPOCH
            sec = int(t)
            frac = int((t - sec) * (1 << 32)) & 0xFFFFFFFF
            hdr = bytearray(48)
            hdr[0] = (0 << 6) | (4 << 3) | 4  # LI=0, VN=4, Mode=4
            hdr[1] = 2
            hdr[2] = 6
            hdr[3] = 236  # -20
            hdr[12:16] = b"LOCL"
            struct.pack_into("!II", hdr, 16, sec, frac)
            hdr[24:32] = xmit_ts
            struct.pack_into("!II", hdr, 32, sec, frac)
            struct.pack_into("!II", hdr, 40, sec, frac)

            if self.behavior == "plaintext":
                self.sock.sendto(bytes(hdr), addr)
                continue

            resp_uid = bytes([uid[0] ^ 1]) + uid[1:] if self.behavior == "replay_bad_uid" else uid
            ad = bytes(hdr) + ntp_ef(0x0104, resp_uid)
            new_cnonce = os.urandom(16)
            new_cookie = key_id + new_cnonce + AESSIV(COOKIE_KEY).encrypt(c2s + s2c, [key_id, new_cnonce])
            pt = ntp_ef(0x0204, new_cookie)
            resp_nonce = os.urandom(16)
            resp_ct = AESSIV(s2c).encrypt(pt, [ad, resp_nonce])
            if self.behavior == "bad_auth":
                resp_ct = resp_ct[:-1] + bytes([resp_ct[-1] ^ 1])
            auth_b = struct.pack("!HH", len(resp_nonce), len(resp_ct)) + resp_nonce + resp_ct
            wire = ad + ntp_ef(0x0404, auth_b)
            self.sock.sendto(wire, addr)

    def close(self):
        self.stop_flag = True
        self.sock.close()


def run_ntsq(ntsq_cmd, extra_env):
    env = dict(os.environ)
    env.update(extra_env)
    r = subprocess.run(ntsq_cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    if r.returncode != 0 or not lines:
        raise RuntimeError("ntsq failed: rc=%d out=%r err=%r" % (r.returncode, r.stdout, r.stderr))
    return int(lines[-1])


def part_b(tmpdir, pki, ntsq_cmd):
    srv_pem = os.path.join(tmpdir, "srv.pem")
    key_pem = os.path.join(tmpdir, "srv.key")
    open(srv_pem, "wb").write(pki["srv_pem"])
    open(key_pem, "wb").write(pki["srv_key_pem"])

    udp_srv = PyNtsUdpServer(shift=120.0)
    ke_srv = PyNtsKeServer(srv_pem, key_pem, udp_srv.port, {})
    udp_srv.start()
    ke_srv.start()
    try:
        base_env = {
            "HOURGLASS_NTSKE_HOST": "127.0.0.1",
            "HOURGLASS_NTSKE_PORT": str(ke_srv.port),
            "HOURGLASS_NTSKE_NAME": "ntske.test",
            "HOURGLASS_NTS_ALLOWED_HOST": "127.0.0.1",
            "HOURGLASS_NTP_CONNECT_HOST": "127.0.0.1",
            "HOURGLASS_NTP_PORT": str(udp_srv.port),
            "HOURGLASS_NTS_CA_HEX": pki["ca_der"].hex(),
            "HOURGLASS_NTS_COARSE_EST": "1780272000",  # 2026-06-01
            "HOURGLASS_NTS_COARSE_ERR": "60",
        }
        # B1: 正常系（注入時計 +120s -> オフセット -120s 付近）
        off = run_ntsq(ntsq_cmd, base_env)
        check("B1 Sigil ntsq が独立 Python NTS-KE/NTS と同期（offset %.3fs）" % (off / 1e9), -125e9 <= off <= -115e9)

        # B2: 否定試験（失効: CRL）
        env_rev = dict(base_env)
        env_rev["HOURGLASS_NTS_CRL_HEX"] = pki["crl_der"].hex()
        r_rev = run_ntsq(ntsq_cmd, env_rev)
        check("B2 否定試験・失効証明書（CRL）を拒否（code %d）" % r_rev, r_rev >= 2000000000000000)

        # B3: 否定試験（名前不一致）
        env_name = dict(base_env)
        env_name["HOURGLASS_NTSKE_NAME"] = "wrong.test"
        r_name = run_ntsq(ntsq_cmd, env_name)
        check("B3 否定試験・名前不一致を拒否（code %d）" % r_name, r_name >= 2000000000000000)

        # B4a: 否定試験（時計初期化失敗: COARSE_EST=0）
        env_clk0 = dict(base_env)
        env_clk0["HOURGLASS_NTS_COARSE_EST"] = "0"
        r_clk0 = run_ntsq(ntsq_cmd, env_clk0)
        check("B4a 否定試験・時計初期化失敗（粗時刻なし）を拒否（code %d）" % r_clk0, r_clk0 >= 2000000000000000)

        # B4b: 否定試験（時計初期化失敗: 誤差区間が notBefore をまたぐ）
        env_clk1 = dict(base_env)
        env_clk1["HOURGLASS_NTS_COARSE_EST"] = "1735689610"
        env_clk1["HOURGLASS_NTS_COARSE_ERR"] = "60"
        r_clk1 = run_ntsq(ntsq_cmd, env_clk1)
        check("B4b 否定試験・粗時刻誤差区間が有効期間外にまたがる証明書を拒否（code %d）" % r_clk1, r_clk1 >= 2000000000000000)

        # B5: 否定試験（認証子不正）
        udp_srv.behavior = "bad_auth"
        r_auth = run_ntsq(ntsq_cmd, base_env)
        check("B5 否定試験・認証子不正を拒否し NeedNtsKe（code %d）" % r_auth, r_auth == 1000000000000204)

        # B6: 否定試験（平文降格）
        udp_srv.behavior = "plaintext"
        r_plain = run_ntsq(ntsq_cmd, base_env)
        check("B6 否定試験・平文降格を拒否（code %d）" % r_plain, r_plain == 1000000000000303)

        # B7: 否定試験（再送 / 要求識別子不一致）
        udp_srv.behavior = "replay_bad_uid"
        r_rep = run_ntsq(ntsq_cmd, base_env)
        check("B7 否定試験・再送（要求識別子不一致）を拒否（code %d）" % r_rep, r_rep == 1000000000000301)
    finally:
        ke_srv.close()
        udp_srv.close()


def main():
    pki = gen_pki()
    with tempfile.TemporaryDirectory() as tmpdir:
        ntsked_cmd = build_or_cmd(tmpdir, "hourglass/ntsked.sigil", "ntsked")
        ntsd_cmd = build_or_cmd(tmpdir, "hourglass/ntsd.sigil", "ntsd")
        ntsq_cmd = build_or_cmd(tmpdir, "hourglass/ntsq.sigil", "ntsq")
        part_a(tmpdir, pki, ntsked_cmd, ntsd_cmd)
        part_b(tmpdir, pki, ntsq_cmd)
    print("NTS INTEROP OK", flush=True)


if __name__ == "__main__":
    main()
