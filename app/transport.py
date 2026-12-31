"""TLS 1.3 peer connections. Only anonymous discovery may use an unpinned leaf."""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import secrets
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .config import atomic_json
from .identity import Identity

HEX = re.compile('[0-9a-f]{64}')
ID = re.compile('[A-Za-z0-9_-]{1,128}')


class PairError(ValueError):
    pass


def _valid_name(name):
    return (isinstance(name, str) and 0 < len(name) <= 128 and bool(name.strip())
            and not any(ord(c) < 32 or 0xd800 <= ord(c) <= 0xdfff for c in name))


def proof(server, client, nonce, method, path):
    return '\n'.join(('LanDrop/2.2', server, client, nonce, method, path.partition('?')[0]))


def tunnel_info_transcript(client_nonce: str, device_id: str, fingerprint: str) -> str:
    return f'LanDrop-Tunnel-Info|{client_nonce}|{device_id}|{fingerprint}'


def tunnel_challenge_transcript(client_nonce: str, server_nonce: str, fingerprint: str) -> str:
    return f'LanDrop-Tunnel-Challenge|{client_nonce}|{server_nonce}|{fingerprint}'


def tunnel_hello_transcript(nonce: str, server_fp: str, client_id: str) -> str:
    return f'LanDrop-Tunnel-Hello|{nonce}|{server_fp}|{client_id}'


def tunnel_fast_hello_transcript(client_nonce: str, ts: int, server_fp: str, client_id: str) -> str:
    return f'LanDrop-Tunnel-FastHello|{client_nonce}|{ts}|{server_fp}|{client_id}'


def public_ssl_context() -> ssl.SSLContext:
    """Create a verifying HTTPS SSLContext, falling back to system CA bundles on macOS Python."""
    ctx = ssl.create_default_context()
    if ctx.cert_store_stats().get('x509_ca', 0) > 0:
        return ctx
    candidates = []
    try:
        import certifi  # type: ignore
        candidates.append(certifi.where())
    except Exception:
        pass
    candidates.extend([
        '/etc/ssl/cert.pem',
        '/etc/ssl/certs/ca-certificates.crt',
        '/etc/pki/tls/certs/ca-bundle.crt',
    ])
    for path in candidates:
        if path and Path(path).is_file():
            try:
                ctx.load_verify_locations(cafile=path)
                if ctx.cert_store_stats().get('x509_ca', 0) > 0:
                    return ctx
            except OSError:
                continue
    return ctx


class Trust:
    def __init__(self, identity: Identity, directory: Path | None):
        self.identity = identity
        self.lock = threading.RLock()
        self.nonces = {}
        self.file = directory / 'trusted-v2.json' if directory else None
        self.entries = {}
        if self.file and self.file.exists():
            with self.file.open('rb') as src:
                raw = src.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ValueError('设备信任列表过大')
            data = json.loads(raw)
            if data['owner'] != identity.fingerprint:
                raise ValueError('设备身份变化，无法沿用旧信任列表')
            if not isinstance(data['peers'], list) or len(data['peers']) > 512:
                raise ValueError('设备信任列表无效')
            for row in data['peers']:
                if (not ID.fullmatch(row['device_id']) or not HEX.fullmatch(row['fingerprint'])
                        or row['device_id'] in self.entries or row['fingerprint'] == identity.fingerprint
                        or not _valid_name(row.get('device_name'))):
                    raise ValueError('设备信任列表损坏')
                self.entries[row['device_id']] = row

    def get(self, key):
        with self.lock:
            return self.entries.get(key, {}).copy()

    def peers(self):
        with self.lock:
            return [row.copy() for row in self.entries.values()]

    def update(self, key, info=None):
        if not ID.fullmatch(key):
            raise PairError('设备 ID 无效')
        with self.lock:
            entries = self.entries.copy()
            if info is None:
                entries.pop(key, None)
            else:
                fp = info['fingerprint']
                if key not in entries and len(entries) >= 512:
                    raise PairError('信任设备已达上限，请先移除不再使用的设备')
                if not _valid_name(info.get('device_name')):
                    raise PairError('设备名称无效')
                if not HEX.fullmatch(fp) or fp == self.identity.fingerprint or info['device_id'] != key:
                    raise PairError('设备身份无效')
                if key in entries and entries[key]['fingerprint'] != fp:
                    raise PairError('指纹已变更，请先撤销旧信任')
                entries[key] = dict(device_id=key, device_name=str(info['device_name'])[:128], fingerprint=fp)
            if self.file:
                atomic_json(self.file, dict(owner=self.identity.fingerprint, peers=list(entries.values())))
            self.entries = entries

    def issue(self):
        nonce = secrets.token_hex(32)
        with self.lock:
            now = time.monotonic()
            while self.nonces:
                first = next(iter(self.nonces))
                if len(self.nonces) < 1024 and self.nonces[first] > now:
                    break
                self.nonces.pop(first)
            self.nonces[nonce] = now + 90
        return nonce

    def consume_nonce(self, nonce: str) -> bool:
        if not HEX.fullmatch(nonce or ''):
            return False
        with self.lock:
            return self.nonces.pop(nonce, 0) > time.monotonic()

    def authenticate(self, headers, method, path):
        client = headers.get('X-LD-Id', '')
        nonce = headers.get('X-LD-Nonce', '')
        if not HEX.fullmatch(nonce) or not ID.fullmatch(client):
            return None
        with self.lock:
            peer = self.get(client)
            if not peer or self.nonces.pop(nonce, 0) <= time.monotonic():
                return None
        challenge = proof(self.identity.fingerprint, client, nonce, method, path)
        if Identity.verify(headers.get('X-LD-Cert', ''), peer['fingerprint'], challenge,
                           headers.get('X-LD-Signature', '')) and self.get(client) == peer:
            return peer
        return None


_POOL_LOCK = threading.Lock()
_POOL: dict[tuple[str, int, str], list[tuple[http.client.HTTPSConnection, float]]] = {}
_POOL_TTL = 20.0
_POOL_MAX_PER_KEY = 4


def _open_tls(host, port, timeout, expected):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    # Trust exactly the user-verified DER certificate, not a public Web PKI name.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx, blocksize=524288)
    conn.auto_open = False
    conn.connect()
    try:
        conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    actual = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
    if expected is not None and actual != expected:
        conn.close()
        raise PairError('设备证书已变化，已停止传输，请核对指纹')
    return conn, actual


def _acquire_pooled(host, port, timeout, expected):
    key = (host, port, expected)
    now = time.monotonic()
    with _POOL_LOCK:
        bucket = _POOL.get(key)
        while bucket:
            conn, exp = bucket.pop()
            if exp > now and conn.sock is not None:
                try:
                    conn.sock.settimeout(timeout)
                    return conn, True
                except OSError:
                    try:
                        conn.close()
                    except OSError:
                        pass
            else:
                try:
                    conn.close()
                except OSError:
                    pass
    conn, _ = _open_tls(host, port, timeout, expected)
    return conn, False


def _release_pooled(host, port, expected, conn):
    if conn is None or conn.sock is None:
        return
    key = (host, port, expected)
    with _POOL_LOCK:
        bucket = _POOL.setdefault(key, [])
        if len(bucket) < _POOL_MAX_PER_KEY:
            bucket.append((conn, time.monotonic() + _POOL_TTL))
            return
    try:
        conn.close()
    except OSError:
        pass


@contextmanager
def _connect(host, port, timeout, expected):
    conn, actual = _open_tls(host, port, timeout, expected)
    try:
        yield conn, actual
    finally:
        conn.close()


def read_json(resp, limit=4*1024*1024):
    if resp.status in (401, 403):
        raise PairError('对方还未信任本机，请在对方设备上核对并信任本机指纹')
    if resp.status != 200:
        raise ValueError(f'对方未接受请求（{resp.status}）')
    if resp.length is not None and resp.length > limit:
        raise ValueError('响应过大')
    raw = resp.read(limit + 1)
    if resp.length:
        raise ValueError('响应内容不完整')
    if len(raw) > limit:
        raise ValueError('响应过大')
    try:
        data = json.loads(raw.decode('utf-8'))
        json.dumps(data, ensure_ascii=False, allow_nan=False).encode('utf-8')
    except (ValueError, RecursionError) as exc:
        raise ValueError('无效的响应内容') from exc
    if not isinstance(data, dict):
        raise ValueError('无效的响应')
    return data


def inspect_endpoint(host: str, port: int, timeout: float = 4.0, *, advertise=None):
    with _connect(host, port, timeout, None) as (conn, fp):
        headers = {'Connection': 'close'}
        if advertise and ID.fullmatch(advertise):
            headers['X-LD-Discover'] = advertise
        conn.request('GET', '/api/info', headers=headers)
        with conn.getresponse() as resp:
            info = read_json(resp, 16384)
        if (info.get('secure') is not True or info.get('fingerprint') != fp or
                not isinstance(info.get('device_id'), str) or not ID.fullmatch(info['device_id'])
                or not _valid_name(info.get('device_name'))):
            raise PairError('对方不是兼容的加密设备，请升级至 2.2')
        return info


@contextmanager
def request(state, peer, expected, method, path, headers=None, body=None):
    target = peer['ip'], peer['port']
    def check():
        if not expected or state.trust.get(peer['device_id']).get('fingerprint') != expected:
            raise PairError('请先验证并信任对方设备')
    check()

    # Step 1: get one-time nonce (reusing warm pooled TLS 1.3 connection when available)
    conn, from_pool = _acquire_pooled(*target, 6, expected)
    try:
        try:
            conn.request('GET', '/api/challenge', headers={'Connection': 'keep-alive'})
            with conn.getresponse() as resp:
                nonce = read_json(resp, 4096)['nonce']
                keep_for_step2 = not resp.will_close
        except (http.client.HTTPException, OSError):
            try:
                conn.close()
            except OSError:
                pass
            if not from_pool:
                raise
            conn, _ = _open_tls(*target, 6, expected)
            conn.request('GET', '/api/challenge', headers={'Connection': 'keep-alive'})
            with conn.getresponse() as resp:
                nonce = read_json(resp, 4096)['nonce']
                keep_for_step2 = not resp.will_close
    except BaseException:
        try:
            conn.close()
        except OSError:
            pass
        raise

    if not HEX.fullmatch(nonce):
        try:
            conn.close()
        except OSError:
            pass
        raise PairError('无效的身份挑战')

    if not keep_for_step2:
        try:
            conn.close()
        except OSError:
            pass
        conn, _ = _open_tls(*target, 10, expected)

    # Step 2: send signed request on the same warm TLS 1.3 connection
    client = state.config.device_id
    identity = state.trust.identity
    reusable = False
    try:
        check()
        conn.sock.settimeout(180)
        hdr = dict(headers or {})
        hdr.update({
            'Connection': 'keep-alive',
            'X-LD-Id': client,
            'X-LD-Cert': identity.certificate,
            'X-LD-Nonce': nonce,
            'X-LD-Signature': identity.sign(proof(expected, client, nonce, method, path)),
        })
        conn.request(method, path, body=body, headers=hdr)
        with conn.getresponse() as response:
            yield response
            reusable = (response.status == 200 and not response.will_close and response.isclosed())
    finally:
        if reusable:
            _release_pooled(*target, expected, conn)
        else:
            try:
                conn.close()
            except OSError:
                pass
