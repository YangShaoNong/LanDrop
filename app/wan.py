"""Cross-Internet (WAN) P2P direct + zero-knowledge relay engine for LanDrop 3.0.

Implements LanDrop-WAN-v2:
- Zero-server UDP P2P direct connection via LDP2P-... tickets (STUN + IPv6 + ECDH + ECDSA)
- Short-code (LD-XXXX-XXXX) signaling with automatic 3.5s UDP hole punching and
  seamless fallback to encrypted binary relay frames
- Full backward compatibility with v1 send_encrypted / poll_encrypted envelopes
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import platform
import secrets
import shutil
import ssl
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import wan_p2p as p2p
from .identity import Identity
from .storage import (
    CONFLICT_POLICIES,
    DISK_RESERVE_BYTES,
    check_disk_space,
    publish_from_path,
    sanitize_rel_path,
    target_exists,
)

DEFAULT_RELAY_URL = ''
CODE_TTL_SECONDS = 600
ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
WAN_PARTIAL_DIR_NAME = '.landrop-wan-partial'
WAN_CHUNK_SIZE = 256 * 1024  # 256 KiB logical chunk size
DEFAULT_P2P_TIMEOUT_S = 3.5
P2P_KEEPALIVE_TIMEOUT_S = 30.0
P2P_PROBE_CANDIDATES_AFTER_S = 6.0
MANUAL_P2P_PUNCH_TIMEOUT_S = 120.0


def _gen_code() -> str:
    p1 = ''.join(secrets.choice(ALPHABET) for _ in range(4))
    p2 = ''.join(secrets.choice(ALPHABET) for _ in range(4))
    return f'LD-{p1}-{p2}'


def derive_room_key(code: str) -> Tuple[str, bytes]:
    """Derive an opaque room_id (sent to relay) and a 256-bit E2E AES key (never leaves device)."""
    norm = code.strip().upper()
    room_id = hashlib.sha256(f'landrop-wan-room:{norm}'.encode('utf-8')).hexdigest()[:32]
    key = hashlib.sha256(f'landrop-wan-e2e-key:{norm}'.encode('utf-8')).digest()
    return room_id, key


def derive_signal_room(code: str) -> str:
    norm = code.strip().upper()
    return hashlib.sha256(f'landrop-wan-sig:{norm}'.encode('utf-8')).hexdigest()[:32]


def encrypt_envelope(key: bytes, payload: Dict[str, Any]) -> Dict[str, str]:
    nonce = os.urandom(12)
    raw = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    ct = AESGCM(key).encrypt(nonce, raw, b'LanDrop-WAN-v1')
    return {
        'nonce': base64.b64encode(nonce).decode('ascii'),
        'ciphertext': base64.b64encode(ct).decode('ascii'),
    }


def decrypt_envelope(key: bytes, env: Dict[str, Any]) -> Dict[str, Any]:
    nonce = base64.b64decode(str(env['nonce']), validate=True)
    ct = base64.b64decode(str(env['ciphertext']), validate=True)
    raw = AESGCM(key).decrypt(nonce, ct, b'LanDrop-WAN-v1')
    data = json.loads(raw.decode('utf-8'))
    if not isinstance(data, dict):
        raise ValueError('无效的密文载荷')
    return data


def _http_request(
    url: str,
    method: str = 'GET',
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
) -> Tuple[int, bytes]:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or '127.0.0.1'
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    path = parsed.path or '/'
    if parsed.query:
        path += '?' + parsed.query
    hdrs = dict(headers or {})
    if parsed.scheme == 'https':
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read(4 * 1024 * 1024)
        return resp.status, data
    finally:
        try:
            conn.close()
        except Exception:
            pass


class _PendingHandshake:
    def __init__(
        self,
        session_id: str,
        priv: Any,
        pub_b64u: str,
        *,
        expected_fp: str = '',
        peer_id: str = '',
        peer_name: str = '',
        peer_os: str = '',
        peer_pub: str = '',
        peer_endpoints: Optional[List[Tuple[str, int]]] = None,
        relay_room: str = '',
        relay_url: str = '',
        relay_token: str = '',
        p2p_timeout: float = DEFAULT_P2P_TIMEOUT_S,
        fallback_to_relay: bool = False,
        manual_timeout: float = MANUAL_P2P_PUNCH_TIMEOUT_S,
    ) -> None:
        self.session_id = session_id
        self.sid_bytes = p2p.sid_to_bytes(session_id)
        self.priv = priv
        self.pub_b64u = pub_b64u
        self.expected_fp = expected_fp.lower()
        self.peer_id = peer_id
        self.peer_name = peer_name
        self.peer_os = peer_os
        self.peer_pub = peer_pub
        self.peer_endpoints: List[Tuple[str, int]] = list(peer_endpoints or [])
        self.relay_room = relay_room
        self.relay_url = relay_url
        self.relay_token = relay_token
        self.p2p_timeout = p2p_timeout
        self.fallback_to_relay = fallback_to_relay
        self.manual_timeout = manual_timeout
        self.created_at = time.monotonic()
        self.connected = threading.Event()
        self.cancelled = threading.Event()


class _InboundUpload:
    def __init__(
        self,
        upload_id: str,
        rel_path: str,
        size: int,
        sha256: str,
        conflict: str,
        part_path: Path,
        meta_path: Path,
        chunk_size: int = WAN_CHUNK_SIZE,
    ) -> None:
        self.upload_id = upload_id
        self.rel_path = rel_path
        self.size = size
        self.sha256 = sha256.lower()
        self.conflict = conflict
        self.part_path = part_path
        self.meta_path = meta_path
        self.chunk_size = chunk_size
        self.lock = threading.Lock()
        self.written_bytes = 0
        self.received_chunks: set[int] = set()
        self.started_at = time.monotonic()


class _WanSession:
    def __init__(
        self,
        manager: 'WanManager',
        session_id: str,
        key: bytes,
        peer_id: str,
        peer_name: str,
        peer_os: str,
        peer_fp: str,
        peer_cert: str,
        transport: str,
        remote_addr: Optional[Tuple[str, int]] = None,
        remote_is_v6: bool = False,
        relay_room: str = '',
        relay_url: str = '',
        relay_token: str = '',
        local_pub_b64u: str = '',
        candidate_addrs: Optional[List[Tuple[str, int]]] = None,
    ) -> None:
        self.manager = manager
        self.session_id = session_id
        self.sid_bytes = p2p.sid_to_bytes(session_id)
        self.key = key
        self.peer_id = peer_id
        self.peer_name = peer_name
        self.peer_os = peer_os
        self.peer_fp = peer_fp.lower()
        self.peer_cert = peer_cert
        self.transport = transport  # 'p2p' | 'relay'
        self.remote_addr = remote_addr
        self.remote_is_v6 = remote_is_v6
        self.relay_room = relay_room
        self.relay_url = relay_url
        self.relay_token = relay_token
        self.local_pub_b64u = local_pub_b64u
        self._candidates_lock = threading.Lock()
        self.candidate_addrs: List[Tuple[str, int]] = []
        if candidate_addrs:
            self.add_candidates(candidate_addrs)
        self.connected_at = time.time()
        now_mono = time.monotonic()
        self.last_seen = now_mono
        self.last_rx_at = now_mono
        self.rtt_ms = 0
        self.closed = threading.Event()

        self._rpc_lock = threading.Lock()
        self._pending_rpc: Dict[str, Tuple[threading.Event, List[Optional[Dict[str, Any]]]]] = {}
        self._inbound_uploads: Dict[str, _InboundUpload] = {}
        self._uploads_lock = threading.Lock()
        self._relay_seq = 0
        self._relay_seq_lock = threading.Lock()
        self._relay_recv_thread: Optional[threading.Thread] = None

        self.channel = p2p.ReliableChannel(
            key=key,
            sid_bytes=self.sid_bytes,
            send_raw=self._send_udp_raw,
            on_deliver=self._on_deliver,
        )

    def add_candidates(self, addrs: List[Tuple[str, int]]) -> List[Tuple[str, int]]:
        added: List[Tuple[str, int]] = []
        with self._candidates_lock:
            for addr in addrs:
                if addr not in self.candidate_addrs and len(self.candidate_addrs) < 12:
                    self.candidate_addrs.append(addr)
                    added.append(addr)
        return added

    def snapshot_candidates(self) -> List[Tuple[str, int]]:
        with self._candidates_lock:
            return list(self.candidate_addrs)

    def mark_rx(self) -> None:
        now = time.monotonic()
        self.last_seen = now
        self.last_rx_at = now

    def _send_udp_raw(self, pkt: bytes) -> None:
        if self.remote_addr and self.manager._udp:
            self.manager._udp.send_to(pkt, self.remote_addr, is_v6=self.remote_is_v6)

    def _relay_headers(self, content_type: str = '') -> Dict[str, str]:
        hdrs: Dict[str, str] = {}
        if content_type:
            hdrs['Content-Type'] = content_type
        if self.relay_token:
            hdrs['X-Relay-Token'] = self.relay_token
        return hdrs

    def _send_relay_frame(self, kind: int, body: bytes) -> None:
        if not self.relay_url or not self.relay_room:
            raise ConnectionError('跨公网中继未就绪')
        with self._relay_seq_lock:
            seq = self._relay_seq
            self._relay_seq += 1
        pkt = p2p.pack_enc_data(self.key, self.sid_bytes, seq, kind, body)
        url = f'{self.relay_url}/room/{self.relay_room}/frame?sender={urllib.parse.quote(self.manager._state.config.device_id)}'
        for attempt in range(4):
            if self.closed.is_set():
                raise ConnectionError('会话已断开')
            status, _ = _http_request(url, 'POST', pkt, self._relay_headers('application/octet-stream'), timeout=15.0)
            if status == 200:
                return
            if status == 429:
                time.sleep(0.15 * (attempt + 1))
                continue
            if status == 401:
                raise PermissionError('中继节点鉴权失败，请检查访问令牌')
            raise ConnectionError(f'中继转发失败（HTTP {status}）')
        raise ConnectionError('中继缓冲繁忙，请稍后重试')

    def start_relay_receiver(self) -> None:
        if self._relay_recv_thread and self._relay_recv_thread.is_alive():
            return
        t = threading.Thread(target=self._relay_poll_loop, name=f'landrop-wan-rx-{self.peer_id[:8]}', daemon=True)
        self._relay_recv_thread = t
        t.start()

    def _relay_poll_loop(self) -> None:
        dev_id = urllib.parse.quote(self.manager._state.config.device_id)
        url = f'{self.relay_url}/room/{self.relay_room}/frame?receiver={dev_id}&wait=10'
        while not self.closed.is_set() and not self.manager._stop.is_set():
            if self.transport != 'relay':
                break
            try:
                status, data = _http_request(url, 'GET', headers=self._relay_headers(), timeout=14.0)
                if status == 204:
                    continue
                if status != 200:
                    time.sleep(0.5)
                    continue
                self.last_seen = time.monotonic()
                pos = 0
                while pos + 4 <= len(data):
                    (flen,) = struct.unpack('>I', data[pos:pos + 4])
                    pos += 4
                    if flen <= 0 or pos + flen > len(data):
                        break
                    frame = data[pos:pos + flen]
                    pos += flen
                    parsed = p2p.unpack_enc_data(self.key, frame)
                    if parsed and parsed[0] == self.sid_bytes:
                        _, _, kind, body = parsed
                        self._on_deliver(kind, body)
            except Exception:
                if self.closed.is_set() or self.manager._stop.is_set():
                    break
                time.sleep(0.5)

    def send_ctrl(self, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        if self.transport == 'p2p':
            self.channel.send(p2p.KIND_CTRL_JSON, raw)
        else:
            self._send_relay_frame(p2p.KIND_CTRL_JSON, raw)

    def rpc(self, payload: Dict[str, Any], timeout: float = 15.0) -> Dict[str, Any]:
        req_id = secrets.token_hex(6)
        payload = dict(payload, req_id=req_id)
        ev = threading.Event()
        holder: List[Optional[Dict[str, Any]]] = [None]
        with self._rpc_lock:
            self._pending_rpc[req_id] = (ev, holder)
        try:
            self.send_ctrl(payload)
            if not ev.wait(timeout=timeout):
                raise TimeoutError('等待对方确认超时（P2P 链路无响应，可能受对称 NAT、代理 TUN 或网络切换影响）')
            resp = holder[0] or {'ok': False, 'error': '无响应'}
            if resp.get('ok') is False:
                status = int(resp.get('status') or 400)
                err = str(resp.get('error') or '对方拒绝请求')
                raise _WanRpcError(err, status)
            return resp
        finally:
            with self._rpc_lock:
                self._pending_rpc.pop(req_id, None)

    def send_file_bytes(self, upload_id: str, offset: int, raw: bytes) -> None:
        step = p2p.UDP_SLICE_MAX if self.transport == 'p2p' else p2p.RELAY_SLICE_MAX
        if not raw:
            return
        for pos in range(0, len(raw), step):
            chunk = raw[pos:pos + step]
            body = p2p.pack_file_slice(upload_id, offset + pos, chunk)
            if self.transport == 'p2p':
                self.channel.send(p2p.KIND_FILE_SLICE, body)
            else:
                self._send_relay_frame(p2p.KIND_FILE_SLICE, body)

    def _reply(self, req_id: Optional[str], kind_type: str, data: Dict[str, Any]) -> None:
        if not req_id:
            return
        msg = dict(data, type=kind_type, req_id=req_id)
        threading.Thread(target=self._safe_send_ctrl, args=(msg,), daemon=True).start()

    def _safe_send_ctrl(self, msg: Dict[str, Any]) -> None:
        try:
            self.send_ctrl(msg)
        except Exception:
            pass

    def _is_trusted(self) -> bool:
        rec = self.manager._state.trust.get(self.peer_id)
        return bool(rec and rec.get('fingerprint') == self.peer_fp)

    def _on_deliver(self, kind: int, body: bytes) -> None:
        self.last_seen = time.monotonic()
        if kind == p2p.KIND_CTRL_JSON:
            try:
                msg = json.loads(body.decode('utf-8'))
            except Exception:
                return
            if not isinstance(msg, dict):
                return
            mtype = msg.get('type', '')
            if mtype.endswith('_ack'):
                req_id = str(msg.get('req_id') or '')
                with self._rpc_lock:
                    waiter = self._pending_rpc.get(req_id)
                if waiter is not None:
                    waiter[1][0] = msg
                    waiter[0].set()
                return
            if mtype == 'bye':
                self.manager.disconnect(self.peer_id, notify=False)
                return
            self._handle_inbound_ctrl(mtype, msg)
        elif kind == p2p.KIND_FILE_SLICE:
            if not self._is_trusted():
                return
            parsed = p2p.unpack_file_slice(body)
            if parsed is None:
                return
            uid_hex, offset, raw = parsed
            self._handle_file_slice(uid_hex, offset, raw)

    def _handle_inbound_ctrl(self, mtype: str, msg: Dict[str, Any]) -> None:
        if mtype == 'ping':
            return
        req_id = msg.get('req_id')
        if not self._is_trusted():
            self._reply(req_id, f'{mtype}_ack', {'ok': False, 'status': 403, 'error': '对方还未信任本机，请在对方设备核对并信任本机指纹'})
            return
        if mtype == 'auth_check':
            self._reply(req_id, 'auth_check_ack', {'ok': True})
        elif mtype == 'text':
            text = str(msg.get('text') or '')
            if not text.strip():
                self._reply(req_id, 'text_ack', {'ok': False, 'status': 400, 'error': '消息不能为空'})
                return
            self.manager._state.add_message(
                text=text,
                sender=self.peer_name,
                direction='received',
                peer_id=self.peer_id,
                peer_name=self.peer_name,
            )
            self._reply(req_id, 'text_ack', {'ok': True})
        elif mtype == 'file_init':
            self._handle_file_init(req_id, msg)
        elif mtype == 'file_complete':
            threading.Thread(target=self._handle_file_complete, args=(req_id, msg), daemon=True).start()
        elif mtype == 'file_cancel':
            self._handle_file_cancel(req_id, msg)

    def _wan_partial_dir(self) -> Path:
        root = Path(self.manager._state.config.download_dir).resolve()
        pdir = root / WAN_PARTIAL_DIR_NAME
        pdir.mkdir(parents=True, exist_ok=True)
        return pdir

    def _handle_file_init(self, req_id: Optional[str], msg: Dict[str, Any]) -> None:
        try:
            raw_rel = str(msg.get('rel_path') or msg.get('filename') or 'file.bin')
            rel = sanitize_rel_path(raw_rel)
            size = int(msg.get('size') or 0)
            sha256 = str(msg.get('sha256') or '').lower()
            conflict = str(msg.get('conflict') or 'rename')
            if size < 0 or len(sha256) != 64 or conflict not in CONFLICT_POLICIES:
                raise ValueError('无效的文件元数据')
            root = Path(self.manager._state.config.download_dir).resolve()
            root.mkdir(parents=True, exist_ok=True)
            if conflict == 'skip' and target_exists(root, rel):
                self.manager._state.add_history({
                    'direction': 'received',
                    'filename': rel.name,
                    'rel_path': rel.as_posix(),
                    'size': size,
                    'size_text': f'{size} B',
                    'peer': self.peer_name,
                    'peer_id': self.peer_id,
                    'speed_mbps': 0.0,
                    'sha256': sha256[:16],
                    'verified': False,
                    'skipped': True,
                })
                self._reply(req_id, 'file_init_ack', {
                    'ok': True,
                    'upload_id': hashlib.sha256(f'{self.peer_id}|{sha256}|{size}|{rel.as_posix()}'.encode()).hexdigest()[:32],
                    'chunk_size': WAN_CHUNK_SIZE,
                    'total_chunks': 0 if size == 0 else (size + WAN_CHUNK_SIZE - 1) // WAN_CHUNK_SIZE,
                    'received_chunks': [],
                    'received_bytes': size,
                    'skipped': True,
                })
                return
            check_disk_space(root, size, DISK_RESERVE_BYTES)
            upload_id = hashlib.sha256(f'{self.peer_id}|{sha256}|{size}|{rel.as_posix()}'.encode('utf-8')).hexdigest()[:32]
            pdir = self._wan_partial_dir()
            part_path = pdir / f'{upload_id}.part'
            meta_path = pdir / f'{upload_id}.meta'
            with self._uploads_lock:
                up = self._inbound_uploads.get(upload_id)
                if up is None:
                    up = _InboundUpload(upload_id, rel.as_posix(), size, sha256, conflict, part_path, meta_path)
                    if meta_path.is_file() and part_path.is_file():
                        try:
                            saved = json.loads(meta_path.read_text('utf-8'))
                            if saved.get('sha256') == sha256 and int(saved.get('size', -1)) == size:
                                up.received_chunks = {int(i) for i in saved.get('received_chunks', []) if isinstance(i, int)}
                                up.written_bytes = min(size, len(up.received_chunks) * WAN_CHUNK_SIZE)
                        except Exception:
                            pass
                    if not part_path.exists():
                        with part_path.open('wb') as f:
                            f.truncate(size)
                    self._inbound_uploads[upload_id] = up
            total_chunks = 0 if size == 0 else (size + WAN_CHUNK_SIZE - 1) // WAN_CHUNK_SIZE
            self._reply(req_id, 'file_init_ack', {
                'ok': True,
                'upload_id': upload_id,
                'chunk_size': WAN_CHUNK_SIZE,
                'total_chunks': total_chunks,
                'received_chunks': sorted(up.received_chunks),
                'received_bytes': up.written_bytes,
                'skipped': False,
            })
        except OSError as exc:
            self._reply(req_id, 'file_init_ack', {'ok': False, 'status': 507, 'error': str(exc)})
        except Exception as exc:
            self._reply(req_id, 'file_init_ack', {'ok': False, 'status': 400, 'error': str(exc)})

    def _handle_file_slice(self, upload_id: str, offset: int, raw: bytes) -> None:
        with self._uploads_lock:
            up = self._inbound_uploads.get(upload_id)
        if up is None:
            return
        with up.lock:
            if offset < 0 or offset + len(raw) > up.size:
                return
            with up.part_path.open('r+b') as f:
                f.seek(offset)
                f.write(raw)
            up.written_bytes = min(up.size, max(up.written_bytes, offset + len(raw)))
            cidx = offset // up.chunk_size
            chunk_end = min(up.size, (cidx + 1) * up.chunk_size)
            if offset + len(raw) >= chunk_end:
                up.received_chunks.add(cidx)
                try:
                    up.meta_path.write_text(json.dumps({
                        'sha256': up.sha256,
                        'size': up.size,
                        'rel_path': up.rel_path,
                        'received_chunks': sorted(up.received_chunks),
                    }), 'utf-8')
                except OSError:
                    pass

    def _handle_file_complete(self, req_id: Optional[str], msg: Dict[str, Any]) -> None:
        upload_id = str(msg.get('upload_id') or '')
        with self._uploads_lock:
            up = self._inbound_uploads.get(upload_id)
        if up is None:
            self._reply(req_id, 'file_complete_ack', {'ok': False, 'status': 404, 'error': '未找到上传会话'})
            return
        try:
            with up.lock:
                if not up.part_path.is_file():
                    raise ValueError('临时文件缺失')
                with up.part_path.open('r+b') as f:
                    f.flush()
                    os.fsync(f.fileno())
                h = hashlib.sha256()
                actual_size = 0
                with up.part_path.open('rb') as f:
                    while True:
                        blk = f.read(256 * 1024)
                        if not blk:
                            break
                        h.update(blk)
                        actual_size += len(blk)
                digest = h.hexdigest()
                if actual_size != up.size or digest != up.sha256:
                    raise ValueError('文件 SHA-256 校验不一致')
                root = Path(self.manager._state.config.download_dir).resolve()
                dest, skipped = publish_from_path(up.part_path, root, sanitize_rel_path(up.rel_path), up.conflict)
                up.meta_path.unlink(missing_ok=True)
                up.part_path.unlink(missing_ok=True)
            with self._uploads_lock:
                self._inbound_uploads.pop(upload_id, None)
            elapsed = max(time.monotonic() - up.started_at, 0.001)
            entry = self.manager._state.add_history({
                'direction': 'received',
                'filename': dest.name,
                'rel_path': dest.relative_to(root).as_posix(),
                'saved_to': str(dest),
                'size': up.size,
                'size_text': f'{up.size} B',
                'peer': self.peer_name,
                'peer_id': self.peer_id,
                'speed_mbps': round(up.size / 1048576 / elapsed, 2),
                'sha256': digest[:16],
                'verified': True,
                'skipped': skipped,
            })
            public_entry = {k: v for k, v in entry.items() if k != 'saved_to'}
            self._reply(req_id, 'file_complete_ack', {'ok': True, 'sha256': digest, 'skipped': skipped, 'entry': public_entry})
        except Exception as exc:
            self._reply(req_id, 'file_complete_ack', {'ok': False, 'status': 400, 'error': str(exc)})

    def _handle_file_cancel(self, req_id: Optional[str], msg: Dict[str, Any]) -> None:
        upload_id = str(msg.get('upload_id') or '')
        with self._uploads_lock:
            up = self._inbound_uploads.pop(upload_id, None)
        if up is not None:
            up.part_path.unlink(missing_ok=True)
            up.meta_path.unlink(missing_ok=True)
        self._reply(req_id, 'file_cancel_ack', {'ok': True})

    def close(self, notify: bool = False) -> None:
        if self.closed.is_set():
            return
        if notify:
            for attempt in range(2):
                try:
                    self.send_ctrl({'type': 'bye'})
                except Exception:
                    break
                if self.transport == 'p2p' and attempt == 0:
                    time.sleep(0.04)
        self.closed.set()
        self.channel.close()
        with self._rpc_lock:
            for ev, holder in self._pending_rpc.values():
                holder[0] = {'ok': False, 'status': 502, 'error': '会话已断开'}
                ev.set()
            self._pending_rpc.clear()

    def to_peer_dict(self) -> Dict[str, Any]:
        return {
            'device_id': self.peer_id,
            'device_name': self.peer_name,
            'ip': f'{"P2P" if self.transport == "p2p" else "中继"}' + (f' · {self.rtt_ms}ms' if self.transport == 'p2p' and self.rtt_ms > 0 else ''),
            'port': 0,
            'url': f'wan://{self.peer_id}',
            'os': self.peer_os or 'Unknown',
            'secure': True,
            'fingerprint': self.peer_fp,
            'fingerprint_verified': True,
            'source': 'wan',
            'mode': 'wan',
            'wan_transport': self.transport,
            'wan_rtt_ms': self.rtt_ms,
            'online': not self.closed.is_set(),
            'last_seen': time.time(),
        }

    def to_status_dict(self) -> Dict[str, Any]:
        return {
            'session_id': self.session_id,
            'device_id': self.peer_id,
            'device_name': self.peer_name,
            'os': self.peer_os,
            'transport': self.transport,
            'rtt_ms': self.rtt_ms,
            'connected_at': self.connected_at,
            'trusted': self._is_trusted(),
        }


class _WanRpcError(ValueError):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


class WanManager:
    """Manages STUN/IPv6 discovery, zero-server P2P tickets, short-code signaling, and WAN sessions."""

    def __init__(self, state: Any) -> None:
        self._state = state
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._code = _gen_code()
        self._code_expires = time.time() + CODE_TTL_SECONDS
        self._relay_ok = False
        self._latency_ms = 0
        self._nat_info: Dict[str, Any] = {
            'nat_type': 'unknown',
            'stun_ok': False,
            'ipv6_ok': False,
            'ipv6_stun_ok': False,
            'proxy_tun': False,
            'public_endpoints': [],
            'endpoints': [],
            'port4': 0,
            'port6': 0,
        }
        self._nat_probed_at: float = 0.0
        self._last_punch_error: str = ''
        self._udp: Optional[p2p.UdpP2PNode] = None
        self._pending: Dict[str, _PendingHandshake] = {}
        self._sessions_by_sid: Dict[bytes, _WanSession] = {}
        self._sessions_by_peer: Dict[str, _WanSession] = {}
        self._legacy_sessions: Dict[str, Dict[str, Any]] = {}
        self._outbound_uploads: Dict[str, Tuple[str, str, int, int, str, int]] = {}  # upload_id -> (peer_id, ...)
        self._last_invite_ticket = ''
        self._last_reply_ticket = ''
        self._tick_thread: Optional[threading.Thread] = None
        self._watcher_thread: Optional[threading.Thread] = None
        self._watcher_gen = 0

    @property
    def relay_url(self) -> str:
        return str(getattr(self._state.config, 'wan_relay_url', '') or '').strip().rstrip('/')

    @property
    def relay_token(self) -> str:
        return str(getattr(self._state.config, 'wan_relay_token', '') or '').strip()

    def _ensure_udp(self) -> p2p.UdpP2PNode:
        with self._lock:
            if self._udp is None:
                self._udp = p2p.UdpP2PNode(
                    on_punch=self._on_punch_packet,
                    on_session_packet=self._on_session_packet,
                )
            if self._tick_thread is None or not self._tick_thread.is_alive():
                t = threading.Thread(target=self._tick_loop, name='landrop-wan-tick', daemon=True)
                self._tick_thread = t
                t.start()
            return self._udp

    def _tick_once(self, now: Optional[float] = None, send_ping: bool = True) -> None:
        if now is None:
            now = time.monotonic()
        with self._lock:
            sessions = list(self._sessions_by_peer.values())
        expired: List[_WanSession] = []
        for sess in sessions:
            if sess.closed.is_set() or sess.transport != 'p2p':
                continue
            if now - sess.last_rx_at >= P2P_KEEPALIVE_TIMEOUT_S:
                expired.append(sess)
                continue
            sess.channel.tick()
            if send_ping and self._udp:
                ts_ms = int(time.time() * 1000)
                pkt = p2p.pack_ping(p2p.TYPE_PING, sess.sid_bytes, ts_ms)
                if sess.remote_addr:
                    self._udp.send_to(pkt, sess.remote_addr, is_v6=sess.remote_is_v6)
                if now - sess.last_rx_at >= P2P_PROBE_CANDIDATES_AFTER_S:
                    for cand in sess.snapshot_candidates()[:6]:
                        if cand != sess.remote_addr:
                            self._udp.send_to(pkt, cand)
        if expired:
            with self._lock:
                actually_expired: List[_WanSession] = []
                for sess in expired:
                    if self._sessions_by_peer.get(sess.peer_id) is sess:
                        self._sessions_by_peer.pop(sess.peer_id, None)
                    if self._sessions_by_sid.get(sess.sid_bytes) is sess:
                        self._sessions_by_sid.pop(sess.sid_bytes, None)
                    actually_expired.append(sess)
            for sess in actually_expired:
                self._state.diag_log.add('wan', f'P2P keepalive timeout for {sess.peer_id[:8]}; closed stale session')
                sess.close(notify=False)

    def _tick_loop(self) -> None:
        last_ping = time.monotonic()
        while not self._stop.is_set():
            time.sleep(0.025)
            now = time.monotonic()
            do_ping = (now - last_ping) >= p2p.PING_INTERVAL_S
            self._tick_once(now=now, send_ping=do_ping)
            if do_ping:
                last_ping = now

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            self._watcher_gen += 1
            for hs in self._pending.values():
                hs.cancelled.set()
            self._pending.clear()
            sessions = list(self._sessions_by_peer.values())
            self._sessions_by_peer.clear()
            self._sessions_by_sid.clear()
            udp = self._udp
            self._udp = None
        for s in sessions:
            s.close(notify=False)
        if udp:
            udp.stop()

    def probe_network(self, servers: Optional[Tuple[Tuple[str, int], ...]] = None, timeout: float = 2.0) -> Dict[str, Any]:
        udp = self._ensure_udp()
        info = udp.probe_stun(servers=servers or p2p.STUN_SERVERS, timeout=timeout)
        with self._lock:
            self._nat_info = info
            self._nat_probed_at = time.monotonic()
        self._state.diag_log.add('wan', f"STUN probe nat={info['nat_type']} stun_ok={info['stun_ok']} ipv6={info['ipv6_ok']} proxy_tun={bool(info.get('proxy_tun'))}")
        return self.status()

    def _current_endpoints(self, udp: p2p.UdpP2PNode) -> List[str]:
        with self._lock:
            cached = list(self._nat_info.get('endpoints') or [])
        if cached:
            return cached
        return p2p.gather_local_endpoints(udp.port4, udp.port6)

    def _make_ticket(self, session_id: str, pub_b64u: str, eps: List[str], nat_type: str) -> str:
        payload = {
            'v': 2,
            's': session_id,
            'id': self._state.config.device_id,
            'n': self._state.config.device_name,
            'o': platform.system(),
            'f': self._state.trust.identity.fingerprint,
            'k': pub_b64u,
            'e': eps,
            'nat': nat_type,
        }
        return p2p.encode_ticket(payload)

    def _build_punch_packet(self, msg_type: int, session_id: str, pub_b64u: str) -> bytes:
        ident = self._state.trust.identity
        cfg = self._state.config
        transcript = p2p.identity_sign_transcript(session_id, pub_b64u, cfg.device_id)
        sig = ident.sign(transcript)
        return p2p.pack_punch(msg_type, {
            's': session_id,
            'id': cfg.device_id,
            'n': cfg.device_name,
            'o': platform.system(),
            'f': ident.fingerprint,
            'c': ident.certificate,
            'k': pub_b64u,
            'sig': sig,
        })

    def _prune_stale_pending_locked(self, now_mono: float) -> None:
        for sid, hs in list(self._pending.items()):
            if not hs.connected.is_set() and (now_mono - hs.created_at) > 180.0:
                hs.cancelled.set()
                self._pending.pop(sid, None)

    def create_p2p_invite(self, run_stun: bool = True) -> Dict[str, Any]:
        udp = self._ensure_udp()
        now_mono = time.monotonic()
        with self._lock:
            self._prune_stale_pending_locked(now_mono)
            self._last_punch_error = ''
            need_probe = run_stun and (
                not self._nat_info.get('stun_ok')
                or not self._nat_info.get('public_endpoints')
                or (now_mono - self._nat_probed_at) > 60.0
            )
        if need_probe:
            info = udp.probe_stun(timeout=2.0)
            with self._lock:
                self._nat_info = info
                self._nat_probed_at = time.monotonic()
        eps = self._current_endpoints(udp)
        with self._lock:
            nat_type = self._nat_info.get('nat_type', 'unknown')
        session_id = p2p.gen_session_id()
        priv, pub_b64u = p2p.generate_ephemeral_keypair()
        hs = _PendingHandshake(session_id, priv, pub_b64u)
        ticket = self._make_ticket(session_id, pub_b64u, eps, nat_type)
        with self._lock:
            self._pending[session_id] = hs
            self._last_invite_ticket = ticket
        self._state.diag_log.add('wan', f'created zero-server P2P invite ({len(eps)} endpoints)')
        return {
            'ok': True,
            'ticket': ticket,
            'session_id': session_id,
            'nat_type': nat_type,
            'endpoints': eps,
            'status': self.status(),
        }

    def connect_p2p_ticket(self, ticket_str: str, run_stun: bool = True, extra_endpoints: Optional[List[str]] = None) -> Dict[str, Any]:
        data = p2p.decode_ticket(ticket_str)
        session_id = data['s'].lower()
        peer_id = data['id']
        if peer_id == self._state.config.device_id:
            raise ValueError('不能连接本机自己')
        parsed_eps: List[Tuple[str, int]] = []
        for ep in list(data.get('e', [])) + list(extra_endpoints or []):
            t = p2p.parse_endpoint(ep)
            if t and t not in parsed_eps:
                parsed_eps.append(t)

        sid_bytes = p2p.sid_to_bytes(session_id)
        udp = self._ensure_udp()
        with self._lock:
            self._prune_stale_pending_locked(time.monotonic())
            self._last_punch_error = ''
            active_sess = self._sessions_by_sid.get(sid_bytes)
        if (
            active_sess is not None
            and not active_sess.closed.is_set()
            and active_sess.peer_id == peer_id
            and active_sess.peer_fp == data['f'].lower()
        ):
            active_sess.add_candidates(parsed_eps)
            if active_sess.transport == 'p2p':
                ts_ms = int(time.time() * 1000)
                pkt = p2p.pack_ping(p2p.TYPE_PING, active_sess.sid_bytes, ts_ms)
                targets: List[Tuple[str, int]] = []
                if active_sess.remote_addr:
                    targets.append(active_sess.remote_addr)
                for cand in active_sess.snapshot_candidates()[:8]:
                    if cand not in targets:
                        targets.append(cand)
                for addr in targets:
                    udp.send_to(pkt, addr)
                threading.Thread(target=active_sess._safe_send_ctrl, args=({'type': 'ping'},), daemon=True).start()
            self._state.diag_log.add('wan', f'ignored duplicate P2P ticket for active session {session_id[:8]}')
            return {
                'ok': True,
                'stage': 'already_connected',
                'session_id': session_id,
                'peer_id': peer_id,
                'reply_ticket': '',
                'status': self.status(),
            }
        with self._lock:
            existing = self._pending.get(session_id)
        if existing is not None:
            # Step 2: A pasted B's reply ticket matching A's existing invite
            existing.expected_fp = data['f'].lower()
            existing.peer_id = peer_id
            existing.peer_name = data['n']
            existing.peer_os = str(data.get('o') or 'Unknown')
            existing.peer_pub = data['k']
            existing.peer_endpoints = parsed_eps
            self._start_punch_loop(existing)
            self._state.diag_log.add('wan', f'punching P2P reply to {peer_id[:8]} ({len(parsed_eps)} endpoints)')
            return {
                'ok': True,
                'stage': 'connecting',
                'session_id': session_id,
                'peer_id': peer_id,
                'reply_ticket': '',
                'status': self.status(),
            }

        # Step 1: B pasted A's invite ticket
        with self._lock:
            need_probe = run_stun and not self._nat_info.get('stun_ok') and not self._nat_info.get('ipv6_ok')
        if need_probe:
            info = udp.probe_stun(timeout=2.0)
            with self._lock:
                self._nat_info = info
                self._nat_probed_at = time.monotonic()
        eps = self._current_endpoints(udp)
        with self._lock:
            nat_type = self._nat_info.get('nat_type', 'unknown')
        priv, pub_b64u = p2p.generate_ephemeral_keypair()
        hs = _PendingHandshake(
            session_id,
            priv,
            pub_b64u,
            expected_fp=data['f'],
            peer_id=peer_id,
            peer_name=data['n'],
            peer_os=str(data.get('o') or 'Unknown'),
            peer_pub=data['k'],
            peer_endpoints=parsed_eps,
        )
        reply_ticket = self._make_ticket(session_id, pub_b64u, eps, nat_type)
        with self._lock:
            self._pending[session_id] = hs
            self._last_reply_ticket = reply_ticket
        self._start_punch_loop(hs)
        self._state.diag_log.add('wan', f'punching P2P ticket from {peer_id[:8]}')
        return {
            'ok': True,
            'stage': 'reply',
            'session_id': session_id,
            'peer_id': peer_id,
            'reply_ticket': reply_ticket,
            'status': self.status(),
        }

    def _start_punch_loop(self, hs: _PendingHandshake) -> None:
        t = threading.Thread(target=self._punch_worker, args=(hs,), name=f'landrop-punch-{hs.session_id[:6]}', daemon=True)
        t.start()

    def _punch_worker(self, hs: _PendingHandshake) -> None:
        udp = self._ensure_udp()
        pkt = self._build_punch_packet(p2p.TYPE_PUNCH_SYN, hs.session_id, hs.pub_b64u)
        started = time.monotonic()
        duration = hs.p2p_timeout if hs.fallback_to_relay else hs.manual_timeout
        deadline = started + duration
        while not self._stop.is_set() and not hs.connected.is_set() and not hs.cancelled.is_set():
            for addr in list(hs.peer_endpoints):
                udp.send_to(pkt, addr)
            now = time.monotonic()
            if now >= deadline:
                break
            if hs.fallback_to_relay:
                sleep_s = p2p.PUNCH_INTERVAL_S
            else:
                elapsed = now - started
                sleep_s = 0.20 if elapsed < 15.0 else (0.50 if elapsed < 45.0 else 1.00)
            time.sleep(min(sleep_s, max(0.02, deadline - now)))

        if not hs.connected.is_set() and not hs.cancelled.is_set() and not self._stop.is_set():
            if hs.fallback_to_relay and hs.relay_url and hs.relay_room and hs.peer_pub and hs.expected_fp:
                self._promote_relay_fallback(hs)
            else:
                with self._lock:
                    if self._pending.get(hs.session_id) is hs:
                        self._pending.pop(hs.session_id, None)
                    proxy_tun = bool(self._nat_info.get('proxy_tun'))
                    nat_type = self._nat_info.get('nat_type', 'unknown')
                    if proxy_tun:
                        reason = 'P2P 打洞超时：本机检测到代理 TUN（Fake-IP），可能拦截或分流了跨网 UDP；请关闭 TUN 后重试，或配置 HTTPS 中继'
                    elif nat_type == 'symmetric':
                        reason = 'P2P 打洞超时：本机为对称型 NAT，跨网 UDP 直连受限，建议改用同一 Wi-Fi、双侧 IPv6 或配置 HTTPS 中继'
                    else:
                        reason = 'P2P 打洞超时：未收到对方 UDP 响应，请确认双方已互贴口令、网络允许 UDP 直连或改用 HTTPS 中继'
                    self._last_punch_error = reason
                self._state.diag_log.add('wan', f'P2P punch timed out for {hs.peer_id[:8] or hs.session_id[:8]} ({len(hs.peer_endpoints)} endpoints)')

    def _promote_relay_fallback(self, hs: _PendingHandshake) -> None:
        with self._lock:
            if hs.connected.is_set() or hs.cancelled.is_set():
                return
            key = p2p.derive_session_key(
                hs.priv, hs.peer_pub, hs.session_id, self._state.trust.identity.fingerprint, hs.expected_fp
            )
            sess = _WanSession(
                manager=self,
                session_id=hs.session_id,
                key=key,
                peer_id=hs.peer_id,
                peer_name=hs.peer_name,
                peer_os=hs.peer_os,
                peer_fp=hs.expected_fp,
                peer_cert='',
                transport='relay',
                relay_room=hs.relay_room,
                relay_url=hs.relay_url,
                relay_token=hs.relay_token,
            )
            self._install_session_locked(sess)
            hs.connected.set()
            self._pending.pop(hs.session_id, None)
        sess.start_relay_receiver()
        self._state.diag_log.add('wan', f'P2P timed out; switched {hs.peer_id[:8]} to encrypted relay')

    def _install_session_locked(self, sess: _WanSession) -> None:
        old = self._sessions_by_peer.pop(sess.peer_id, None)
        if old is not None and old is not sess:
            self._sessions_by_sid.pop(old.sid_bytes, None)
            old.close(notify=False)
        self._sessions_by_peer[sess.peer_id] = sess
        self._sessions_by_sid[sess.sid_bytes] = sess

    def _on_punch_packet(self, mtype: int, data: Dict[str, Any], addr: Tuple[str, int], is_v6: bool) -> None:
        sid = str(data.get('s') or '').lower()
        peer_id = str(data.get('id') or '')
        peer_name = str(data.get('n') or peer_id)
        peer_os = str(data.get('o') or 'Unknown')
        peer_fp = str(data.get('f') or '').lower()
        peer_cert = str(data.get('c') or '')
        peer_pub = str(data.get('k') or '')
        sig = str(data.get('sig') or '')
        if not sid or not peer_id or peer_id == self._state.config.device_id or len(peer_fp) != 64:
            return
        transcript = p2p.identity_sign_transcript(sid, peer_pub, peer_id)
        if not Identity.verify(peer_cert, peer_fp, transcript, sig):
            return

        with self._lock:
            hs = self._pending.get(sid)
            existing_sess = self._sessions_by_peer.get(peer_id)

        if hs is not None:
            if hs.expected_fp and hs.expected_fp != peer_fp:
                return
            key = p2p.derive_session_key(
                hs.priv, peer_pub, sid, self._state.trust.identity.fingerprint, peer_fp
            )
            reply_pkt = None
            with self._lock:
                if hs.connected.is_set() and existing_sess and existing_sess.session_id == sid:
                    existing_sess.remote_addr = addr
                    existing_sess.remote_is_v6 = is_v6
                    existing_sess.transport = 'p2p'
                    existing_sess.mark_rx()
                    existing_sess.add_candidates([addr] + hs.peer_endpoints)
                else:
                    sess = _WanSession(
                        manager=self,
                        session_id=sid,
                        key=key,
                        peer_id=peer_id,
                        peer_name=peer_name,
                        peer_os=peer_os,
                        peer_fp=peer_fp,
                        peer_cert=peer_cert,
                        transport='p2p',
                        remote_addr=addr,
                        remote_is_v6=is_v6,
                        relay_room=hs.relay_room,
                        relay_url=hs.relay_url,
                        relay_token=hs.relay_token,
                        local_pub_b64u=hs.pub_b64u,
                        candidate_addrs=hs.peer_endpoints,
                    )
                    self._install_session_locked(sess)
                    hs.connected.set()
                    self._pending.pop(sid, None)
                    self._last_punch_error = ''
                    self._state.diag_log.add('wan', f'P2P direct connected to {peer_id[:8]} ({addr[0]}:{addr[1]})')
                if mtype == p2p.TYPE_PUNCH_SYN:
                    reply_pkt = self._build_punch_packet(p2p.TYPE_PUNCH_ACK, sid, hs.pub_b64u)
            if reply_pkt is not None and self._udp:
                self._udp.send_to(reply_pkt, addr, is_v6=is_v6)
        elif existing_sess is not None and existing_sess.session_id == sid:
            # Late PUNCH_SYN upgrade (e.g., after relay fallback succeeded first)
            reply_pkt = None
            with self._lock:
                existing_sess.remote_addr = addr
                existing_sess.remote_is_v6 = is_v6
                existing_sess.transport = 'p2p'
                existing_sess.mark_rx()
                if mtype == p2p.TYPE_PUNCH_SYN and existing_sess.local_pub_b64u:
                    reply_pkt = self._build_punch_packet(p2p.TYPE_PUNCH_ACK, sid, existing_sess.local_pub_b64u)
            existing_sess.add_candidates([addr])
            if reply_pkt is not None and self._udp:
                self._udp.send_to(reply_pkt, addr, is_v6=is_v6)

    def _on_session_packet(self, sid_bytes: bytes, pkt: bytes, addr: Tuple[str, int], is_v6: bool) -> None:
        with self._lock:
            sess = self._sessions_by_sid.get(sid_bytes)
        if sess is None or sess.closed.is_set():
            return
        mtype = pkt[2]
        if mtype == p2p.TYPE_ENC_DATA:
            if sess.channel.on_data_packet(pkt):
                sess.remote_addr = addr
                sess.remote_is_v6 = is_v6
                sess.transport = 'p2p'
                sess.mark_rx()
                sess.add_candidates([addr])
        elif mtype == p2p.TYPE_ENC_ACK:
            if sess.channel.on_ack_packet(pkt):
                sess.remote_addr = addr
                sess.remote_is_v6 = is_v6
                sess.transport = 'p2p'
                sess.mark_rx()
        elif mtype == p2p.TYPE_PING:
            parsed = p2p.unpack_ping(pkt)
            if parsed and self._udp:
                if addr == sess.remote_addr:
                    sess.mark_rx()
                self._udp.send_to(p2p.pack_ping(p2p.TYPE_PONG, sid_bytes, parsed[2]), addr, is_v6=is_v6)
        elif mtype == p2p.TYPE_PONG:
            parsed = p2p.unpack_ping(pkt)
            if parsed:
                sess.mark_rx()
                roamed = addr != sess.remote_addr and addr in sess.snapshot_candidates()
                if addr == sess.remote_addr or roamed:
                    sess.remote_addr = addr
                    sess.remote_is_v6 = is_v6
                    sess.transport = 'p2p'
                rtt = max(1, int(time.time() * 1000) - parsed[2])
                if 0 < rtt < 60000:
                    sess.rtt_ms = rtt
                if roamed:
                    threading.Thread(target=sess._safe_send_ctrl, args=({'type': 'ping'},), daemon=True).start()

    # ---------------- Short-code Relay Signaling + Auto P2P Fallback ----------------
    def refresh_code(self) -> Dict[str, Any]:
        with self._lock:
            self._code = _gen_code()
            self._code_expires = time.time() + CODE_TTL_SECONDS
            self._watcher_gen += 1
        self._ensure_watcher()
        self._state.diag_log.add('wan', 'refreshed one-time WAN pairing code')
        return self.status()

    def _relay_headers(self, content_type: str = '') -> Dict[str, str]:
        hdrs: Dict[str, str] = {}
        if content_type:
            hdrs['Content-Type'] = content_type
        if self.relay_token:
            hdrs['X-Relay-Token'] = self.relay_token
        return hdrs

    def _http_json(self, url: str, method: str = 'GET', body: Optional[Dict[str, Any]] = None, timeout: float = 5.0) -> Tuple[int, Dict[str, Any]]:
        data = json.dumps(body, ensure_ascii=False).encode('utf-8') if body is not None else None
        headers = self._relay_headers('application/json; charset=utf-8' if data is not None else '')
        status, raw = _http_request(url, method, data, headers, timeout=timeout)
        return status, json.loads(raw.decode('utf-8')) if raw else {}

    def set_relay_url(self, url: str, token: Optional[str] = None) -> Dict[str, Any]:
        cleaned = url.strip().rstrip('/')
        if cleaned and not (cleaned.startswith('http://') or cleaned.startswith('https://')):
            raise ValueError('中继节点地址必须以 http:// 或 https:// 开头')
        with self._state.settings_lock:
            self._state.config.wan_relay_url = cleaned
            if token is not None:
                self._state.config.wan_relay_token = str(token).strip()
            self._state.config.save()
        st = self.probe_relay()
        if st.get('relay_ok'):
            self._ensure_watcher()
        return st

    def probe_relay(self) -> Dict[str, Any]:
        base = self.relay_url
        if not base:
            with self._lock:
                self._relay_ok = False
                self._latency_ms = 0
            return self.status()
        start = time.monotonic()
        try:
            status, data = self._http_json(f'{base}/health', 'GET', timeout=4.0)
            ok = status == 200 and data.get('ok') is True
            ms = max(1, int((time.monotonic() - start) * 1000))
        except Exception:
            ok, ms = False, 0
        with self._lock:
            self._relay_ok = ok
            self._latency_ms = ms
        self._state.diag_log.add('wan', f'relay probe {"ok" if ok else "failed"} ({ms}ms)')
        return self.status()

    def _ensure_watcher(self) -> None:
        if not self.relay_url or self._stop.is_set():
            return
        with self._lock:
            if self._watcher_thread and self._watcher_thread.is_alive():
                return
            self._watcher_gen += 1
            gen = self._watcher_gen
            t = threading.Thread(target=self._watcher_loop, args=(gen,), name='landrop-wan-watcher', daemon=True)
            self._watcher_thread = t
            t.start()

    def _watcher_loop(self, gen: int) -> None:
        while not self._stop.is_set():
            with self._lock:
                if gen != self._watcher_gen:
                    return
                code = self._code
                base = self.relay_url
                if not base:
                    return
            sig_room = derive_signal_room(code)
            _, room_key = derive_room_key(code)
            dev_id = urllib.parse.quote(self._state.config.device_id)
            try:
                status, resp = _http_request(
                    f'{base}/room/{sig_room}/poll?receiver={dev_id}&wait=10',
                    'GET',
                    headers=self._relay_headers(),
                    timeout=14.0,
                )
                if status != 200:
                    time.sleep(0.8)
                    continue
                data = json.loads(resp.decode('utf-8')) if resp else {}
                for item in data.get('messages', []):
                    try:
                        msg = decrypt_envelope(room_key, item['envelope'])
                    except Exception:
                        continue
                    if msg.get('type') == 'signal_hello':
                        self._handle_signal_hello(code, msg, p2p_timeout=float(msg.get('p2p_timeout') or DEFAULT_P2P_TIMEOUT_S))
            except Exception:
                if self._stop.is_set():
                    return
                time.sleep(0.8)

    def _send_signal_hello(self, base: str, sig_room: str, room_key: bytes, session_id: str, pub_b64u: str, eps: List[str], p2p_timeout: float, disable_p2p: bool = False) -> None:
        ident = self._state.trust.identity
        cfg = self._state.config
        sig = ident.sign(p2p.identity_sign_transcript(session_id, pub_b64u, cfg.device_id))
        env = encrypt_envelope(room_key, {
            'type': 'signal_hello',
            's': session_id,
            'id': cfg.device_id,
            'n': cfg.device_name,
            'o': platform.system(),
            'f': ident.fingerprint,
            'c': ident.certificate,
            'k': pub_b64u,
            'sig': sig,
            'e': eps,
            'p2p_timeout': p2p_timeout,
            'disable_p2p': bool(disable_p2p),
        })
        self._http_json(f'{base}/room/{sig_room}/send', 'POST', {'sender': cfg.device_id, 'envelope': env}, timeout=5.0)

    def _handle_signal_hello(self, code: str, msg: Dict[str, Any], p2p_timeout: float = DEFAULT_P2P_TIMEOUT_S) -> None:
        peer_id = str(msg.get('id') or '')
        if not peer_id or peer_id == self._state.config.device_id:
            return
        sid = str(msg.get('s') or '').lower()
        peer_fp = str(msg.get('f') or '').lower()
        peer_cert = str(msg.get('c') or '')
        peer_pub = str(msg.get('k') or '')
        sig = str(msg.get('sig') or '')
        if not sid or len(peer_fp) != 64:
            return
        if not Identity.verify(peer_cert, peer_fp, p2p.identity_sign_transcript(sid, peer_pub, peer_id), sig):
            return
        base = self.relay_url
        room_id, room_key = derive_room_key(code)
        sig_room = derive_signal_room(code)
        udp = self._ensure_udp()
        no_p2p = bool(msg.get('disable_p2p'))
        eps = [] if no_p2p else self._current_endpoints(udp)
        parsed_eps = [] if no_p2p else [t for ep in msg.get('e', []) if (t := p2p.parse_endpoint(ep)) is not None]
        with self._lock:
            existing = self._pending.get(sid)
        if existing is None:
            priv, pub_b64u = p2p.generate_ephemeral_keypair()
            hs = _PendingHandshake(
                sid,
                priv,
                pub_b64u,
                expected_fp=peer_fp,
                peer_id=peer_id,
                peer_name=str(msg.get('n') or peer_id),
                peer_os=str(msg.get('o') or 'Unknown'),
                peer_pub=peer_pub,
                peer_endpoints=parsed_eps,
                relay_room=room_id,
                relay_url=base,
                relay_token=self.relay_token,
                p2p_timeout=p2p_timeout,
                fallback_to_relay=True,
            )
            with self._lock:
                self._pending[sid] = hs
            try:
                self._send_signal_hello(base, sig_room, room_key, sid, pub_b64u, eps, p2p_timeout, disable_p2p=no_p2p)
            except Exception:
                pass
            self._start_punch_loop(hs)
        else:
            existing.expected_fp = peer_fp
            existing.peer_id = peer_id
            existing.peer_name = str(msg.get('n') or peer_id)
            existing.peer_os = str(msg.get('o') or 'Unknown')
            existing.peer_pub = peer_pub
            existing.peer_endpoints = parsed_eps
            self._start_punch_loop(existing)

    def connect_code(self, code: str, p2p_timeout: float = DEFAULT_P2P_TIMEOUT_S, disable_p2p: bool = False) -> Dict[str, Any]:
        norm = code.strip().upper()
        if len(norm) < 6 or len(norm) > 32:
            raise ValueError('连接码格式无效（示例：LD-XXXX-XXXX）')
        room_id, room_key = derive_room_key(norm)
        sig_room = derive_signal_room(norm)
        base = self.relay_url
        if not base:
            raise ValueError('请先配置可用的跨公网中继节点地址，或改用零服务器 P2P 直连口令')

        # Legacy v1 hello envelope (preserves test_19 compatibility)
        hello = encrypt_envelope(room_key, {
            'type': 'hello',
            'device_id': self._state.config.device_id,
            'device_name': self._state.config.device_name,
            'fingerprint': self._state.trust.identity.fingerprint,
        })
        self._http_json(f'{base}/room/{room_id}/send', 'POST', {
            'sender': self._state.config.device_id,
            'envelope': hello,
        })

        session_id = room_id[:16]
        udp = self._ensure_udp()
        eps = [] if disable_p2p else self._current_endpoints(udp)
        priv, pub_b64u = p2p.generate_ephemeral_keypair()
        hs = _PendingHandshake(
            session_id,
            priv,
            pub_b64u,
            relay_room=room_id,
            relay_url=base,
            relay_token=self.relay_token,
            p2p_timeout=p2p_timeout,
            fallback_to_relay=True,
        )
        with self._lock:
            self._pending[session_id] = hs
            self._legacy_sessions[room_id] = {
                'room_id': room_id,
                'code_hint': norm[:5] + '***',
                'connected_at': time.time(),
            }
            self._relay_ok = True

        self._send_signal_hello(base, sig_room, room_key, session_id, pub_b64u, eps, p2p_timeout, disable_p2p=disable_p2p)

        # Background wait for peer's signal_hello answer
        def _wait_answer() -> None:
            dev_id = urllib.parse.quote(self._state.config.device_id)
            deadline = time.monotonic() + 12.0
            while not self._stop.is_set() and not hs.connected.is_set() and not hs.cancelled.is_set() and time.monotonic() < deadline:
                try:
                    status, raw = _http_request(
                        f'{base}/room/{sig_room}/poll?receiver={dev_id}&wait=5',
                        'GET',
                        headers=self._relay_headers(),
                        timeout=8.0,
                    )
                    if status != 200:
                        time.sleep(0.3)
                        continue
                    resp = json.loads(raw.decode('utf-8')) if raw else {}
                    for item in resp.get('messages', []):
                        try:
                            msg = decrypt_envelope(room_key, item['envelope'])
                        except Exception:
                            continue
                        if msg.get('type') == 'signal_hello':
                            peer_id = str(msg.get('id') or '')
                            peer_fp = str(msg.get('f') or '').lower()
                            peer_cert = str(msg.get('c') or '')
                            peer_pub = str(msg.get('k') or '')
                            sig = str(msg.get('sig') or '')
                            if not peer_id or peer_id == self._state.config.device_id:
                                continue
                            if not Identity.verify(peer_cert, peer_fp, p2p.identity_sign_transcript(session_id, peer_pub, peer_id), sig):
                                continue
                            hs.expected_fp = peer_fp
                            hs.peer_id = peer_id
                            hs.peer_name = str(msg.get('n') or peer_id)
                            hs.peer_os = str(msg.get('o') or 'Unknown')
                            hs.peer_pub = peer_pub
                            hs.peer_endpoints = [] if disable_p2p else [
                                t for ep in msg.get('e', []) if (t := p2p.parse_endpoint(ep)) is not None
                            ]
                            self._start_punch_loop(hs)
                            return
                except Exception:
                    time.sleep(0.3)

        threading.Thread(target=_wait_answer, name=f'landrop-wan-ans-{session_id[:6]}', daemon=True).start()
        self._state.diag_log.add('wan', 'joined E2E encrypted WAN relay room')
        return {'ok': True, 'room_id': room_id, 'session_id': session_id, 'status': self.status()}

    def send_encrypted(self, code: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        base = self.relay_url
        if not base:
            raise ValueError('未配置跨公网中继节点')
        room_id, key = derive_room_key(code)
        env = encrypt_envelope(key, payload)
        _, resp = self._http_json(f'{base}/room/{room_id}/send', 'POST', {
            'sender': self._state.config.device_id,
            'envelope': env,
        })
        return resp

    def poll_encrypted(self, code: str) -> List[Dict[str, Any]]:
        base = self.relay_url
        if not base:
            raise ValueError('未配置跨公网中继节点')
        room_id, key = derive_room_key(code)
        _, resp = self._http_json(
            f'{base}/room/{room_id}/poll?receiver={self._state.config.device_id}', 'GET'
        )
        out = []
        for item in resp.get('messages', []):
            try:
                out.append(decrypt_envelope(key, item['envelope']))
            except Exception:
                continue
        return out

    # ---------------- Authenticated WAN Transfer Bridge Methods ----------------
    def list_peers(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [s.to_peer_dict() for s in self._sessions_by_peer.values() if not s.closed.is_set()]

    def get_peer(self, device_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            sess = self._sessions_by_peer.get(device_id)
            if sess and not sess.closed.is_set():
                return sess.to_peer_dict()
        return None

    def _require_session(self, device_id: str) -> _WanSession:
        with self._lock:
            sess = self._sessions_by_peer.get(device_id)
        if sess is None or sess.closed.is_set():
            raise _WanRpcError('跨公网会话未连接或已断开', 404)
        return sess

    def auth_check(self, device_id: str) -> Dict[str, Any]:
        sess = self._require_session(device_id)
        sess.rpc({'type': 'auth_check'}, timeout=6.0)
        return {'ok': True, 'transport': sess.transport, 'rtt_ms': sess.rtt_ms}

    def send_text(self, device_id: str, text: str) -> Dict[str, Any]:
        sess = self._require_session(device_id)
        resp = sess.rpc({'type': 'text', 'text': text}, timeout=15.0)
        return resp

    def upload_init(self, device_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        sess = self._require_session(device_id)
        resp = sess.rpc({
            'type': 'file_init',
            'rel_path': str(payload.get('rel_path') or payload.get('filename') or 'file.bin'),
            'filename': str(payload.get('filename') or 'file.bin'),
            'size': int(payload.get('size') or 0),
            'sha256': str(payload.get('sha256') or ''),
            'conflict': str(payload.get('conflict') or 'rename'),
        }, timeout=15.0)
        upload_id = str(resp.get('upload_id') or '')
        chunk_size = int(resp.get('chunk_size') or WAN_CHUNK_SIZE)
        if upload_id:
            with self._lock:
                self._outbound_uploads[upload_id] = (
                    device_id,
                    str(payload.get('rel_path') or ''),
                    int(payload.get('size') or 0),
                    chunk_size,
                    str(payload.get('sha256') or ''),
                    0,
                )
        return resp

    def upload_chunk(self, device_id: str, upload_id: str, chunk_index: int, raw: bytes, chunk_sha: str) -> Dict[str, Any]:
        sess = self._require_session(device_id)
        if hashlib.sha256(raw).hexdigest() != chunk_sha.lower():
            raise _WanRpcError('分块 SHA-256 校验失败', 400)
        with self._lock:
            rec = self._outbound_uploads.get(upload_id)
            chunk_size = rec[3] if rec else WAN_CHUNK_SIZE
        offset = chunk_index * chunk_size
        sess.send_file_bytes(upload_id, offset, raw)
        return {'ok': True, 'chunk_index': chunk_index, 'received': len(raw)}

    def upload_complete(self, device_id: str, upload_id: str) -> Dict[str, Any]:
        sess = self._require_session(device_id)
        if sess.transport == 'p2p':
            sess.channel.wait_drained(timeout=30.0)
        resp = sess.rpc({'type': 'file_complete', 'upload_id': upload_id}, timeout=60.0)
        with self._lock:
            self._outbound_uploads.pop(upload_id, None)
        return resp

    def upload_cancel(self, device_id: str, upload_id: str) -> Dict[str, Any]:
        sess = self._require_session(device_id)
        with self._lock:
            self._outbound_uploads.pop(upload_id, None)
        try:
            sess.send_ctrl({'type': 'file_cancel', 'upload_id': upload_id})
        except Exception:
            pass
        return {'ok': True}

    def disconnect(self, device_id: str, notify: bool = True) -> Dict[str, Any]:
        with self._lock:
            sess = self._sessions_by_peer.pop(device_id, None)
            if sess:
                self._sessions_by_sid.pop(sess.sid_bytes, None)
            for sid, hs in list(self._pending.items()):
                if hs.peer_id == device_id:
                    hs.cancelled.set()
                    self._pending.pop(sid, None)
        if sess:
            self._state.diag_log.add('wan', f'disconnected WAN session {device_id[:8]}')
            sess.close(notify=notify)
        return {'ok': True, 'status': self.status()}

    def status(self) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            if now >= self._code_expires:
                self._code = _gen_code()
                self._code_expires = now + CODE_TTL_SECONDS
            active = [s.to_status_dict() for s in self._sessions_by_peer.values() if not s.closed.is_set()]
            sessions = active + [v for v in self._legacy_sessions.values() if not any(a['session_id'] == v['room_id'][:16] for a in active)]
            return {
                'ok': True,
                'code': self._code,
                'expires_in': max(0, int(self._code_expires - now)),
                'relay_url': self.relay_url,
                'relay_token_set': bool(self.relay_token),
                'relay_ok': self._relay_ok,
                'latency_ms': self._latency_ms,
                'nat_type': self._nat_info.get('nat_type', 'unknown'),
                'stun_ok': bool(self._nat_info.get('stun_ok')),
                'ipv6_ok': bool(self._nat_info.get('ipv6_ok')),
                'ipv6_stun_ok': bool(self._nat_info.get('ipv6_stun_ok')),
                'proxy_tun': bool(self._nat_info.get('proxy_tun')),
                'punching': any(
                    not hs.connected.is_set() and not hs.cancelled.is_set() and bool(hs.peer_endpoints)
                    for hs in self._pending.values()
                ),
                'last_punch_error': self._last_punch_error,
                'public_endpoints': list(self._nat_info.get('public_endpoints') or []),
                'endpoints': list(self._nat_info.get('endpoints') or []),
                'last_invite_ticket': self._last_invite_ticket,
                'last_reply_ticket': self._last_reply_ticket,
                'sessions': sessions,
            }
