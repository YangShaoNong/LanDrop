"""Cross-Internet (WAN) E2E encrypted transfer manager for LanDrop 3.0.

Uses one-time pairing codes (LD-XXXX-XXXX) and AES-256-GCM end-to-end encryption
over replaceable HTTP/HTTPS relay nodes (with zero-knowledge relay forwarding:
the relay server only sees opaque ciphertext envelopes and cannot read any data).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_RELAY_URL = ''
CODE_TTL_SECONDS = 600
ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'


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


class WanManager:
    """Manages one-time cross-internet codes, relay health, and E2E encrypted relay messaging."""

    def __init__(self, state: Any) -> None:
        self._state = state
        self._lock = threading.Lock()
        self._code = _gen_code()
        self._code_expires = time.time() + CODE_TTL_SECONDS
        self._relay_ok = False
        self._latency_ms = 0
        self._sessions: Dict[str, Dict[str, Any]] = {}

    @property
    def relay_url(self) -> str:
        return str(getattr(self._state.config, 'wan_relay_url', '') or '').strip().rstrip('/')

    def refresh_code(self) -> Dict[str, Any]:
        with self._lock:
            self._code = _gen_code()
            self._code_expires = time.time() + CODE_TTL_SECONDS
        self._state.diag_log.add('wan', 'refreshed one-time WAN pairing code')
        return self.status()

    def _http_json(self, url: str, method: str = 'GET', body: Optional[Dict[str, Any]] = None, timeout: float = 5.0) -> Tuple[int, Dict[str, Any]]:
        data = json.dumps(body, ensure_ascii=False).encode('utf-8') if body is not None else None
        headers = {'Content-Type': 'application/json; charset=utf-8'} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(2 * 1024 * 1024)
            return resp.status, json.loads(raw.decode('utf-8')) if raw else {}

    def set_relay_url(self, url: str) -> Dict[str, Any]:
        cleaned = url.strip().rstrip('/')
        if cleaned and not (cleaned.startswith('http://') or cleaned.startswith('https://')):
            raise ValueError('中继节点地址必须以 http:// 或 https:// 开头')
        with self._state.settings_lock:
            self._state.config.wan_relay_url = cleaned
            self._state.config.save()
        return self.probe_relay()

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

    def connect_code(self, code: str) -> Dict[str, Any]:
        norm = code.strip().upper()
        if len(norm) < 6 or len(norm) > 32:
            raise ValueError('连接码格式无效（示例：LD-XXXX-XXXX）')
        room_id, key = derive_room_key(norm)
        base = self.relay_url
        if not base:
            raise ValueError('请先配置可用的跨公网中继节点地址')
        hello = encrypt_envelope(key, {
            'type': 'hello',
            'device_id': self._state.config.device_id,
            'device_name': self._state.config.device_name,
            'fingerprint': self._state.trust.identity.fingerprint,
        })
        self._http_json(f'{base}/room/{room_id}/send', 'POST', {
            'sender': self._state.config.device_id,
            'envelope': hello,
        })
        with self._lock:
            self._sessions[room_id] = {
                'room_id': room_id,
                'code_hint': norm[:5] + '***',
                'connected_at': time.time(),
            }
            self._relay_ok = True
        self._state.diag_log.add('wan', 'joined E2E encrypted WAN relay room')
        return {'ok': True, 'room_id': room_id, 'status': self.status()}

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

    def status(self) -> Dict[str, Any]:
        with self._lock:
            now = time.time()
            if now >= self._code_expires:
                self._code = _gen_code()
                self._code_expires = now + CODE_TTL_SECONDS
            return {
                'ok': True,
                'code': self._code,
                'expires_in': max(0, int(self._code_expires - now)),
                'relay_url': self.relay_url,
                'relay_ok': self._relay_ok,
                'latency_ms': self._latency_ms,
                'sessions': list(self._sessions.values()),
            }
