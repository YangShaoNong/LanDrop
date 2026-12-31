#!/usr/bin/env python3
"""Zero-knowledge lightweight E2E ciphertext relay server for LanDrop 3.0 WAN mode.

Forwards opaque AES-256-GCM envelopes and binary frames by room_id in memory with
strict TTL, size, and backpressure limits. Cannot inspect or decrypt any user
message or file payload. Zero third-party dependencies.
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import struct
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

ROOM_RE = re.compile(r'^/room/([a-fA-F0-9]{32})/(send|poll|frame)$')
MAX_BODY = 4 * 1024 * 1024
MAX_FRAME_BODY = 512 * 1024
MAX_ROOM_FRAME_BYTES = 8 * 1024 * 1024
ROOM_TTL = 900
MAX_ROOMS = 256
MAX_MSGS_PER_ROOM = 128
MAX_WAIT_SECONDS = 25.0


class RelayHub:
    def __init__(self) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._rooms: Dict[str, Dict[str, Any]] = {}

    def _gc_locked(self) -> None:
        now = time.time()
        expired = [k for k, v in self._rooms.items() if now - v['updated'] > ROOM_TTL]
        for k in expired:
            del self._rooms[k]
        if len(self._rooms) > MAX_ROOMS:
            oldest = sorted(self._rooms.items(), key=lambda kv: kv[1]['updated'])
            for k, _ in oldest[:-MAX_ROOMS]:
                del self._rooms[k]

    def _room_locked(self, room_id: str) -> Dict[str, Any]:
        room = self._rooms.get(room_id)
        if room is None:
            room = {
                'updated': time.time(),
                'msgs': deque(maxlen=MAX_MSGS_PER_ROOM),
                'frames': deque(),
                'frame_bytes': 0,
            }
            self._rooms[room_id] = room
        room['updated'] = time.time()
        return room

    def push(self, room_id: str, sender: str, envelope: Dict[str, Any]) -> int:
        with self._cond:
            self._gc_locked()
            room = self._room_locked(room_id)
            room['msgs'].append({'sender': sender, 'envelope': envelope, 'ts': time.time()})
            count = len(room['msgs'])
            self._cond.notify_all()
            return count

    def _pop_msgs_locked(self, room_id: str, receiver: str) -> List[Dict[str, Any]]:
        room = self._rooms.get(room_id)
        if not room:
            return []
        room['updated'] = time.time()
        kept: Deque[Dict[str, Any]] = deque(maxlen=MAX_MSGS_PER_ROOM)
        delivered: List[Dict[str, Any]] = []
        for item in room['msgs']:
            if item['sender'] != receiver:
                delivered.append(item)
            else:
                kept.append(item)
        room['msgs'] = kept
        return delivered

    def pop_for(self, room_id: str, receiver: str, wait: float = 0.0) -> List[Dict[str, Any]]:
        wait = max(0.0, min(wait, MAX_WAIT_SECONDS))
        deadline = time.monotonic() + wait
        with self._cond:
            self._gc_locked()
            while True:
                delivered = self._pop_msgs_locked(room_id, receiver)
                if delivered or wait <= 0.0:
                    return delivered
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return []
                self._cond.wait(timeout=remaining)

    def push_frame(self, room_id: str, sender: str, frame: bytes) -> Optional[int]:
        with self._cond:
            self._gc_locked()
            room = self._room_locked(room_id)
            if room['frame_bytes'] + len(frame) > MAX_ROOM_FRAME_BYTES:
                return None
            room['frames'].append((sender, frame))
            room['frame_bytes'] += len(frame)
            total = room['frame_bytes']
            self._cond.notify_all()
            return total

    def _pop_frames_locked(self, room_id: str, receiver: str, max_bytes: int = 2 * 1024 * 1024) -> List[bytes]:
        room = self._rooms.get(room_id)
        if not room or not room['frames']:
            return []
        room['updated'] = time.time()
        kept: Deque[Any] = deque()
        delivered: List[bytes] = []
        delivered_bytes = 0
        new_total = 0
        for sender, frame in room['frames']:
            if sender != receiver and (not delivered or delivered_bytes + len(frame) <= max_bytes):
                delivered.append(frame)
                delivered_bytes += len(frame)
            else:
                kept.append((sender, frame))
                new_total += len(frame)
        room['frames'] = kept
        room['frame_bytes'] = new_total
        return delivered

    def pop_frames_for(self, room_id: str, receiver: str, wait: float = 0.0) -> List[bytes]:
        wait = max(0.0, min(wait, MAX_WAIT_SECONDS))
        deadline = time.monotonic() + wait
        with self._cond:
            self._gc_locked()
            while True:
                delivered = self._pop_frames_locked(room_id, receiver)
                if delivered or wait <= 0.0:
                    return delivered
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return []
                self._cond.wait(timeout=remaining)


class RelayHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'LanDropRelay/3.1'
    sys_version = ''

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send(self, payload: Dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, body: bytes, status: int = 200) -> None:
        self.send_response(status)
        if status != 204:
            self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _check_auth(self) -> bool:
        expected = getattr(self.server, 'auth_token', '')
        if not expected:
            return True
        provided = self.headers.get('X-Relay-Token', '')
        if hmac.compare_digest(provided.encode('utf-8'), expected.encode('utf-8')):
            return True
        self._send({'ok': False, 'error': 'Unauthorized'}, 401)
        return False

    def _parse_wait(self, query: Dict[str, List[str]]) -> float:
        raw = query.get('wait', ['0'])[0]
        try:
            return max(0.0, min(float(raw), MAX_WAIT_SECONDS))
        except ValueError:
            return 0.0

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == '/health':
            auth_required = bool(getattr(self.server, 'auth_token', ''))
            return self._send({
                'ok': True,
                'service': 'landrop-relay',
                'version': '3.1.0',
                'frames': True,
                'auth_required': auth_required,
            })
        m = ROOM_RE.match(parsed.path)
        if not m:
            return self._send({'ok': False, 'error': 'Not found'}, 404)
        if not self._check_auth():
            return
        query = parse_qs(parsed.query)
        room_id, action = m.group(1), m.group(2)
        if action == 'poll':
            receiver = query.get('receiver', [''])[0]
            wait = self._parse_wait(query)
            msgs = self.server.hub.pop_for(room_id, receiver, wait=wait)  # type: ignore[attr-defined]
            return self._send({'ok': True, 'messages': msgs})
        if action == 'frame':
            receiver = query.get('receiver', [''])[0]
            if not receiver:
                return self._send({'ok': False, 'error': 'Missing receiver'}, 400)
            wait = self._parse_wait(query)
            frames = self.server.hub.pop_frames_for(room_id, receiver, wait=wait)  # type: ignore[attr-defined]
            if not frames:
                return self._send_bytes(b'', 204)
            buf = bytearray()
            for f in frames:
                buf.extend(struct.pack('>I', len(f)))
                buf.extend(f)
            return self._send_bytes(bytes(buf), 200)
        self._send({'ok': False, 'error': 'Not found'}, 404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        m = ROOM_RE.match(parsed.path)
        if not m:
            return self._send({'ok': False, 'error': 'Not found'}, 404)
        if not self._check_auth():
            return
        room_id, action = m.group(1), m.group(2)
        length = int(self.headers.get('Content-Length') or '0')
        if action == 'frame':
            sender = parse_qs(parsed.query).get('sender', [''])[0]
            if not sender or length <= 0 or length > MAX_FRAME_BODY:
                self.close_connection = True
                return self._send({'ok': False, 'error': 'Invalid frame size or sender'}, 400)
            try:
                frame = self.rfile.read(length)
                if len(frame) != length:
                    raise ValueError('Short read')
            except Exception:
                self.close_connection = True
                return self._send({'ok': False, 'error': 'Invalid frame body'}, 400)
            buffered = self.server.hub.push_frame(room_id, sender, frame)  # type: ignore[attr-defined]
            if buffered is None:
                return self._send({'ok': False, 'error': 'Room buffer full'}, 429)
            return self._send({'ok': True, 'buffered': buffered})
        if action != 'send':
            return self._send({'ok': False, 'error': 'Not found'}, 404)
        if length <= 0 or length > MAX_BODY:
            self.close_connection = True
            return self._send({'ok': False, 'error': 'Invalid payload size'}, 400)
        try:
            body = json.loads(self.rfile.read(length).decode('utf-8'))
            sender = str(body.get('sender') or '')
            envelope = body.get('envelope')
            if not sender or not isinstance(envelope, dict) or 'nonce' not in envelope or 'ciphertext' not in envelope:
                raise ValueError('Invalid envelope')
            queued = self.server.hub.push(room_id, sender, envelope)  # type: ignore[attr-defined]
            self._send({'ok': True, 'queued': queued})
        except Exception:
            self.close_connection = True
            self._send({'ok': False, 'error': 'Invalid request'}, 400)


def create_relay_server(host: str = '0.0.0.0', port: int = 9765, token: str = '') -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), RelayHandler)
    srv.hub = RelayHub()  # type: ignore[attr-defined]
    srv.auth_token = token  # type: ignore[attr-defined]
    srv.daemon_threads = True
    return srv


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='LanDrop 3.0 Zero-Knowledge E2E Ciphertext Relay')
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=9765)
    parser.add_argument('--token', default=os.environ.get('LANDROP_RELAY_TOKEN', ''),
                        help='Optional shared token required in X-Relay-Token header for /room/*')
    args = parser.parse_args()
    server = create_relay_server(args.host, args.port, token=args.token)
    print(f'[LanDrop Relay] Listening on http://{args.host}:{args.port} (auth={bool(args.token)})')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
