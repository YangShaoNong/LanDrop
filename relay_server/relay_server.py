#!/usr/bin/env python3
"""Zero-knowledge lightweight E2E ciphertext relay server for LanDrop 3.0 WAN mode.

Forwards opaque AES-256-GCM envelopes by room_id in memory with strict TTL and size limits.
Cannot inspect or decrypt any user message or file payload. Zero third-party dependencies.
"""
from __future__ import annotations

import argparse
import json
import re
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Deque, Dict, List
from urllib.parse import parse_qs, urlparse

ROOM_RE = re.compile(r'^/room/([a-fA-F0-9]{32})/(send|poll)$')
MAX_BODY = 4 * 1024 * 1024
ROOM_TTL = 900
MAX_ROOMS = 256
MAX_MSGS_PER_ROOM = 128


class RelayHub:
    def __init__(self) -> None:
        self._lock = threading.Lock()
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

    def push(self, room_id: str, sender: str, envelope: Dict[str, Any]) -> int:
        with self._lock:
            self._gc_locked()
            room = self._rooms.setdefault(room_id, {'updated': time.time(), 'msgs': deque(maxlen=MAX_MSGS_PER_ROOM)})
            room['updated'] = time.time()
            room['msgs'].append({'sender': sender, 'envelope': envelope, 'ts': time.time()})
            return len(room['msgs'])

    def pop_for(self, room_id: str, receiver: str) -> List[Dict[str, Any]]:
        with self._lock:
            self._gc_locked()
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


class RelayHandler(BaseHTTPRequestHandler):
    server_version = 'LanDropRelay/3.0'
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

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == '/health':
            return self._send({'ok': True, 'service': 'landrop-relay', 'version': '3.0.0'})
        m = ROOM_RE.match(parsed.path)
        if m and m.group(2) == 'poll':
            room_id = m.group(1)
            receiver = parse_qs(parsed.query).get('receiver', [''])[0]
            msgs = self.server.hub.pop_for(room_id, receiver)  # type: ignore[attr-defined]
            return self._send({'ok': True, 'messages': msgs})
        self._send({'ok': False, 'error': 'Not found'}, 404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        m = ROOM_RE.match(parsed.path)
        if not m or m.group(2) != 'send':
            return self._send({'ok': False, 'error': 'Not found'}, 404)
        length = int(self.headers.get('Content-Length') or '0')
        if length <= 0 or length > MAX_BODY:
            return self._send({'ok': False, 'error': 'Invalid payload size'}, 400)
        try:
            body = json.loads(self.rfile.read(length).decode('utf-8'))
            sender = str(body.get('sender') or '')
            envelope = body.get('envelope')
            if not sender or not isinstance(envelope, dict) or 'nonce' not in envelope or 'ciphertext' not in envelope:
                raise ValueError('Invalid envelope')
            queued = self.server.hub.push(m.group(1), sender, envelope)  # type: ignore[attr-defined]
            self._send({'ok': True, 'queued': queued})
        except Exception:
            self._send({'ok': False, 'error': 'Invalid request'}, 400)


def create_relay_server(host: str = '0.0.0.0', port: int = 9765) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), RelayHandler)
    srv.hub = RelayHub()  # type: ignore[attr-defined]
    return srv


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='LanDrop 3.0 Zero-Knowledge E2E Ciphertext Relay')
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=9765)
    args = parser.parse_args()
    server = create_relay_server(args.host, args.port)
    print(f'[LanDrop Relay] Listening on http://{args.host}:{args.port}')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
