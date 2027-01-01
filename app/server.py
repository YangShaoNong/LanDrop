"""Multi-threaded HTTP server for LanDrop (streaming transfers, API, Web UI)."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import socket
import stat
import sys
import ssl
from . import __version__, config as config_module, relay
from .diagnostics import DiagnosticLog, collect_diagnostics
from .identity import Identity
from .resumable import ResumableError, ResumableStore
from .transport import (
    Trust,
    HEX,
    ID,
    tunnel_challenge_transcript,
    tunnel_info_transcript,
)
from .tunnel import TunnelManager, _is_valid_client_nonce
from .wan import WanManager
import threading
import time
import urllib.parse
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import AppConfig, open_in_file_manager
from .discovery import PeerDiscovery
from .storage import CHUNK_SIZE, CONFLICT_POLICIES, DEFAULT_RESUMABLE_CHUNK, receive, sanitize_rel_path

WEB_DIR = Path(__file__).resolve().parent / "web"
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"
MAX_HISTORY = 200
MAX_MESSAGES = 100
MAX_MESSAGE_MEMORY = 8 * 1024 * 1024


def format_size(num_bytes: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(num_bytes)
    for unit in units:
        if size < 1024.0 or unit == units[-1]:
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{num_bytes} B"


class TransferState:
    """Thread-safe history, messages, and active transfer tracker."""

    def __init__(self, config: AppConfig, discovery: PeerDiscovery, *, identity=None) -> None:
        cfg_dir = config_module.CONFIG_DIR
        self.trust = Trust(identity or Identity(cfg_dir), None if identity else cfg_dir)
        discovery.fingerprint = self.trust.identity.fingerprint
        self.config = config
        self.discovery = discovery
        self.diag_log = DiagnosticLog()
        self.resumable = ResumableStore(lambda: Path(self.config.download_dir))
        self._lock = threading.Lock()
        self.history: deque[Dict[str, Any]] = deque(maxlen=MAX_HISTORY)
        self.messages: deque[Dict[str, Any]] = deque(maxlen=MAX_MESSAGES)
        self.counter = 0
        self.settings_lock = threading.Lock()
        self.wan = WanManager(self)
        self.tunnel = TunnelManager(self)
        self.diag_log.add('backend', f'TransferState initialized (v{__version__}, port={config.http_port})')

    def next_id(self) -> int:
        with self._lock:
            self.counter += 1
            return self.counter

    def add_history(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        entry["id"] = self.next_id()
        entry["timestamp"] = time.time()
        with self._lock:
            self.history.appendleft(entry)
        return entry

    def add_message(self, text: str, sender: str, direction: str = "received", peer_id: str = "", peer_name: str = "") -> Dict[str, Any]:
        msg = {
            "id": self.next_id(),
            "text": text,
            "sender": sender,
            "peer": peer_name or sender,
            "peer_id": peer_id,
            "direction": direction,
            "timestamp": time.time(),
        }
        with self._lock:
            self.messages.appendleft(msg)
            used = sum(sys.getsizeof(m['text']) for m in self.messages)
            while len(self.messages) > 1 and used > MAX_MESSAGE_MEMORY:
                used -= sys.getsizeof(self.messages.pop()['text'])
        return msg

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "history": list(self.history),
                "messages": list(self.messages),
            }

    def clear(self, peer_id: str | None = None) -> None:
        with self._lock:
            if not peer_id:
                self.history.clear()
                self.messages.clear()
                return
            self.history = deque(
                (item for item in self.history if item.get("peer_id") != peer_id),
                maxlen=MAX_HISTORY,
            )
            self.messages = deque(
                (item for item in self.messages if item.get("peer_id") != peer_id),
                maxlen=MAX_MESSAGES,
            )


def _visible(path, directory=False):
    try:
        path.name.encode('utf-8')
        st = path.lstat()
    except (OSError, UnicodeError):
        return None
    if (path.name.startswith('.') or getattr(st, 'st_flags', 0) & stat.UF_HIDDEN
            or getattr(st, 'st_file_attributes', 0) & (stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_REPARSE_POINT)):
        return None
    return st if (stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode) else None


def list_shared_files(shared_dir: Path, max_files: int = 500) -> List[Dict[str, Any]]:
    if not shared_dir.exists():
        return []
    items: List[Dict[str, Any]] = []
    for count, (root, dirs, files) in enumerate(os.walk(shared_dir)):
        if count >= 4096:
            break
        dirs[:] = sorted(d for d in dirs if _visible(Path(root) / d, True)) if len(Path(root).relative_to(shared_dir).parts) < 64 else []
        for fname in sorted(files):
            fpath = Path(root) / fname
            st = _visible(fpath)
            if not st:
                continue
            rel = fpath.relative_to(shared_dir).as_posix()
            items.append({
                "name": fname,
                "rel_path": rel,
                "size": st.st_size,
                "size_text": format_size(st.st_size),
                "mtime": st.st_mtime,
            })
            if len(items) >= max_files:
                return items
    return items


class LanDropHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != 'nt'

    def server_bind(self):
        if os.name == 'nt':
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        state: TransferState,
    ) -> None:
        self.state = state
        self._pools = {True: threading.BoundedSemaphore(48), False: threading.BoundedSemaphore(32)}
        super().__init__(server_address, handler_cls)

    def process_request(self, request, client_address):
        pool = self._pools[client_address[0] == '127.0.0.1']
        if not pool.acquire(blocking=False):
            self.state.diag_log.add('server', f'rejected inbound connection from {client_address[0]}: pool full')
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            pool.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._pools[client_address[0] == '127.0.0.1'].release()

    def finish_request(self, request, client_address):
        # Negotiate inside the worker so stalled handshakes cannot block accept().
        request.settimeout(8)
        try:
            request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        try:
            if client_address[0] == '127.0.0.1' and request.recv(1, socket.MSG_PEEK) != b'\x16':
                return super().finish_request(request, client_address)
            with self.state.trust.identity.server_context.wrap_socket(request, server_side=True) as tls:
                super().finish_request(tls, client_address)
        except ssl.SSLError as exc:
            self.state.diag_log.add('tls', f'inbound TLS error from {client_address[0]}: {exc}')
            return
        except (ConnectionError, TimeoutError):
            return

class LanDropRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 12
    server_version = 'LanDrop'
    sys_version = ''
    peer_routes = frozenset({
        "/api/info", "/api/auth-check", "/api/shared", "/api/shared/download",
        "/api/upload", "/api/upload/init", "/api/upload/chunk",
        "/api/upload/complete", "/api/upload/cancel", "/api/clipboard",
        "/api/tunnel/poll", "/api/tunnel/ack", "/api/tunnel/file", "/api/tunnel/bye",
    })

    def _local(self):
        if isinstance(self.connection, ssl.SSLSocket):
            return False
        host = self.headers.get('Host', '').lower()
        port = self.server.server_port
        return (self.client_address[0] in ('127.0.0.1', '::1')
                and host in (f'127.0.0.1:{port}', f'localhost:{port}', f'[::1]:{port}')
                and self.headers.get('Origin', 'http://' + host) == 'http://' + host
                and self.headers.get('Sec-Fetch-Site', '') not in ('cross-site', 'same-site'))

    def _reject(self, reason, status):
        # Closing a TLS socket with pending POST data can reset the connection
        # before the client receives the denial. Never drain an entire upload.
        if self.command == 'POST':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if 0 < size <= 16384:
                    self.connection.settimeout(.3)
                    self.rfile.read(size)
            except (OSError, ValueError):
                pass
            finally:
                self.connection.settimeout(self.timeout)
        if isinstance(self.connection, ssl.SSLSocket):
            self.state.diag_log.add('peer', f'{self.command} {self.path} from {self.client_address[0]} -> {status}: {reason}')
        self._send_json({'error': reason}, status)
        return False

    def _allow(self, path):
        self.sender = None
        has_te = 'Transfer-Encoding' in self.headers
        raw_cl = self.headers.get('Content-Length')
        length = raw_cl if raw_cl is not None else '0'
        te_ok = has_te and self.command == 'GET' and (raw_cl is None or raw_cl == '0')
        if ((has_te and not te_ok) or not length.isascii() or not length.isdecimal()
                or len(length) > 19 or int(length) > 2**63-1 or (self.command == 'GET' and int(length))
                or any(len(self.headers.get_all(k, [])) > 1 for k in ('Content-Length', 'Host', 'Origin', 'X-LanDrop-Local'))):
            if isinstance(self.connection, ssl.SSLSocket):
                te_val = self.headers.get('Transfer-Encoding', '')
                self.state.diag_log.add('peer', f'{self.command} {path} from {self.client_address[0]} -> 400: invalid length/TE (te={te_val!r} cl={raw_cl!r})')
            self._send_json({'error': '无效的请求长度'}, 400)
            return False
        if te_ok:
            # Close bodyless TE GET requests so proxies cannot cause keep-alive desync.
            self.close_connection = True
        self.connection.settimeout(90)
        if isinstance(self.connection, ssl.SSLSocket):
            # Allow HTTP/1.1 Keep-Alive reuse for authenticated peer transfers;
            # errors/rejects still force close_connection = True in _send_json.
            if self.command == 'GET' and path in ('/api/info', '/api/challenge'):
                return True
            if self.command == 'POST' and path == '/api/tunnel/hello':
                return True
            if path in self.peer_routes and self.command in ('GET', 'POST'):
                self.sender = self.state.trust.authenticate(self.headers, self.command, path)
                if self.sender:
                    return True
                return self._reject('请先双向核对并信任设备指纹', 401)
        elif self._local():
            if self.headers.get('X-LanDrop-Local') == '1' or (
                self.command == 'GET' and path != '/api/local-config' and not path.startswith('/api/relay/')):
                return True
        return self._reject('仅限本机管理界面', 403)

    @property
    def state(self) -> TransferState:
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        # Keep console output clean
        return

    def _send_json(self, data: Any, status: int = 200) -> None:
        if status >= 400:
            self.close_connection = True
        body = json.dumps(data, ensure_ascii=False).encode('utf-8', 'replace')
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if status == 200 and isinstance(self.connection, ssl.SSLSocket) and getattr(self, "sender", None) is not None:
            self.send_header("X-LD-Next-Nonce", self.state.trust.issue())
        self.end_headers()
        self.wfile.write(body)
        if not self.close_connection:
            try:
                self.connection.settimeout(self.timeout)
            except OSError:
                pass

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length > 4 * 1024 * 1024:
            raise ValueError('消息过大，请改用文件传输')
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError('请求内容不完整')
        try:
            data = json.loads(raw.decode('utf-8'))
            json.dumps(data, ensure_ascii=False, allow_nan=False).encode('utf-8')
        except (ValueError, RecursionError) as exc:
            raise ValueError('请求内容无效') from exc
        if not isinstance(data, dict):
            raise ValueError('请求必须为 JSON 对象')
        return data

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._allow(path):
            return
        query = urllib.parse.parse_qs(parsed.query)

        if path.startswith("/v3/") or path == "/v3":
            rel_ui = "index.html" if path in ("/v3", "/v3/") else path[len("/v3/"):]
            if not FRONTEND_DIR.is_dir():
                self._send_json({"error": "Frontend v3 missing"}, 404)
                return
            try:
                target = (FRONTEND_DIR / rel_ui).resolve()
                if not target.is_relative_to(FRONTEND_DIR.resolve()) or not target.is_file():
                    self._send_json({"error": "Not found"}, 404)
                    return
                data = target.read_bytes()
            except OSError:
                self._send_json({"error": "Not found"}, 404)
                return
            ctype, _ = mimetypes.guess_type(target.name)
            if target.suffix == ".js":
                ctype = "application/javascript; charset=utf-8"
            elif target.suffix == ".css":
                ctype = "text/css; charset=utf-8"
            elif target.suffix == ".html":
                ctype = "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'same-origin')
            self.send_header("Content-Type", ctype or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/" or path == "/index.html":
            index_file = WEB_DIR / "index.html"
            if not index_file.exists():
                self._send_json({"error": "UI file missing"}, 500)
                return
            data = index_file.read_bytes()
            self.send_response(200)
            self.send_header('X-Frame-Options', 'DENY')
            # WebKit sends Origin: null on same-origin POST under no-referrer.
            # Preserve the local origin without sending a referrer to LAN peers.
            self.send_header('Referrer-Policy', 'same-origin')
            self.send_header('Content-Security-Policy', "default-src 'self'; connect-src 'self'; img-src 'self' data: blob:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/manifest.json":
            manifest = {
                "name": "LanDrop · 局域网快传",
                "short_name": "LanDrop",
                "start_url": "/",
                "display": "standalone",
                "background_color": "#f3f5f8",
                "theme_color": "#2f6bff",
                "icons": [
                    {"src": "/icon.png", "sizes": "1024x1024", "type": "image/png", "purpose": "any maskable"}
                ],
            }
            self._send_json(manifest)
            return

        if path == "/icon.png":
            icon_file = ASSETS_DIR / "landrop_1024.png"
            if not icon_file.exists():
                self._send_json({"error": "Icon not found"}, 404)
                return
            data = icon_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            self.wfile.write(data)
            return

        if path == '/api/challenge':
            nonce = self.state.trust.issue()
            ident = self.state.trust.identity
            payload = dict(nonce=nonce, fingerprint=ident.fingerprint)
            c_nonce = query.get('c', [''])[0].strip().lower()
            if _is_valid_client_nonce(c_nonce):
                payload['certificate'] = ident.certificate
                payload['server_sig'] = ident.sign(tunnel_challenge_transcript(c_nonce, nonce, ident.fingerprint))
            self._send_json(payload)
            return
        if path in ('/api/relay/auth-check', '/api/relay/shared'):
            return relay.dispatch(self, path)
        if path in ('/api/info', '/api/local-config'):
            cfg = self.state.config
            if path == '/api/local-config':
                info = cfg.to_public_dict()
                info['trusted'] = self.state.trust.peers()
            else:
                import platform
                info = dict(device_id=cfg.device_id, device_name=cfg.device_name,
                            http_port=cfg.http_port, discovery_port=cfg.discovery_port,
                            os=platform.system())
            if self._local():
                info['pid'] = os.getpid()
            elif self.headers.get('X-LD-Discover'):
                self.state.discovery.hint_client(self.client_address[0], self.headers['X-LD-Discover'])
            info.update(
                upload_sha256=True,
                resumable_upload=True,
                chunk_size=DEFAULT_RESUMABLE_CHUNK,
                conflict_policies=list(CONFLICT_POLICIES),
                secure=True,
                fingerprint=self.state.trust.identity.fingerprint,
                version=__version__,
            )
            if path == '/api/info':
                c_nonce = (query.get('nonce', [''])[0] or self.headers.get('X-LD-Client-Nonce', '')).strip().lower()
                if _is_valid_client_nonce(c_nonce):
                    ident = self.state.trust.identity
                    info['certificate'] = ident.certificate
                    info['server_sig'] = ident.sign(tunnel_info_transcript(c_nonce, cfg.device_id, ident.fingerprint))
                    info['challenge_nonce'] = self.state.trust.issue()
            self._send_json(info)
            return

        if path == "/api/auth-check":
            self._send_json({"ok": True})
            return

        if path == "/api/diagnostics":
            self._send_json(collect_diagnostics(self.state))
            return

        if path == "/api/wan/status":
            self._send_json(self.state.wan.status())
            return

        if path == "/api/tunnel/status":
            self._send_json(self.state.tunnel.status())
            return

        if path == "/api/tunnel/poll":
            if not self.sender:
                self._send_json({"error": "仅限已配对隧道设备访问"}, 401)
                return
            try:
                wait_s = float(query.get("wait", ["20"])[0])
            except ValueError:
                wait_s = 20.0
            self._send_json(self.state.tunnel.handle_poll(str(self.sender["device_id"]), wait_s=wait_s, sender_info=self.sender))
            return

        if path == "/api/tunnel/file":
            if not self.sender:
                self._send_json({"error": "仅限已配对隧道设备访问"}, 401)
                return
            try:
                job_id = str(query.get("job_id", [""])[0])
                offset = int(query.get("offset", ["0"])[0])
                length = int(query.get("length", ["0"])[0])
                data = self.state.tunnel.handle_file_slice(str(self.sender["device_id"]), job_id, offset, length)
            except Exception as exc:
                status = getattr(exc, "status", None)
                self._send_json({"ok": False, "error": str(exc)}, status if isinstance(status, int) else 400)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/shared-roots":
            self._send_json({"ok": True, "roots": self.state.config.all_shared_roots()})
            return

        if path == "/api/shared/tree":
            root_id = query.get("root_id", ["default"])[0]
            sub = query.get("path", [""])[0].strip("/")
            roots = {r["id"]: r for r in self.state.config.all_shared_roots()}
            root_info = roots.get(root_id)
            if not root_info:
                self._send_json({"ok": False, "error": "共享目录不存在"}, 404)
                return
            base = Path(root_info["path"]).expanduser().resolve()
            target = (base / sub).resolve() if sub else base
            if not target.is_relative_to(base) or not target.is_dir():
                self._send_json({"ok": False, "error": "目录不存在或越界"}, 400)
                return
            items = []
            try:
                for entry in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
                    if entry.name.startswith(".") or entry.is_symlink():
                        continue
                    try:
                        st = entry.lstat()
                    except OSError:
                        continue
                    rel_p = entry.relative_to(base).as_posix()
                    ext = entry.suffix.lower()
                    if entry.is_dir():
                        kind = "folder"
                    elif ext in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"):
                        kind = "image"
                    elif ext in (".mp4", ".mov", ".mkv", ".webm", ".avi"):
                        kind = "video"
                    elif ext in (".zip", ".tar", ".gz", ".7z", ".rar", ".zst", ".dmg", ".apk"):
                        kind = "archive"
                    elif ext in (".fig", ".sketch", ".psd", ".ai"):
                        kind = "design"
                    else:
                        kind = "doc"
                    items.append({
                        "name": entry.name,
                        "kind": kind,
                        "size": 0 if entry.is_dir() else st.st_size,
                        "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
                        "rel_path": rel_p,
                    })
                    if len(items) >= 500:
                        break
            except OSError:
                self._send_json({"ok": False, "error": "无法读取该目录"}, 400)
                return
            self._send_json({"ok": True, "root_id": root_id, "root_path": str(base), "path": sub, "items": items})
            return

        if path == "/api/peers":
            lan_peers = self.state.discovery.list_peers()
            lan_online_ids = {p["device_id"] for p in lan_peers if p.get("online", True)}
            tunnel_peers = [p for p in self.state.tunnel.list_peers() if p["device_id"] not in lan_online_ids]
            taken_ids = lan_online_ids | {p["device_id"] for p in tunnel_peers}
            wan_peers = [p for p in self.state.wan.list_peers() if p["device_id"] not in taken_ids]
            overlay_ids = {p["device_id"] for p in tunnel_peers} | {p["device_id"] for p in wan_peers}
            merged = [p for p in lan_peers if p["device_id"] not in overlay_ids] + tunnel_peers + wan_peers
            self._send_json({"peers": merged})
            return

        if path == "/api/history":
            self._send_json(self.state.snapshot())
            return

        if path == "/api/shared":
            shared_dir = Path(self.state.config.shared_dir)
            self._send_json({
                "shared_dir": str(shared_dir) if self._local() else "",
                "files": list_shared_files(shared_dir),
            })
            return

        if path == "/api/preview":
            if not self._local():
                self._reject("仅限本机管理界面", 403)
                return
            raw_id = (query.get("id", [""])[0] or "").strip()
            try:
                entry_id = int(raw_id)
                if entry_id <= 0:
                    raise ValueError("invalid id")
            except ValueError:
                self._send_json({"error": "Invalid id"}, 400)
                return
            entry = next(
                (h for h in self.state.snapshot()["history"] if h.get("id") == entry_id),
                None,
            )
            rel = str(entry.get("rel_path") or entry.get("filename") or "") if entry else ""
            if not entry or entry.get("direction") == "sent" or not rel:
                self._send_json({"error": "Preview not found"}, 404)
                return
            ext = Path(rel).suffix.lower()
            allowed_img = {
                ".png": "image/png",
                ".jpg": "image/jpeg",
                ".jpeg": "image/jpeg",
                ".gif": "image/gif",
                ".webp": "image/webp",
                ".bmp": "image/bmp",
                ".avif": "image/avif",
            }
            if ext not in allowed_img:
                self._send_json({"error": "Unsupported preview type"}, 415)
                return
            from .storage import open_regular
            started = False
            try:
                with open_regular(Path(self.state.config.download_dir), rel, shared=False) as f:
                    size = os.fstat(f.fileno()).st_size
                    if size > 25 * 1024 * 1024:
                        self._send_json({"error": "Image too large to preview"}, 415)
                        return
                    ctype = mimetypes.guess_type(rel)[0] or allowed_img[ext]
                    if ctype == "application/octet-stream":
                        ctype = allowed_img[ext]
                    started = True
                    self.send_response(200)
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Type", ctype)
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Cross-Origin-Resource-Policy", "same-origin")
                    self.send_header("Content-Length", str(size))
                    self.end_headers()
                    rem = size
                    while rem:
                        chunk = f.read(min(CHUNK_SIZE, rem))
                        if not chunk:
                            self.close_connection = True
                            break
                        self.wfile.write(chunk)
                        rem -= len(chunk)
            except (ValueError, OSError):
                if not started:
                    self._send_json({"error": "Preview not found"}, 404)
                else:
                    self.close_connection = True
            return

        if path in ('/api/shared/download', '/api/received/download'):
            rel = query.get("path", [""])[0]
            if not rel:
                self._send_json({"error": "Missing path"}, 400)
                return
            shared = path == '/api/shared/download'
            cfg = self.state.config
            self._stream_file(Path(cfg.shared_dir if shared else cfg.download_dir), rel, shared)
            return

        self._send_json({"error": "Not found"}, 404)

    def _stream_file(self, base: Path, rel: str, shared: bool) -> None:
        from .storage import open_regular
        started = False
        try:
            with open_regular(base, rel, shared=shared) as f:
                file_path = Path(f.name)
                size = os.fstat(f.fileno()).st_size
                digest = hashlib.sha256()
                if shared:
                    remaining = size
                    while remaining:
                        chunk = f.read(min(CHUNK_SIZE, remaining))
                        if not chunk:
                            raise OSError('文件已改变')
                        digest.update(chunk)
                        remaining -= len(chunk)
                    f.seek(0)
                started = True
                self.send_response(200)
                self.send_header('Cache-Control', 'no-store')
                if shared:
                    self.send_header('X-Content-SHA256', digest.hexdigest())
                self.send_header('Content-Type', mimetypes.guess_type(file_path.name)[0] or 'application/octet-stream')
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.send_header('Content-Length', str(size))
                self.send_header('Content-Disposition', "attachment; filename*=UTF-8''" + urllib.parse.quote(file_path.name))
                self.end_headers()
                while size:
                    chunk = f.read(min(CHUNK_SIZE, size))
                    if not chunk:
                        self.close_connection = True
                        break
                    self.wfile.write(chunk)
                    size -= len(chunk)
        except (ValueError, OSError):
            if not started:
                self._send_json({'error': 'File not found'}, 404)
            self.close_connection = True
        finally:
            if not self.close_connection:
                try:
                    self.connection.settimeout(self.timeout)
                except OSError:
                    pass

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._allow(path):
            return

        if path in ('/api/trust', '/api/inspect', '/api/revoke', '/api/relay/clipboard',
                    '/api/relay/upload', '/api/relay/upload-init', '/api/relay/upload-chunk',
                    '/api/relay/upload-complete', '/api/relay/upload-cancel', '/api/relay/pull-shared'):
            return relay.dispatch(self, path)
        if path == '/api/discover':
            try:
                self._read_json()
            except ValueError:
                return self._send_json({'error': '请求内容无效'}, 400)
            self.state.discovery.refresh()
            self._send_json({'ok': True})
            return

        if path == "/api/upload":
            self._handle_upload()
            return

        if path == "/api/upload/init":
            self._handle_upload_init()
            return

        if path == "/api/upload/chunk":
            self._handle_upload_chunk()
            return

        if path == "/api/upload/complete":
            self._handle_upload_complete()
            return

        if path == "/api/upload/cancel":
            self._handle_upload_cancel()
            return

        if path == "/api/clipboard":
            self._handle_clipboard()
            return

        if path == "/api/wan/code":
            self._send_json(self.state.wan.refresh_code())
            return

        if path == "/api/wan/connect":
            try:
                body = self._read_json()
                self._send_json(self.state.wan.connect_code(str(body.get("code") or "")))
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/wan/relay":
            try:
                body = self._read_json()
                token = body.get("relay_token") if "relay_token" in body else None
                self._send_json(self.state.wan.set_relay_url(str(body.get("relay_url") or ""), token=token))
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/wan/probe":
            try:
                self._send_json(self.state.wan.probe_network())
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/wan/p2p/invite":
            try:
                self._send_json(self.state.wan.create_p2p_invite())
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/wan/p2p/connect":
            try:
                body = self._read_json()
                self._send_json(self.state.wan.connect_p2p_ticket(str(body.get("ticket") or "")))
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/wan/disconnect":
            try:
                body = self._read_json()
                self._send_json(self.state.wan.disconnect(str(body.get("device_id") or "")))
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/tunnel/hello":
            try:
                res = self.state.tunnel.handle_hello(self._read_json())
                status = int(res.get("status") or 200) if res.get("ok") is False else 200
                self._send_json(res, status)
            except Exception as e:
                status = getattr(e, "status", None)
                self._send_json({"ok": False, "error": str(e)}, status if isinstance(status, int) else 400)
            return

        if path == "/api/tunnel/ack":
            if not self.sender:
                self._send_json({"error": "仅限已配对隧道设备访问"}, 401)
                return
            try:
                self._send_json(self.state.tunnel.handle_ack(str(self.sender["device_id"]), self._read_json()))
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/tunnel/bye":
            if not self.sender:
                self._send_json({"error": "仅限已配对隧道设备访问"}, 401)
                return
            self.state.tunnel.handle_bye(str(self.sender["device_id"]))
            self._send_json({"ok": True})
            return

        if path == "/api/tunnel/start":
            try:
                self._send_json(self.state.tunnel.start_host_tunnel())
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/tunnel/stop":
            self._send_json(self.state.tunnel.stop_host_tunnel())
            return

        if path == "/api/tunnel/custom":
            try:
                body = self._read_json()
                self._send_json(self.state.tunnel.set_custom_url(str(body.get("custom_url") or "")))
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/tunnel/connect":
            try:
                body = self._read_json()
                self._send_json(self.state.tunnel.connect_remote(str(body.get("url") or body.get("link") or "")))
            except Exception as e:
                status = getattr(e, "status", None)
                self._send_json({"ok": False, "error": str(e)}, status if isinstance(status, int) else 400)
            return

        if path == "/api/tunnel/disconnect":
            try:
                body = self._read_json()
                self._send_json(self.state.tunnel.disconnect(str(body.get("device_id") or "")))
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/shared-roots":
            try:
                body = self._read_json()
                raw_path = str(body.get("path") or "").strip()
                if not raw_path:
                    raise ValueError("请输入共享目录路径")
                directory = Path(raw_path).expanduser()
                if not directory.is_absolute():
                    raise ValueError("请选择绝对路径")
                if not directory.is_dir():
                    raise ValueError("目录不存在，请检查路径")
                resolved = str(directory.resolve())
                alias = str(body.get("name") or directory.name or "自定义目录").strip()[:60]
                rid = "root-" + hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:10]
                with self.state.settings_lock:
                    cfg = self.state.config
                    cfg.shared_roots = [r for r in cfg.shared_roots if r.get("id") != rid]
                    cfg.shared_roots.append({"id": rid, "name": alias, "path": resolved})
                    cfg.save()
                self.state.diag_log.add('shared', f'added custom shared root {rid}')
                self._send_json({"ok": True, "roots": self.state.config.all_shared_roots()})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/peers/pin":
            try:
                body = self._read_json()
                device_id = str(body.get("device_id") or "").strip()
                pinned = body.get("pinned")
                if not ID.fullmatch(device_id) or not isinstance(pinned, bool):
                    raise ValueError("参数无效：需要合法 device_id 和布尔值 pinned")
                with self.state.settings_lock:
                    cfg = self.state.config
                    before = list(cfg.unpinned_peers)
                    if pinned:
                        cfg.unpinned_peers = [p for p in before if p != device_id]
                    elif device_id not in before:
                        if len(before) >= config_module.MAX_UNPINNED_PEERS:
                            raise ValueError("取消固定设备记录已达上限")
                        cfg.unpinned_peers = before + [device_id]
                    if cfg.unpinned_peers != before:
                        try:
                            cfg.save()
                        except Exception:
                            cfg.unpinned_peers = before
                            raise
                self._send_json({
                    "ok": True,
                    "device_id": device_id,
                    "pinned": pinned,
                    "unpinned_peers": list(cfg.unpinned_peers),
                })
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/peers/manual":
            try:
                body = self._read_json()
                address = str(body.get("address") or "").strip()
                peer = self.state.discovery.add_manual_peer(address)
                if peer:
                    self._send_json({"ok": True, "peer": peer})
                else:
                    self._send_json(
                        {"ok": False, "error": "无法连接到该地址，请确认对方已启动 LanDrop 且防火墙已放行"},
                        400,
                    )
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/open-folder":
            try:
                body = self._read_json()
                kind = str(body.get("kind") or "downloads")
                rel = str(body.get("rel_path") or "").strip()
                if kind == "shared":
                    target = Path(self.state.config.shared_dir)
                else:
                    target = Path(self.state.config.download_dir)
                    if rel:
                        candidate = (target / rel).resolve()
                        if not candidate.is_relative_to(target.resolve()):
                            self._send_json({'ok': False, 'error': '文件不在接收目录内'}, 400)
                            return
                        if not candidate.is_file():
                            self._send_json({'ok': False, 'error': '文件已移动或删除', 'folder': str(target)})
                            return
                        target = candidate
                if not rel or kind == 'shared':
                    target.mkdir(parents=True, exist_ok=True)
                ok = open_in_file_manager(target)
                folder = target.parent if rel and kind != 'shared' else target
                self._send_json({'ok': ok, 'path': str(target), 'folder': str(folder)})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/settings":
            try:
                body = self._read_json()
                cfg = self.state.config
                changes = {}
                if 'pin' in body:
                    raise ValueError('2.2 不再使用 PIN，请核对并信任设备指纹')
                if str(body.get('device_name') or '').strip():
                    changes['device_name'] = str(body['device_name']).strip()[:60]
                for key in ('download_dir', 'shared_dir'):
                    value = str(body.get(key) or '').strip()
                    if value and value != getattr(cfg, key):
                        directory = Path(value).expanduser()
                        if not directory.is_absolute():
                            raise ValueError('请选择绝对路径')
                        directory.mkdir(parents=True, exist_ok=True)
                        changes[key] = str(directory.resolve())
                with self.state.settings_lock:
                    before = {k: getattr(cfg, k) for k in changes}
                    try:
                        for k, v in changes.items():
                            setattr(cfg, k, v)
                        cfg.save()
                    except Exception:
                        for k, v in before.items():
                            setattr(cfg, k, v)
                        raise
                self._send_json({"ok": True, "config": cfg.to_public_dict()})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/history/record":
            try:
                body = self._read_json()
                raw_peer_id = str(body.get("peer_id") or "").strip()
                entry = {
                    "direction": str(body.get("direction") or "sent"),
                    "filename": str(body.get("filename") or "file"),
                    "rel_path": str(body.get("rel_path") or ""),
                    "size": int(body.get("size") or 0),
                    "size_text": format_size(int(body.get("size") or 0)),
                    "peer": str(body.get("peer") or ""),
                    "peer_id": raw_peer_id if ID.fullmatch(raw_peer_id) else "",
                    "speed_mbps": round(float(body.get("speed_mbps") or 0), 2),
                    "sha256": str(body.get("sha256") or ""),
                }
                saved = self.state.add_history(entry)
                self._send_json({"ok": True, "entry": saved})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        self._send_json({"error": "Not found"}, 404)

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self._allow(path):
            return
        if path == "/api/history":
            query = urllib.parse.parse_qs(parsed.query)
            peer_id = (query.get("peer_id", [""])[0] or "").strip() or None
            self.state.clear(peer_id)
            self._send_json({"ok": True, "peer_id": peer_id or ""})
            return
        if path == "/api/shared-roots":
            try:
                body = self._read_json()
                rid = str(body.get("id") or "").strip()
                with self.state.settings_lock:
                    cfg = self.state.config
                    cfg.shared_roots = [r for r in cfg.shared_roots if r.get("id") != rid]
                    cfg.save()
                self._send_json({"ok": True, "roots": self.state.config.all_shared_roots()})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return
        if path == "/api/peers/pin":
            try:
                body = self._read_json()
                device_id = str(body.get("device_id") or "").strip()
                pinned = body.get("pinned")
                if not ID.fullmatch(device_id) or not isinstance(pinned, bool):
                    raise ValueError("参数无效：需要合法 device_id 和布尔值 pinned")
                with self.state.settings_lock:
                    cfg = self.state.config
                    before = list(cfg.unpinned_peers)
                    if pinned:
                        cfg.unpinned_peers = [p for p in before if p != device_id]
                    elif device_id not in before:
                        if len(before) >= config_module.MAX_UNPINNED_PEERS:
                            raise ValueError("取消固定设备记录已达上限")
                        cfg.unpinned_peers = before + [device_id]
                    if cfg.unpinned_peers != before:
                        try:
                            cfg.save()
                        except Exception:
                            cfg.unpinned_peers = before
                            raise
                self._send_json({
                    "ok": True,
                    "device_id": device_id,
                    "pinned": pinned,
                    "unpinned_peers": list(cfg.unpinned_peers),
                })
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return

        if path == "/api/peers/manual":
            try:
                body = self._read_json()
                self.state.discovery.remove_manual_peer(str(body.get("address") or ""))
                self._send_json({"ok": True})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return
        self._send_json({"error": "Not found"}, 404)

    def _sender_identity(self) -> Tuple[str, str]:
        if self.sender:
            return str(self.sender['device_id']), str(self.sender['device_name'])
        return 'local', self.state.config.device_name

    def _handle_upload_init(self) -> None:
        try:
            body = self._read_json()
            sender_id, sender_name = self._sender_identity()
            raw_rel = str(body.get('rel_path') or body.get('filename') or 'file.bin')
            size = body.get('size')
            sha256 = str(body.get('sha256') or '')
            chunk_size = body.get('chunk_size', DEFAULT_RESUMABLE_CHUNK)
            conflict = str(body.get('conflict') or 'rename')
            result = self.state.resumable.init_session(
                sender_id, sender_name, raw_rel, size, sha256, chunk_size, conflict
            )
            if result.get('skipped'):
                entry = self.state.add_history({
                    'direction': 'received',
                    'filename': result.get('filename') or Path(raw_rel).name,
                    'rel_path': result.get('rel_path') or '',
                    'size': int(size or 0),
                    'size_text': format_size(int(size or 0)),
                    'peer': sender_name,
                    'peer_id': sender_id if self.sender else '',
                    'speed_mbps': 0.0,
                    'sha256': sha256[:16].lower(),
                    'verified': False,
                    'skipped': True,
                })
                result['entry'] = entry
            self._send_json(result)
        except ResumableError as exc:
            self._send_json({'ok': False, 'error': str(exc), 'code': exc.code}, exc.status)
        except ValueError as exc:
            self._send_json({'ok': False, 'error': str(exc)}, 400)
        except OSError:
            self._send_json({'ok': False, 'error': '写入失败，请检查目录权限和磁盘空间'}, 500)

    def _handle_upload_chunk(self) -> None:
        content_length_raw = self.headers.get('Content-Length')
        if content_length_raw is None:
            self._send_json({'ok': False, 'error': 'Missing Content-Length header'}, 411)
            return
        try:
            sender_id, _ = self._sender_identity()
            upload_id = str(self.headers.get('X-Upload-Id') or '').strip()
            chunk_index = int(self.headers.get('X-Chunk-Index') or '-1')
            chunk_sha = str(self.headers.get('X-Chunk-SHA256') or '').strip()
            length = int(content_length_raw)
            result = self.state.resumable.write_chunk(
                sender_id, upload_id, chunk_index, self.rfile, length, chunk_sha
            )
            self._send_json(result)
        except ResumableError as exc:
            self._send_json({'ok': False, 'error': str(exc), 'code': exc.code}, exc.status)
        except ValueError as exc:
            self._send_json({'ok': False, 'error': str(exc)}, 400)
        except OSError:
            self._send_json({'ok': False, 'error': '分块写入失败，请检查目录权限和磁盘空间'}, 500)

    def _handle_upload_complete(self) -> None:
        try:
            body = self._read_json()
            sender_id, _ = self._sender_identity()
            upload_id = str(body.get('upload_id') or '').strip()
            dest, total, digest, skipped, sender_name, elapsed = self.state.resumable.complete_session(
                sender_id, upload_id
            )
            root = Path(self.state.config.download_dir).resolve()
            entry = self.state.add_history({
                'direction': 'received',
                'filename': dest.name,
                'rel_path': dest.relative_to(root).as_posix(),
                'saved_to': str(dest),
                'size': total,
                'size_text': format_size(total),
                'peer': sender_name,
                'peer_id': sender_id if self.sender else '',
                'speed_mbps': round(total / 1048576 / elapsed, 2),
                'sha256': digest[:16],
                'verified': True,
                'skipped': skipped,
            })
            public = entry if self._local() else {k: v for k, v in entry.items() if k != 'saved_to'}
            self._send_json({'ok': True, 'entry': public, 'sha256': digest, 'skipped': skipped})
        except ResumableError as exc:
            self._send_json({'ok': False, 'error': str(exc), 'code': exc.code}, exc.status)
        except ValueError as exc:
            self._send_json({'ok': False, 'error': str(exc)}, 400)
        except OSError:
            self._send_json({'ok': False, 'error': '完成合并失败，请检查目录权限和磁盘空间'}, 500)

    def _handle_upload_cancel(self) -> None:
        try:
            body = self._read_json()
            sender_id, _ = self._sender_identity()
            upload_id = str(body.get('upload_id') or '').strip()
            self.state.resumable.cancel_session(sender_id, upload_id)
            self._send_json({'ok': True})
        except ResumableError as exc:
            self._send_json({'ok': False, 'error': str(exc), 'code': exc.code}, exc.status)
        except ValueError as exc:
            self._send_json({'ok': False, 'error': str(exc)}, 400)
        except OSError:
            self._send_json({'ok': False, 'error': '清理临时文件失败'}, 500)

    def _handle_upload(self) -> None:
        if self.sender and not HEX.fullmatch(self.headers.get('X-Content-SHA256', '')):
            self._reject('缺少 SHA-256 校验值', 400)
            return
        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            self._send_json({"ok": False, "error": "Missing Content-Length header"}, 411)
            return
        try:
            raw_rel = self.headers.get('X-Relative-Path') or self.headers.get('X-Filename') or 'file.bin'
            sender = urllib.parse.unquote(self.headers.get('X-Sender') or self.client_address[0])
            if self.sender:
                sender = self.sender['device_name']
            self._receive(self.rfile, urllib.parse.unquote(raw_rel), sender, int(content_length_raw),
                          self.headers.get('X-Content-SHA256', ''),
                          peer_id=str(self.sender['device_id']) if self.sender else '')
        except ValueError as exc:
            self._send_json({'ok': False, 'error': str(exc)}, 400)
        except OSError:
            self._send_json({'ok': False, 'error': '写入失败，请检查目录权限和磁盘空间'}, 500)

    def _receive(self, stream, raw_rel, sender, length, expected, peer_id=''):
        root = Path(self.state.config.download_dir).resolve()
        start = time.monotonic()
        dest, total, digest = receive(stream, root, sanitize_rel_path(raw_rel), length, expected)
        elapsed = max(time.monotonic() - start, .001)
        entry = self.state.add_history({
            'direction': 'received', 'filename': dest.name,
            'rel_path': dest.relative_to(root).as_posix(), 'saved_to': str(dest),
            'size': total, 'size_text': format_size(total), 'peer': sender, 'peer_id': peer_id,
            'speed_mbps': round(total / 1048576 / elapsed, 2),
            'sha256': digest[:16], 'verified': bool(expected),
        })
        public = entry if self._local() else {k: v for k, v in entry.items() if k != 'saved_to'}
        self._send_json({'ok': True, 'entry': public, 'sha256': digest})

    def _handle_clipboard(self) -> None:
        try:
            body = self._read_json()
            text = body.get('text')
            if not isinstance(text, str) or not text.strip():
                if isinstance(self.connection, ssl.SSLSocket):
                    self.state.diag_log.add('peer', f'POST /api/clipboard from {self.client_address[0]} -> 400: empty text')
                self._send_json({"ok": False, "error": "内容不能为空"}, 400)
                return
            sender = str(body.get("sender") or self.client_address[0])
            if self.sender:
                sender = self.sender['device_name']
                peer_id = str(self.sender['device_id'])
                peer_name = sender
                direction = 'received'
            else:
                local_record = self._local() and self.headers.get('X-LanDrop-Local') == '1'
                direction = 'sent' if local_record and body.get('direction') == 'sent' else 'received'
                raw_pid = str(body.get('peer_id') or '').strip()
                peer_id = raw_pid if ID.fullmatch(raw_pid) else ''
                peer_name = str(body.get('peer') or '').strip()[:128]
            msg = self.state.add_message(text=text, sender=sender, direction=direction, peer_id=peer_id, peer_name=peer_name)
            self._send_json({"ok": True, "message": msg})
        except Exception as e:
            if isinstance(self.connection, ssl.SSLSocket):
                self.state.diag_log.add('peer', f'POST /api/clipboard from {self.client_address[0]} -> 400: {e}')
            self._send_json({"ok": False, "error": str(e)}, 400)
