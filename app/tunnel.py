"""Pluggable HTTPS Tunnel (Scheme D) engine for LanDrop.

Supports:
- One-click cloudflared Quick Tunnel (`--protocol http2`, TCP 443 -> 100% compatible with Clash TUN & proxies)
- Custom external HTTPS endpoints (Tailscale Funnel / frp / ngrok / Caddy) with zero vendor lock-in
- End-to-end device identity binding (ECDSA signatures + SHA-256 leaf fingerprint over Web PKI HTTPS)
- Full bidirectional chat, 4 MiB chunked file transfers, and shared-box browsing over a single tunnel
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import config as config_module
from .identity import Identity
from .storage import (
    CONFLICT_POLICIES,
    DISK_RESERVE_BYTES,
    check_disk_space,
    publish_from_path,
    sanitize_rel_path,
)
from .transport import (
    HEX,
    ID,
    PairError,
    proof,
    public_ssl_context,
    tunnel_challenge_transcript,
    tunnel_fast_hello_transcript,
    tunnel_hello_transcript,
    tunnel_info_transcript,
)

TUNNEL_PEER_TTL_S = 180.0
TUNNEL_CHUNK_MAX = 4 * 1024 * 1024
TUNNEL_OUTBOX_DIR = '.landrop-tunnel-out'
TUNNEL_INBOX_DIR = '.landrop-tunnel-in'
_TRY_CF_RE = re.compile(r'https://[a-z0-9-]+\.trycloudflare\.com', re.IGNORECASE)
_CLIENT_NONCE_RE = re.compile(r'^[0-9a-f]{16,64}$')
_RESERVED_TRY_CF_HOSTS = frozenset({'api.trycloudflare.com', 'www.trycloudflare.com', 'trycloudflare.com'})


def _extract_trycloudflare_url(line: str) -> str:
    for cand in _TRY_CF_RE.findall(line or ''):
        host = (urllib.parse.urlsplit(cand).hostname or '').lower()
        if not host or host in _RESERVED_TRY_CF_HOSTS:
            continue
        sub = host.removesuffix('.trycloudflare.com')
        if '-' not in sub:
            continue
        return cand.rstrip('/')
    return ''


def _is_valid_client_nonce(val: str) -> bool:
    return bool(_CLIENT_NONCE_RE.fullmatch((val or '').strip().lower()))


def parse_tunnel_link(raw: str, *, allow_localhost_http: bool = False) -> Tuple[str, str]:
    """Parse landrop://connect?u=...&f=..., https://host#ld=fp, or bare https://host."""
    text = str(raw or '').strip()
    if not text:
        raise ValueError('请输入或粘贴 HTTPS 隧道链接')
    expected_fp = ''
    target_url = text
    if text.lower().startswith('landrop://'):
        parsed = urllib.parse.urlsplit(text)
        qs = urllib.parse.parse_qs(parsed.query)
        target_url = (qs.get('u') or qs.get('url') or [''])[0].strip()
        expected_fp = (qs.get('f') or qs.get('fp') or [''])[0].strip().lower()
        if not target_url:
            raise ValueError('链接缺少隧道地址参数')
    parsed_u = urllib.parse.urlsplit(target_url)
    scheme = parsed_u.scheme.lower()
    host = (parsed_u.hostname or '').strip()
    if scheme != 'https' and not (allow_localhost_http and scheme == 'http' and host == '127.0.0.1'):
        raise ValueError('隧道地址必须使用 https://')
    if not host:
        raise ValueError('无效的隧道域名或地址')
    if parsed_u.fragment and not expected_fp:
        frag = parsed_u.fragment.strip()
        if frag.lower().startswith('ld='):
            expected_fp = frag[3:].strip().lower()
    if expected_fp and not HEX.fullmatch(expected_fp):
        raise ValueError('链接中的设备指纹格式无效')
    netloc = f'{host}:{parsed_u.port}' if parsed_u.port else host
    if ':' in host and not host.startswith('['):
        netloc = f'[{host}]:{parsed_u.port}' if parsed_u.port else f'[{host}]'
    base_path = parsed_u.path.rstrip('/')
    base_url = f'{scheme}://{netloc}{base_path}'
    return base_url, expected_fp


def build_tunnel_links(base_url: str, fingerprint: str) -> Tuple[str, str]:
    clean_base = base_url.strip().rstrip('/')
    clean_fp = fingerprint.strip().lower()
    share_url = f'{clean_base}#ld={clean_fp}'
    qr_uri = f'landrop://connect?u={urllib.parse.quote(clean_base, safe="")}&f={clean_fp}'
    return share_url, qr_uri


def _cloudflared_asset_name() -> Tuple[str, bool]:
    """Return (release_asset_filename, is_tgz) for the current OS & CPU."""
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    is_arm = mach in ('arm64', 'aarch64')
    if sys_name == 'darwin':
        return ('cloudflared-darwin-arm64.tgz' if is_arm else 'cloudflared-darwin-amd64.tgz'), True
    if sys_name == 'windows':
        return ('cloudflared-windows-arm64.exe' if is_arm else 'cloudflared-windows-amd64.exe'), False
    if sys_name == 'linux':
        return ('cloudflared-linux-arm64' if is_arm else 'cloudflared-linux-amd64'), False
    raise RuntimeError(f'暂不支持自动下载 cloudflared（系统：{platform.system()} {platform.machine()}），请手动安装或填写自定义 HTTPS 入口')


class _TunnelHttpError(ValueError):
    def __init__(self, message: str, status: int) -> None:
        super().__init__(message)
        self.status = status


class _InboundTunnelJob:
    def __init__(
        self,
        job_id: str,
        peer_id: str,
        rel_path: str,
        filename: str,
        size: int,
        sha256: str,
        conflict: str,
        path: Path,
        chunk_size: int,
    ) -> None:
        self.job_id = job_id
        self.peer_id = peer_id
        self.rel_path = rel_path
        self.filename = filename
        self.size = size
        self.sha256 = sha256.lower()
        self.conflict = conflict
        self.path = path
        self.chunk_size = chunk_size
        self.received_chunks: set[int] = set()
        self.lock = threading.Lock()
        self.created_at = time.monotonic()


class _InboundTunnelPeer:
    def __init__(self, device_id: str, device_name: str, os_name: str, fingerprint: str) -> None:
        self.device_id = device_id
        self.device_name = device_name
        self.os_name = os_name
        self.fingerprint = fingerprint
        self.last_seen = time.monotonic()
        self.cond = threading.Condition(threading.Lock())
        self.queue: List[Dict[str, Any]] = []
        self.pending_acks: Dict[str, Tuple[threading.Event, List[Optional[Dict[str, Any]]]]] = {}

    def push_event(self, event: Dict[str, Any]) -> None:
        with self.cond:
            self.queue.append(event)
            self.cond.notify_all()


class _OutboundTunnelClient:
    def __init__(
        self,
        device_id: str,
        device_name: str,
        os_name: str,
        fingerprint: str,
        base_url: str,
    ) -> None:
        self.device_id = device_id
        self.device_name = device_name
        self.os_name = os_name
        self.fingerprint = fingerprint
        self.base_url = base_url
        self.connected_at = time.time()
        self.last_seen = time.monotonic()
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.error = ''


class TunnelManager:
    """Manages host HTTPS tunnel (cloudflared / custom URL) and bidirectional tunnel clients."""

    def __init__(self, state: Any) -> None:
        self._state = state
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._tunnel_state = 'stopped'  # stopped | downloading | starting | running | error
        self._tunnel_url = ''
        self._tunnel_error = ''
        self._test_ssl_context: Optional[ssl.SSLContext] = None
        self._inbound: Dict[str, _InboundTunnelPeer] = {}
        self._jobs: Dict[str, _InboundTunnelJob] = {}
        self._outbound: Dict[str, _OutboundTunnelClient] = {}
        self._seen_fast_hellos: Dict[Tuple[str, str], float] = {}

    @property
    def custom_url(self) -> str:
        return str(getattr(self._state.config, 'wan_custom_tunnel_url', '') or '').strip().rstrip('/')

    def _ssl_ctx(self) -> ssl.SSLContext:
        return self._test_ssl_context if self._test_ssl_context is not None else public_ssl_context()

    def _bin_target_path(self) -> Path:
        name = 'cloudflared.exe' if os.name == 'nt' else 'cloudflared'
        return config_module.CONFIG_DIR / 'bin' / name

    def find_cloudflared(self) -> Optional[Path]:
        local = self._bin_target_path()
        if local.is_file():
            return local
        found = shutil.which('cloudflared')
        if found:
            return Path(found)
        for cand in ('/opt/homebrew/bin/cloudflared', '/usr/local/bin/cloudflared'):
            p = Path(cand)
            if p.is_file():
                return p
        return None

    def ensure_cloudflared(self) -> Path:
        existing = self.find_cloudflared()
        if existing is not None:
            return existing
        asset, is_tgz = _cloudflared_asset_name()
        dl_url = f'https://github.com/cloudflare/cloudflared/releases/latest/download/{asset}'
        dest = self._bin_target_path()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._tunnel_state = 'downloading'
            self._tunnel_error = ''
        self._state.diag_log.add('tunnel', f'downloading cloudflared ({asset})')
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self._ssl_ctx()))
        req = urllib.request.Request(dl_url, headers={'User-Agent': 'LanDrop/3.0'})
        with tempfile.TemporaryDirectory(dir=dest.parent) as td:
            tmp_dl = Path(td) / asset
            with opener.open(req, timeout=120) as resp, tmp_dl.open('wb') as out:
                while not self._stop.is_set():
                    chunk = resp.read(256 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
            if self._stop.is_set():
                raise RuntimeError('已取消下载')
            tmp_bin = Path(td) / dest.name
            if is_tgz:
                with tarfile.open(tmp_dl, 'r:gz') as tf:
                    member = next(
                        (m for m in tf.getmembers() if m.isfile() and os.path.basename(m.name) == 'cloudflared'),
                        None,
                    )
                    if member is None:
                        raise RuntimeError('下载的 cloudflared 压缩包无效')
                    src = tf.extractfile(member)
                    if src is None:
                        raise RuntimeError('无法解压 cloudflared')
                    with src, tmp_bin.open('wb') as out:
                        shutil.copyfileobj(src, out)
            else:
                shutil.move(str(tmp_dl), str(tmp_bin))
            if os.name == 'posix':
                tmp_bin.chmod(0o755)
            os.replace(tmp_bin, dest)
        self._state.diag_log.add('tunnel', f'cloudflared ready at {dest.name}')
        return dest

    def start_host_tunnel(self, auto_download: bool = True) -> Dict[str, Any]:
        with self._lock:
            if self._tunnel_state in ('downloading', 'starting', 'running'):
                return self.status()
            self._tunnel_state = 'starting'
            self._tunnel_error = ''
            self._tunnel_url = ''

        def _runner() -> None:
            try:
                exe = self.find_cloudflared()
                if exe is None:
                    if not auto_download:
                        raise RuntimeError('未检测到 cloudflared，请先安装或填写自定义 HTTPS 入口')
                    exe = self.ensure_cloudflared()
                if self._stop.is_set():
                    return
                with self._lock:
                    self._tunnel_state = 'starting'
                port = self._state.config.http_port
                cmd = [
                    str(exe),
                    'tunnel',
                    '--url', f'https://127.0.0.1:{port}',
                    '--no-tls-verify',
                    '--protocol', 'http2',
                    '--no-autoupdate',
                ]
                flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding='utf-8',
                    errors='replace',
                    creationflags=flags,
                )
                with self._lock:
                    if self._stop.is_set():
                        proc.terminate()
                        return
                    self._proc = proc
                deadline = time.monotonic() + 30.0
                found_url = ''
                assert proc.stdout is not None
                for line in proc.stdout:
                    if self._stop.is_set():
                        break
                    cand_url = _extract_trycloudflare_url(line)
                    if cand_url and not found_url:
                        found_url = cand_url
                        with self._lock:
                            self._tunnel_url = found_url
                            self._tunnel_state = 'running'
                            self._tunnel_error = ''
                        self._state.diag_log.add('tunnel', f'HTTPS tunnel active: {found_url}')
                        break
                    if time.monotonic() > deadline:
                        break
                if not found_url:
                    with self._lock:
                        if self._proc is proc:
                            self._tunnel_state = 'error'
                            self._tunnel_error = '未能获取隧道公网域名，请检查网络或代理设置后重试'
                    self._terminate_proc(proc)
                    return
                # Drain remaining output so cloudflared never blocks on pipe buffer
                for _ in proc.stdout:
                    if self._stop.is_set():
                        break
                with self._lock:
                    if self._proc is proc:
                        self._proc = None
                        self._tunnel_url = ''
                        if self._tunnel_state == 'running':
                            self._tunnel_state = 'stopped'
            except Exception as exc:
                with self._lock:
                    self._tunnel_state = 'error'
                    self._tunnel_error = str(exc) or '隧道启动失败'
                self._state.diag_log.add('tunnel', f'tunnel error: {exc}')

        threading.Thread(target=_runner, name='landrop-tunnel-host', daemon=True).start()
        return self.status()

    def _terminate_proc(self, proc: Optional[subprocess.Popen[str]]) -> None:
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def stop_host_tunnel(self) -> Dict[str, Any]:
        with self._lock:
            proc = self._proc
            self._proc = None
            self._tunnel_url = ''
            self._tunnel_state = 'stopped'
            self._tunnel_error = ''
        self._terminate_proc(proc)
        self._state.diag_log.add('tunnel', 'HTTPS tunnel stopped')
        return self.status()

    def set_custom_url(self, raw_url: str) -> Dict[str, Any]:
        cleaned = str(raw_url or '').strip().rstrip('/')
        if cleaned:
            base, _ = parse_tunnel_link(cleaned, allow_localhost_http=False)
            cleaned = base
        with self._state.settings_lock:
            self._state.config.wan_custom_tunnel_url = cleaned
            self._state.config.save()
        self._state.diag_log.add('tunnel', f'custom tunnel URL {"cleared" if not cleaned else "saved"}')
        return self.status()

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            proc = self._proc
            self._proc = None
            clients = list(self._outbound.values())
            self._outbound.clear()
            inbound = list(self._inbound.values())
            self._inbound.clear()
            jobs = list(self._jobs.values())
            self._jobs.clear()
        self._terminate_proc(proc)
        for c in clients:
            c.stop_event.set()
        for p in inbound:
            with p.cond:
                for ev, holder in p.pending_acks.values():
                    holder[0] = {'ok': False, 'error': '会话已关闭'}
                    ev.set()
                p.pending_acks.clear()
                p.cond.notify_all()
        for j in jobs:
            j.path.unlink(missing_ok=True)
        for dname in (TUNNEL_OUTBOX_DIR, TUNNEL_INBOX_DIR):
            d = Path(self._state.config.download_dir) / dname
            if d.is_dir():
                shutil.rmtree(d, ignore_errors=True)

    # ---------------- HTTP helper (Web PKI HTTPS + system proxy / TUN) ----------------
    def _http_raw(
        self,
        url: str,
        method: str = 'GET',
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
        timeout: float = 15.0,
    ) -> Tuple[int, Any, bytes]:
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self._ssl_ctx()))
        hdrs = dict(headers or {})
        hdrs.setdefault('Connection', 'close')
        hdrs.setdefault('Accept-Encoding', 'identity')
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as err:
            try:
                return err.code, err.headers, err.read()
            finally:
                err.close()

    def _verify_remote_info(self, base_url: str, expected_fp: str) -> Dict[str, Any]:
        c_nonce = secrets.token_hex(16)
        status, _, raw = self._http_raw(f'{base_url}/api/info?nonce={c_nonce}', 'GET', timeout=15.0)
        if status != 200:
            raise _TunnelHttpError(f'无法连接目标隧道（HTTP {status}）', status)
        info = json.loads(raw.decode('utf-8'))
        pid = str(info.get('device_id') or '')
        fp = str(info.get('fingerprint') or '').lower()
        cert = str(info.get('certificate') or '')
        sig = str(info.get('server_sig') or '')
        if not ID.fullmatch(pid) or not HEX.fullmatch(fp):
            raise ValueError('目标设备身份信息无效')
        if pid == self._state.config.device_id or fp == self._state.trust.identity.fingerprint:
            raise ValueError('不能连接本机自己')
        if expected_fp and fp != expected_fp:
            raise PairError('目标隧道设备指纹与链接不一致，已中止连接')
        if not cert or not sig or not Identity.verify(cert, fp, tunnel_info_transcript(c_nonce, pid, fp), sig):
            raise PairError('目标隧道设备签名校验失败，请确认对方为新版 LanDrop')
        return info

    def _fetch_verified_challenge(self, base_url: str, expected_fp: str) -> str:
        c_nonce = secrets.token_hex(16)
        status, _, raw = self._http_raw(f'{base_url}/api/challenge?c={c_nonce}', 'GET', timeout=10.0)
        if status != 200:
            raise _TunnelHttpError(f'无法获取身份验证挑战（HTTP {status}）', status)
        data = json.loads(raw.decode('utf-8'))
        nonce = str(data.get('nonce') or '').lower()
        fp = str(data.get('fingerprint') or '').lower()
        cert = str(data.get('certificate') or '')
        sig = str(data.get('server_sig') or '')
        if not HEX.fullmatch(nonce) or fp != expected_fp:
            raise PairError('目标隧道证书指纹发生变化，请重新核对连接')
        if not cert or not sig or not Identity.verify(cert, expected_fp, tunnel_challenge_transcript(c_nonce, nonce, expected_fp), sig):
            raise PairError('目标隧道挑战签名校验失败')
        return nonce

    def _signed_headers(self, base_url: str, expected_fp: str, method: str, path: str, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        nonce = self._fetch_verified_challenge(base_url, expected_fp)
        client_id = self._state.config.device_id
        ident = self._state.trust.identity
        hdrs = dict(extra or {})
        hdrs.update({
            'X-LD-Id': client_id,
            'X-LD-Cert': ident.certificate,
            'X-LD-Nonce': nonce,
            'X-LD-Signature': ident.sign(proof(expected_fp, client_id, nonce, method, path)),
        })
        return hdrs

    # ---------------- Host Inbound Endpoints (Client -> Host) ----------------
    def _register_inbound_peer(self, cid: str, cname: str, cos: str, cfp: str) -> bool:
        with self._lock:
            existing = self._inbound.get(cid)
            if existing is None and len(self._inbound) >= 32:
                self._prune_inbound_locked()
            if existing is not None and existing.fingerprint == cfp:
                existing.device_name = cname
                existing.os_name = cos
                existing.last_seen = time.monotonic()
            else:
                self._inbound[cid] = _InboundTunnelPeer(cid, cname, cos, cfp)
        saved = self._state.trust.get(cid)
        trusted_by_host = bool(saved and saved.get('fingerprint') == cfp)
        self._state.diag_log.add('tunnel', f'peer connected via HTTPS tunnel: {cname} ({cid[:8]})')
        return trusted_by_host

    def handle_hello(self, body: Dict[str, Any]) -> Dict[str, Any]:
        mode = str(body.get('mode') or '').strip().lower()
        cid = str(body.get('device_id') or '').strip()
        cname = str(body.get('device_name') or cid).strip()[:128]
        cos = str(body.get('os') or 'Unknown').strip()[:64]
        cfp = str(body.get('fingerprint') or '').lower()
        cert = str(body.get('certificate') or '')
        sig = str(body.get('signature') or '')
        if not ID.fullmatch(cid) or not HEX.fullmatch(cfp) or not cname:
            raise ValueError('无效的隧道握手信息')
        if cid == self._state.config.device_id or cfp == self._state.trust.identity.fingerprint:
            raise ValueError('不能连接本机自己')
        ident = self._state.trust.identity
        own_fp = ident.fingerprint

        if mode == 'fast':
            c_nonce = str(body.get('c_nonce') or '').strip().lower()
            if not _is_valid_client_nonce(c_nonce):
                raise ValueError('无效的握手随机数')
            try:
                ts = int(body.get('ts') or 0)
            except (TypeError, ValueError):
                raise ValueError('无效的握手时间戳')
            if abs(time.time() - ts) > 300:
                return {
                    'ok': False,
                    'status': 409,
                    'error': '设备时钟偏差超过 5 分钟',
                    'nonce': self._state.trust.issue(),
                }
            if not Identity.verify(cert, cfp, tunnel_fast_hello_transcript(c_nonce, ts, own_fp, cid), sig):
                raise _TunnelHttpError('设备身份签名校验失败', 401)
            now_mono = time.monotonic()
            with self._lock:
                if len(self._seen_fast_hellos) >= 1024:
                    cutoff = now_mono - 360.0
                    for k, seen_at in list(self._seen_fast_hellos.items()):
                        if seen_at < cutoff:
                            self._seen_fast_hellos.pop(k, None)
                    while len(self._seen_fast_hellos) >= 1024:
                        self._seen_fast_hellos.pop(next(iter(self._seen_fast_hellos)), None)
                key = (cid, c_nonce)
                prev_seen = self._seen_fast_hellos.get(key)
                if prev_seen is not None and (now_mono - prev_seen) <= 360.0:
                    raise _TunnelHttpError('握手请求已重放，请重试', 401)
                self._seen_fast_hellos[key] = now_mono
            trusted_by_host = self._register_inbound_peer(cid, cname, cos, cfp)
            return {
                'ok': True,
                'device_id': self._state.config.device_id,
                'device_name': self._state.config.device_name,
                'os': platform.system(),
                'fingerprint': own_fp,
                'certificate': ident.certificate,
                'server_sig': ident.sign(tunnel_info_transcript(c_nonce, self._state.config.device_id, own_fp)),
                'trusted_by_host': trusted_by_host,
                'next_nonce': self._state.trust.issue(),
            }

        nonce = str(body.get('nonce') or '').lower()
        if not self._state.trust.consume_nonce(nonce):
            raise _TunnelHttpError('握手挑战已过期，请重试', 401)
        if not Identity.verify(cert, cfp, tunnel_hello_transcript(nonce, own_fp, cid), sig):
            raise _TunnelHttpError('设备身份签名校验失败', 401)
        trusted_by_host = self._register_inbound_peer(cid, cname, cos, cfp)
        return {
            'ok': True,
            'device_id': self._state.config.device_id,
            'device_name': self._state.config.device_name,
            'os': platform.system(),
            'fingerprint': own_fp,
            'trusted_by_host': trusted_by_host,
            'next_nonce': self._state.trust.issue(),
        }

    def _prune_inbound_locked(self) -> None:
        now = time.monotonic()
        for cid, p in list(self._inbound.items()):
            if now - p.last_seen > TUNNEL_PEER_TTL_S:
                self._inbound.pop(cid, None)
        for jid, j in list(self._jobs.items()):
            if now - j.created_at > 600.0:
                self._jobs.pop(jid, None)
                j.path.unlink(missing_ok=True)

    def handle_poll(
        self,
        peer_id: str,
        wait_s: float = 20.0,
        sender_info: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            peer = self._inbound.get(peer_id)
            if peer is None and sender_info:
                fp = str(sender_info.get('fingerprint') or '').lower()
                if HEX.fullmatch(fp):
                    cname = str(sender_info.get('device_name') or peer_id).strip()[:128]
                    peer = _InboundTunnelPeer(peer_id, cname, 'Unknown', fp)
                    self._inbound[peer_id] = peer
                    self._state.diag_log.add('tunnel', f're-registered peer via HTTPS tunnel poll: {cname} ({peer_id[:8]})')
        if peer is None:
            return {'ok': True, 'events': []}
        peer.last_seen = time.monotonic()
        wait_bounded = min(max(wait_s, 0.0), 25.0)
        deadline = time.monotonic() + wait_bounded
        with peer.cond:
            while not peer.queue and not self._stop.is_set():
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                peer.cond.wait(timeout=min(rem, 0.5))
            events = list(peer.queue)
            peer.queue.clear()
        peer.last_seen = time.monotonic()
        return {'ok': True, 'events': events}

    def handle_ack(self, peer_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        req_id = str(body.get('req_id') or '')
        job_id = str(body.get('job_id') or '')
        with self._lock:
            peer = self._inbound.get(peer_id)
            if job_id:
                job = self._jobs.get(job_id)
                if job is not None and job.peer_id == peer_id:
                    self._jobs.pop(job_id, None)
                    job.path.unlink(missing_ok=True)
        if peer is not None:
            peer.last_seen = time.monotonic()
            if req_id:
                with peer.cond:
                    waiter = peer.pending_acks.get(req_id)
                if waiter is not None:
                    waiter[1][0] = body
                    waiter[0].set()
        return {'ok': True}

    def handle_file_slice(self, peer_id: str, job_id: str, offset: int, length: int) -> bytes:
        if offset < 0 or length <= 0 or length > TUNNEL_CHUNK_MAX:
            raise ValueError('无效的分块范围')
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.peer_id != peer_id:
            raise _TunnelHttpError('文件任务不存在或已过期', 404)
        if offset >= job.size:
            return b''
        to_read = min(length, job.size - offset)
        with job.path.open('rb') as f:
            f.seek(offset)
            return f.read(to_read)

    def handle_bye(self, peer_id: str) -> None:
        with self._lock:
            peer = self._inbound.pop(peer_id, None)
            for jid, j in list(self._jobs.items()):
                if j.peer_id == peer_id:
                    self._jobs.pop(jid, None)
                    j.path.unlink(missing_ok=True)
        if peer is not None:
            with peer.cond:
                for ev, holder in peer.pending_acks.values():
                    holder[0] = {'ok': False, 'error': '对方已断开隧道'}
                    ev.set()
                peer.pending_acks.clear()
                peer.cond.notify_all()

    # ---------------- Host -> Client Outbound Dispatch ----------------
    def _require_inbound(self, peer_id: str) -> _InboundTunnelPeer:
        with self._lock:
            peer = self._inbound.get(peer_id)
        if peer is None or (time.monotonic() - peer.last_seen) > TUNNEL_PEER_TTL_S:
            raise _TunnelHttpError('对方隧道会话已离线', 404)
        return peer

    def _host_rpc(self, peer_id: str, event: Dict[str, Any], timeout: float = 20.0) -> Dict[str, Any]:
        peer = self._require_inbound(peer_id)
        req_id = secrets.token_hex(8)
        payload = dict(event, req_id=req_id)
        ev = threading.Event()
        holder: List[Optional[Dict[str, Any]]] = [None]
        with peer.cond:
            peer.pending_acks[req_id] = (ev, holder)
            peer.queue.append(payload)
            peer.cond.notify_all()
        try:
            if not ev.wait(timeout=timeout):
                raise _TunnelHttpError('等待对方确认超时', 504)
            resp = holder[0] or {'ok': False, 'error': '无响应'}
            if resp.get('ok') is False:
                raise _TunnelHttpError(str(resp.get('error') or '对方拒绝接收'), int(resp.get('status') or 400))
            return resp
        finally:
            with peer.cond:
                peer.pending_acks.pop(req_id, None)

    def host_auth_check(self, peer_id: str) -> Dict[str, Any]:
        peer = self._require_inbound(peer_id)
        saved = self._state.trust.get(peer_id)
        if not saved or saved.get('fingerprint') != peer.fingerprint:
            raise PairError('请先核对并信任对方指纹')
        return {'ok': True, 'transport': 'tunnel'}

    def host_send_text(self, peer_id: str, text: str) -> Dict[str, Any]:
        return self._host_rpc(peer_id, {'type': 'text', 'text': text}, timeout=15.0)

    def _outbox_dir(self) -> Path:
        root = Path(self._state.config.download_dir).resolve()
        d = root / TUNNEL_OUTBOX_DIR
        d.mkdir(parents=True, exist_ok=True)
        return d

    def host_upload_init(self, peer_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        self._require_inbound(peer_id)
        raw_rel = str(payload.get('rel_path') or payload.get('filename') or 'file.bin')
        rel = sanitize_rel_path(raw_rel)
        size = int(payload.get('size') or 0)
        sha256 = str(payload.get('sha256') or '').lower()
        chunk_size = int(payload.get('chunk_size') or TUNNEL_CHUNK_MAX)
        conflict = str(payload.get('conflict') or 'rename')
        if size < 0 or not HEX.fullmatch(sha256) or conflict not in CONFLICT_POLICIES:
            raise ValueError('无效的文件元数据')
        chunk_size = max(256 * 1024, min(chunk_size, TUNNEL_CHUNK_MAX))
        check_disk_space(Path(self._state.config.download_dir).resolve(), size, DISK_RESERVE_BYTES)
        job_id = secrets.token_hex(16)
        fpath = self._outbox_dir() / f'{job_id}.bin'
        with fpath.open('wb') as f:
            if size > 0:
                f.truncate(size)
        job = _InboundTunnelJob(job_id, peer_id, rel.as_posix(), rel.name, size, sha256, conflict, fpath, chunk_size)
        with self._lock:
            self._jobs[job_id] = job
        total_chunks = 0 if size == 0 else (size + chunk_size - 1) // chunk_size
        return {
            'ok': True,
            'upload_id': job_id,
            'chunk_size': chunk_size,
            'total_chunks': total_chunks,
            'received_chunks': [],
            'received_bytes': 0,
            'skipped': False,
        }

    def host_upload_chunk(self, peer_id: str, job_id: str, chunk_index: int, raw: bytes, chunk_sha: str) -> Dict[str, Any]:
        if hashlib.sha256(raw).hexdigest() != chunk_sha.lower():
            raise ValueError('分块 SHA-256 校验失败')
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.peer_id != peer_id:
            raise _TunnelHttpError('上传任务不存在或已取消', 404)
        offset = chunk_index * job.chunk_size
        if offset < 0 or offset + len(raw) > job.size:
            raise ValueError('分块越界')
        with job.lock:
            with job.path.open('r+b') as f:
                f.seek(offset)
                f.write(raw)
            job.received_chunks.add(chunk_index)
        return {'ok': True, 'chunk_index': chunk_index, 'received': len(raw)}

    def host_upload_complete(self, peer_id: str, job_id: str) -> Dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.peer_id != peer_id:
            raise _TunnelHttpError('上传任务不存在或已取消', 404)
        h = hashlib.sha256()
        total = 0
        with job.path.open('rb') as f:
            while True:
                blk = f.read(256 * 1024)
                if not blk:
                    break
                h.update(blk)
                total += len(blk)
        digest = h.hexdigest()
        if total != job.size or digest != job.sha256:
            with self._lock:
                self._jobs.pop(job_id, None)
            job.path.unlink(missing_ok=True)
            raise ValueError('文件 SHA-256 校验不一致')
        try:
            resp = self._host_rpc(peer_id, {
                'type': 'file_offer',
                'job_id': job_id,
                'filename': job.filename,
                'rel_path': job.rel_path,
                'size': job.size,
                'sha256': job.sha256,
                'conflict': job.conflict,
            }, timeout=120.0)
            return {'ok': True, 'sha256': digest, 'skipped': bool(resp.get('skipped'))}
        finally:
            with self._lock:
                self._jobs.pop(job_id, None)
            job.path.unlink(missing_ok=True)

    def host_upload_cancel(self, peer_id: str, job_id: str) -> Dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is not None and job.peer_id == peer_id:
                self._jobs.pop(job_id, None)
                job.path.unlink(missing_ok=True)
        return {'ok': True}

    # ---------------- Outbound Client (Desktop -> Remote Host Tunnel) ----------------
    def _try_fast_hello(self, base_url: str, expected_fp: str) -> Tuple[Optional[Dict[str, Any]], str]:
        c_nonce = secrets.token_hex(16)
        ts = int(time.time())
        cfg = self._state.config
        ident = self._state.trust.identity
        sig = ident.sign(tunnel_fast_hello_transcript(c_nonce, ts, expected_fp, cfg.device_id))
        payload = json.dumps({
            'mode': 'fast',
            'c_nonce': c_nonce,
            'ts': ts,
            'device_id': cfg.device_id,
            'device_name': cfg.device_name,
            'os': platform.system(),
            'fingerprint': ident.fingerprint,
            'certificate': ident.certificate,
            'signature': sig,
        }, ensure_ascii=False).encode('utf-8')
        status, _, raw = self._http_raw(
            f'{base_url}/api/tunnel/hello',
            'POST',
            {'Content-Type': 'application/json; charset=utf-8', 'Content-Length': str(len(payload))},
            payload,
            timeout=15.0,
        )
        data: Dict[str, Any] = {}
        try:
            data = json.loads(raw.decode('utf-8')) if raw else {}
        except Exception:
            data = {}
        if status in (400, 401, 409):
            fallback_nonce = str(data.get('nonce') or '').lower()
            return None, (fallback_nonce if HEX.fullmatch(fallback_nonce) else '')
        if status != 200 or not data.get('ok'):
            raise _TunnelHttpError(str(data.get('error') or f'隧道握手失败（HTTP {status}）'), status)
        pid = str(data.get('device_id') or '')
        fp = str(data.get('fingerprint') or '').lower()
        cert = str(data.get('certificate') or '')
        server_sig = str(data.get('server_sig') or '')
        if not ID.fullmatch(pid) or fp != expected_fp:
            raise PairError('目标隧道设备指纹与链接不一致，已中止连接')
        if pid == cfg.device_id or fp == ident.fingerprint:
            raise ValueError('不能连接本机自己')
        if not cert or not server_sig or not Identity.verify(cert, expected_fp, tunnel_info_transcript(c_nonce, pid, expected_fp), server_sig):
            raise PairError('目标隧道设备签名校验失败，请确认对方为新版 LanDrop')
        return data, ''

    def connect_remote(self, raw_link: str, *, allow_localhost_http: bool = False) -> Dict[str, Any]:
        base_url, expected_fp = parse_tunnel_link(raw_link, allow_localhost_http=allow_localhost_http)
        info: Optional[Dict[str, Any]] = None
        if expected_fp:
            fast_res, fallback_nonce = self._try_fast_hello(base_url, expected_fp)
            if fast_res is not None:
                info = fast_res
            else:
                info_res = self._verify_remote_info(base_url, expected_fp)
                pre_nonce = fallback_nonce or str(info_res.get('challenge_nonce') or '').lower()
                self._send_hello(base_url, str(info_res['fingerprint']).lower(), pre_nonce=pre_nonce if HEX.fullmatch(pre_nonce) else '')
                info = info_res
        else:
            info_res = self._verify_remote_info(base_url, expected_fp)
            pre_nonce = str(info_res.get('challenge_nonce') or '').lower()
            self._send_hello(base_url, str(info_res['fingerprint']).lower(), pre_nonce=pre_nonce if HEX.fullmatch(pre_nonce) else '')
            info = info_res
        pid = str(info['device_id'])
        pname = str(info.get('device_name') or pid)
        pos = str(info.get('os') or 'Unknown')
        pfp = str(info['fingerprint']).lower()

        client = _OutboundTunnelClient(pid, pname, pos, pfp, base_url)
        with self._lock:
            old = self._outbound.pop(pid, None)
            if old is not None:
                old.stop_event.set()
            self._outbound[pid] = client
        t = threading.Thread(target=self._client_poll_loop, args=(client,), name=f'landrop-tun-{pid[:8]}', daemon=True)
        client.thread = t
        t.start()
        self._state.diag_log.add('tunnel', f'connected to remote HTTPS tunnel: {pname} ({pid[:8]})')
        return {'ok': True, 'peer': self.get_peer(pid), 'status': self.status()}

    def _send_hello(self, base_url: str, server_fp: str, pre_nonce: str = '') -> None:
        nonce = pre_nonce if HEX.fullmatch(pre_nonce or '') else self._fetch_verified_challenge(base_url, server_fp)
        cfg = self._state.config
        ident = self._state.trust.identity
        sig = ident.sign(tunnel_hello_transcript(nonce, server_fp, cfg.device_id))
        payload = json.dumps({
            'nonce': nonce,
            'device_id': cfg.device_id,
            'device_name': cfg.device_name,
            'os': platform.system(),
            'fingerprint': ident.fingerprint,
            'certificate': ident.certificate,
            'signature': sig,
        }, ensure_ascii=False).encode('utf-8')
        status, _, raw = self._http_raw(
            f'{base_url}/api/tunnel/hello',
            'POST',
            {'Content-Type': 'application/json; charset=utf-8', 'Content-Length': str(len(payload))},
            payload,
            timeout=15.0,
        )
        if status != 200:
            msg = f'隧道握手失败（HTTP {status}）'
            try:
                msg = str(json.loads(raw.decode('utf-8')).get('error') or msg)
            except Exception:
                pass
            raise _TunnelHttpError(msg, status)

    def _client_poll_loop(self, client: _OutboundTunnelClient) -> None:
        while not self._stop.is_set() and not client.stop_event.is_set():
            try:
                path = '/api/tunnel/poll'
                hdrs = self._signed_headers(client.base_url, client.fingerprint, 'GET', path)
                status, _, raw = self._http_raw(f'{client.base_url}{path}?wait=20', 'GET', hdrs, timeout=30.0)
                if status in (401, 403):
                    # Waiting for host to trust us; re-register hello periodically
                    client.last_seen = time.monotonic()
                    try:
                        self._send_hello(client.base_url, client.fingerprint)
                    except Exception:
                        pass
                    client.stop_event.wait(2.5)
                    continue
                if status != 200:
                    client.stop_event.wait(1.5)
                    continue
                client.last_seen = time.monotonic()
                client.error = ''
                data = json.loads(raw.decode('utf-8')) if raw else {}
                for ev in data.get('events', []):
                    if isinstance(ev, dict):
                        self._handle_client_event(client, ev)
            except Exception as exc:
                if self._stop.is_set() or client.stop_event.is_set():
                    break
                client.error = str(exc)
                client.stop_event.wait(2.0)

    def _handle_client_event(self, client: _OutboundTunnelClient, ev: Dict[str, Any]) -> None:
        etype = ev.get('type', '')
        req_id = str(ev.get('req_id') or '')
        if etype == 'text':
            text = str(ev.get('text') or '')
            if text.strip():
                self._state.add_message(
                    text=text,
                    sender=client.device_name,
                    direction='received',
                    peer_id=client.device_id,
                    peer_name=client.device_name,
                )
            if req_id:
                self._send_client_ack(client, {'req_id': req_id, 'ok': True})
        elif etype == 'file_offer':
            threading.Thread(
                target=self._download_offered_file,
                args=(client, ev),
                name=f'landrop-tun-dl-{req_id[:6]}',
                daemon=True,
            ).start()

    def _send_client_ack(self, client: _OutboundTunnelClient, body: Dict[str, Any]) -> None:
        try:
            payload = json.dumps(body, ensure_ascii=False).encode('utf-8')
            path = '/api/tunnel/ack'
            hdrs = self._signed_headers(client.base_url, client.fingerprint, 'POST', path, {
                'Content-Type': 'application/json; charset=utf-8',
                'Content-Length': str(len(payload)),
            })
            self._http_raw(f'{client.base_url}{path}', 'POST', hdrs, payload, timeout=15.0)
        except Exception:
            pass

    def _download_offered_file(self, client: _OutboundTunnelClient, ev: Dict[str, Any]) -> None:
        req_id = str(ev.get('req_id') or '')
        job_id = str(ev.get('job_id') or '')
        raw_rel = str(ev.get('rel_path') or ev.get('filename') or 'file.bin')
        size = int(ev.get('size') or 0)
        expected_sha = str(ev.get('sha256') or '').lower()
        conflict = str(ev.get('conflict') or 'rename')
        tmp_path: Optional[Path] = None
        started = time.monotonic()
        try:
            rel = sanitize_rel_path(raw_rel)
            inbox = Path(self._state.config.download_dir).resolve() / TUNNEL_INBOX_DIR
            inbox.mkdir(parents=True, exist_ok=True)
            tmp_path = inbox / f'{job_id}.part'
            h = hashlib.sha256()
            received = 0
            with tmp_path.open('wb') as out:
                while received < size:
                    take = min(TUNNEL_CHUNK_MAX, size - received)
                    path = '/api/tunnel/file'
                    hdrs = self._signed_headers(client.base_url, client.fingerprint, 'GET', path)
                    q = f'?job_id={urllib.parse.quote(job_id)}&offset={received}&length={take}'
                    status, _, chunk = self._http_raw(f'{client.base_url}{path}{q}', 'GET', hdrs, timeout=60.0)
                    if status != 200 or not chunk:
                        raise RuntimeError(f'分块拉取失败（HTTP {status}）')
                    out.write(chunk)
                    h.update(chunk)
                    received += len(chunk)
            digest = h.hexdigest()
            if received != size or digest != expected_sha:
                raise RuntimeError('文件 SHA-256 校验不一致')
            root = Path(self._state.config.download_dir).resolve()
            dest, skipped = publish_from_path(tmp_path, root, rel, conflict)
            tmp_path = None
            elapsed = max(time.monotonic() - started, 0.001)
            self._state.add_history({
                'direction': 'received',
                'filename': dest.name,
                'rel_path': dest.relative_to(root).as_posix(),
                'saved_to': str(dest),
                'size': size,
                'size_text': f'{size} B',
                'peer': client.device_name,
                'peer_id': client.device_id,
                'speed_mbps': round(size / 1048576 / elapsed, 2),
                'sha256': digest[:16],
                'verified': True,
                'skipped': skipped,
            })
            self._send_client_ack(client, {'req_id': req_id, 'job_id': job_id, 'ok': True, 'sha256': digest, 'skipped': skipped})
        except Exception as exc:
            self._send_client_ack(client, {'req_id': req_id, 'job_id': job_id, 'ok': False, 'error': str(exc)})
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    def _require_outbound(self, peer_id: str) -> _OutboundTunnelClient:
        with self._lock:
            client = self._outbound.get(peer_id)
        if client is None or client.stop_event.is_set():
            raise _TunnelHttpError('远程隧道连接已断开', 404)
        return client

    def relay_to_remote_host(self, h: Any, peer_id: str, action: str, expected_fp: str) -> Any:
        client = self._require_outbound(peer_id)
        if client.fingerprint != expected_fp:
            raise PairError('设备指纹已变化，请重新核对连接')
        if action == 'pull-shared':
            rel = h._read_json()['rel_path']
            path = '/api/shared/download'
            hdrs = self._signed_headers(client.base_url, expected_fp, 'GET', path)
            full_url = f'{client.base_url}{path}?path={urllib.parse.quote(rel)}'
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self._ssl_ctx()))
            req = urllib.request.Request(full_url, headers=dict(hdrs, **{'Connection': 'close', 'Accept-Encoding': 'identity'}), method='GET')
            try:
                resp = opener.open(req, timeout=180)
            except urllib.error.HTTPError as err:
                if err.code in (401, 403):
                    raise PairError('对方还未信任本机，请在对方设备上核对并信任本机指纹')
                raise _TunnelHttpError(f'下载失败（HTTP {err.code}）', err.code)
            with resp:
                digest = resp.headers.get('X-Content-SHA256', '')
                length = resp.headers.get('Content-Length', '')
                if not HEX.fullmatch(digest):
                    raise ValueError('对方未提供文件校验值')
                if not length.isascii() or not length.isdecimal():
                    raise ValueError('对方未提供有效的文件长度')
                peer_name = self._state.trust.get(peer_id).get('device_name') or client.device_name
                h._receive(resp, rel, peer_name, int(length), digest, peer_id=peer_id)
            return None

        method = h.command
        hdrs: Dict[str, str] = {}
        body: Optional[bytes] = None
        remote_path = '/api/' + action
        if action == 'upload-init':
            remote_path = '/api/upload/init'
            payload = h._read_json()
            body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
            hdrs = {'Content-Type': 'application/json; charset=utf-8', 'Content-Length': str(len(body))}
        elif action == 'upload-chunk':
            remote_path = '/api/upload/chunk'
            chunk_sha = h.headers.get('X-Chunk-SHA256', '')
            size = int(h.headers['Content-Length'])
            if not HEX.fullmatch(chunk_sha) or size < 0 or size > 8 * 1024 * 1024:
                raise ValueError('无效的分块长度或 SHA-256')
            body = h.rfile.read(size)
            if len(body) != size:
                raise ValueError('文件读取中断')
            hdrs = {
                'X-Upload-Id': h.headers.get('X-Upload-Id', ''),
                'X-Chunk-Index': h.headers.get('X-Chunk-Index', ''),
                'X-Chunk-SHA256': chunk_sha,
                'Content-Length': str(size),
                'Content-Type': 'application/octet-stream',
            }
        elif action == 'upload-complete':
            remote_path = '/api/upload/complete'
            payload = h._read_json()
            body = json.dumps({'upload_id': str(payload.get('upload_id') or '')}, ensure_ascii=False).encode('utf-8')
            hdrs = {'Content-Type': 'application/json; charset=utf-8', 'Content-Length': str(len(body))}
        elif action == 'upload-cancel':
            remote_path = '/api/upload/cancel'
            payload = h._read_json()
            body = json.dumps({'upload_id': str(payload.get('upload_id') or '')}, ensure_ascii=False).encode('utf-8')
            hdrs = {'Content-Type': 'application/json; charset=utf-8', 'Content-Length': str(len(body))}
        elif action == 'clipboard':
            payload = {'text': h._read_json()['text'], 'sender': self._state.config.device_name}
            body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
            hdrs = {'Content-Type': 'application/json; charset=utf-8', 'Content-Length': str(len(body))}
        elif action in ('auth-check', 'shared'):
            method = 'GET'

        signed = self._signed_headers(client.base_url, expected_fp, method, remote_path, hdrs)
        status, _, raw = self._http_raw(f'{client.base_url}{remote_path}', method, signed, body, timeout=180.0)
        if status in (401, 403):
            raise PairError('对方还未信任本机，请在对方设备上核对并信任本机指纹')
        data = json.loads(raw.decode('utf-8')) if raw else {}
        if status != 200:
            raise _TunnelHttpError(str(data.get('error') or f'对方未接受请求（{status}）'), status)
        return data

    # ---------------- Unified Peer & Status Queries ----------------
    def list_peers(self) -> List[Dict[str, Any]]:
        now = time.monotonic()
        now_wall = time.time()
        out: List[Dict[str, Any]] = []
        with self._lock:
            self._prune_inbound_locked()
            for p in self._inbound.values():
                if now - p.last_seen <= TUNNEL_PEER_TTL_S:
                    out.append({
                        'device_id': p.device_id,
                        'device_name': p.device_name,
                        'ip': 'HTTPS 隧道',
                        'port': 443,
                        'url': f'tunnel://{p.device_id}',
                        'os': p.os_name or 'Unknown',
                        'secure': True,
                        'fingerprint': p.fingerprint,
                        'fingerprint_verified': True,
                        'source': 'tunnel',
                        'mode': 'wan',
                        'wan_transport': 'tunnel',
                        'tunnel_role': 'host_client',
                        'online': True,
                        'last_seen': now_wall,
                    })
            for c in self._outbound.values():
                if not c.stop_event.is_set():
                    out.append({
                        'device_id': c.device_id,
                        'device_name': c.device_name,
                        'ip': 'HTTPS 隧道',
                        'port': 443,
                        'url': f'tunnel://{c.device_id}',
                        'os': c.os_name or 'Unknown',
                        'secure': True,
                        'fingerprint': c.fingerprint,
                        'fingerprint_verified': True,
                        'source': 'tunnel',
                        'mode': 'wan',
                        'wan_transport': 'tunnel',
                        'tunnel_role': 'remote_host',
                        'tunnel_base_url': c.base_url,
                        'online': True,
                        'last_seen': now_wall,
                    })
        return out

    def get_peer(self, device_id: str) -> Optional[Dict[str, Any]]:
        for p in self.list_peers():
            if p['device_id'] == device_id:
                return p
        return None

    def disconnect(self, device_id: str) -> Dict[str, Any]:
        client = None
        with self._lock:
            client = self._outbound.pop(device_id, None)
        if client is not None:
            client.stop_event.set()
            try:
                path = '/api/tunnel/bye'
                hdrs = self._signed_headers(client.base_url, client.fingerprint, 'POST', path, {'Content-Length': '0'})
                self._http_raw(f'{client.base_url}{path}', 'POST', hdrs, b'', timeout=4.0)
            except Exception:
                pass
        self.handle_bye(device_id)
        self._state.diag_log.add('tunnel', f'disconnected tunnel session {device_id[:8]}')
        return {'ok': True, 'status': self.status()}

    def status(self) -> Dict[str, Any]:
        own_fp = self._state.trust.identity.fingerprint
        custom = self.custom_url
        with self._lock:
            t_state = self._tunnel_state
            t_url = self._tunnel_url
            t_err = self._tunnel_error
        active_base = custom or t_url
        if active_base and HEX.fullmatch(own_fp):
            share_url, qr_uri = build_tunnel_links(active_base, own_fp)
        else:
            share_url, qr_uri = '', ''
        sessions = []
        for p in self.list_peers():
            saved = self._state.trust.get(p['device_id'])
            sessions.append({
                'device_id': p['device_id'],
                'device_name': p['device_name'],
                'os': p['os'],
                'transport': 'tunnel',
                'role': p.get('tunnel_role', ''),
                'base_url': p.get('tunnel_base_url', active_base),
                'trusted': bool(saved and saved.get('fingerprint') == p['fingerprint']),
            })
        return {
            'ok': True,
            'tunnel_state': 'running' if (custom and t_state == 'stopped') else t_state,
            'tunnel_url': active_base,
            'managed_tunnel_url': t_url,
            'managed_tunnel_state': t_state,
            'share_url': share_url,
            'qr_uri': qr_uri,
            'custom_url': custom,
            'tunnel_error': t_err,
            'cloudflared_installed': self.find_cloudflared() is not None,
            'virtual_lan_ips': config_module.get_virtual_lan_ips(),
            'manual_peers': list(self._state.config.manual_peers),
            'sessions': sessions,
        }
