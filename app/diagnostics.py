"""Built-in structured diagnostics and sanitized ring-buffer log for LanDrop 3.0."""
from __future__ import annotations

import os
import platform
import shutil
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from . import __version__, config as config_module
from .storage import DISK_RESERVE_BYTES


class DiagnosticLog:
    """Thread-safe ring buffer for sanitized operational events (no secrets or user paths)."""

    def __init__(self, maxlen: int = 80) -> None:
        self._lock = threading.Lock()
        self._lines: deque[str] = deque(maxlen=maxlen)

    def add(self, category: str, message: str) -> None:
        ts = datetime.now().strftime('%H:%M:%S')
        with self._lock:
            self._lines.appendleft(f'[{ts}] {category}: {message}')

    def lines(self) -> List[str]:
        with self._lock:
            return list(self._lines)


def _check_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f'.landrop-diag-{os.getpid()}-{int(time.time() * 1000)}.tmp'
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def collect_diagnostics(state: Any) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    cfg = state.config
    cfg_dir = config_module.CONFIG_DIR

    # 1. Backend runtime
    checks.append({
        'id': 'backend',
        'title': '本地后端引擎',
        'status': 'ok',
        'detail': f'v{__version__} 运行中 · PID {os.getpid()} · 端口 {cfg.http_port} · Python {platform.python_version()}',
    })

    # 2. Config & fallback status
    fallback_active = os.environ.get('LANDROP_WRITABLE_FALLBACK') == '1'
    cfg_writable = _check_writable(cfg_dir)
    if not cfg_writable:
        checks.append({
            'id': 'config_dir',
            'title': '配置与密钥目录',
            'status': 'error',
            'detail': '当前配置目录不可写，无法保存设置或信任记录。',
            'fix': '请检查用户目录权限，或将程序移至普通可写本地目录后重启。',
        })
    elif fallback_active:
        checks.append({
            'id': 'config_dir',
            'title': '配置与密钥目录',
            'status': 'warn',
            'detail': '系统默认 AppData 受限，已自动启用应用旁路可写目录运行。',
            'fix': '传输与配对可正常使用；若更换了程序目录需重新核对一次设备指纹。',
        })
    else:
        checks.append({
            'id': 'config_dir',
            'title': '配置与密钥目录',
            'status': 'ok',
            'detail': '配置目录与设备身份存储可读写正常。',
        })

    # 3. Download directory & free disk space
    dl_dir = Path(cfg.download_dir)
    dl_writable = _check_writable(dl_dir)
    if not dl_writable:
        checks.append({
            'id': 'storage',
            'title': '接收目录与磁盘空间',
            'status': 'error',
            'detail': '默认接收目录不可写或磁盘已断开。',
            'fix': '请前往「设置」重新选择一个可用的本地接收目录。',
        })
    else:
        try:
            free = shutil.disk_usage(dl_dir).free
            free_gb = free / (1024 ** 3)
            if free < DISK_RESERVE_BYTES * 4:
                checks.append({
                    'id': 'storage',
                    'title': '接收目录与磁盘空间',
                    'status': 'error',
                    'detail': f'剩余空间极低（约 {free // (1024 * 1024)} MB），新大文件传输会被 507 拦截。',
                    'fix': '请清理磁盘空间，或在「设置」中将接收目录改到其他分区。',
                })
            elif free < 1024 ** 3:
                checks.append({
                    'id': 'storage',
                    'title': '接收目录与磁盘空间',
                    'status': 'warn',
                    'detail': f'接收目录可写，但剩余空间偏少（{free_gb:.2f} GB）。',
                    'fix': '传输大文件前建议预留充足空间。',
                })
            else:
                checks.append({
                    'id': 'storage',
                    'title': '接收目录与磁盘空间',
                    'status': 'ok',
                    'detail': f'接收目录可写，剩余空间 {free_gb:.1f} GB，支持 2 MiB 分块断点续传。',
                })
        except OSError:
            checks.append({
                'id': 'storage',
                'title': '接收目录与磁盘空间',
                'status': 'warn',
                'detail': '接收目录可写，但无法读取磁盘剩余容量。',
            })

    # 4. TLS 1.3 Identity & Trust
    trusted_count = len(state.trust.peers())
    checks.append({
        'id': 'tls',
        'title': 'TLS 1.3 设备身份',
        'status': 'ok',
        'detail': f'P-256 证书指纹已就绪（{state.trust.identity.fingerprint[:12]}…），已信任 {trusted_count} 台设备。',
    })

    # 5. LAN & Hotspot Discovery
    peers = state.discovery.list_peers()
    online_count = sum(1 for p in peers if p.get('online', True))
    checks.append({
        'id': 'lan',
        'title': '局域网与热点发现',
        'status': 'ok' if online_count > 0 else 'warn',
        'detail': f'已发现 {online_count} 台在线设备（支持 UDP 广播 + Windows 热点网关双向探测）。'
                  if online_count > 0 else '当前未发现其他局域网设备，请确认双方在同一 Wi-Fi 或热点下。',
        **({} if online_count > 0 else {'fix': '可点击左侧刷新按钮重新扫描，或切换至「跨公网互传」使用连接码直连。'}),
    })

    # 6. Cross-network (HTTPS Tunnel / Virtual LAN / Legacy WAN)
    tun_mgr = getattr(state, 'tunnel', None)
    wan_mgr = getattr(state, 'wan', None)
    if tun_mgr is not None or wan_mgr is not None:
        tun_st = tun_mgr.status() if tun_mgr is not None else {}
        wan_st = wan_mgr.status() if wan_mgr is not None else {}
        tun_sessions = tun_st.get('sessions') or []
        vlan_ips = tun_st.get('virtual_lan_ips') or []
        active_wan = [s for s in wan_st.get('sessions', []) if s.get('transport') in ('p2p', 'relay')]
        st_level = 'ok'
        fix = ''
        if tun_sessions:
            detail = f"已通过 HTTPS 隧道连接 {len(tun_sessions)} 台跨网设备（兼容 Clash TUN 与代理）。"
        elif tun_st.get('tunnel_state') == 'running':
            detail = 'HTTPS 隧道已就绪，手机扫码或粘贴链接即可一步直连（兼容 TUN 与代理）。'
        elif vlan_ips:
            detail = f"已检测到虚拟局域网地址（{', '.join(vlan_ips[:2])}），可直接作为局域网常驻设备互传。"
        elif active_wan:
            detail = f"已连接 {len(active_wan)} 个跨公网加密会话。"
        elif wan_st.get('relay_ok'):
            detail = f"中继节点已连通（{wan_st.get('latency_ms', 0)} ms），端到端加密通道就绪。"
        elif wan_st.get('proxy_tun'):
            st_level = 'warn'
            detail = '检测到代理 TUN（Fake-IP）：旧 UDP 打洞会受干扰，建议改用一键 HTTPS 隧道（兼容 TUN）或添加虚拟局域网 IP。'
            fix = '请在「跨网直连」开启 HTTPS 隧道，或配置 Tailscale / EasyTier 虚拟内网地址。'
        else:
            detail = '跨网通道待命：可在「跨网直连」一键开启 HTTPS 隧道或添加 Tailscale / EasyTier 虚拟内网 IP。'
        checks.append({
            'id': 'wan',
            'title': '跨网连接（HTTPS 隧道 / 虚拟局域网）',
            'status': st_level,
            'detail': detail,
            **({'fix': fix} if fix else {}),
        })

    overall = 'error' if any(c['status'] == 'error' for c in checks) else (
        'warn' if any(c['status'] == 'warn' for c in checks) else 'ok'
    )
    return {
        'ok': True,
        'overall': overall,
        'version': __version__,
        'checks': checks,
        'logs': state.diag_log.lines() if getattr(state, 'diag_log', None) else [],
    }
