#!/usr/bin/env python3
"""LanDrop - Cross-platform (macOS & Windows) LAN file transfer tool."""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

# Ensure package imports work when invoked from any directory
ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import AppConfig, get_local_ips  # noqa: E402
from app.discovery import PeerDiscovery  # noqa: E402
from app.server import LanDropHTTPServer, LanDropRequestHandler, TransferState  # noqa: E402


def open_ui(url: str) -> None:
    """Open the Web UI in app-window mode if Chrome/Edge exists, else default browser."""
    system = platform.system()
    candidates = []
    if system == "Darwin":
        candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ]
    elif system == "Windows":
        for name in ("msedge.exe", "chrome.exe"):
            found = shutil.which(name)
            if found:
                candidates.append(found)
        candidates.extend([
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ])

    for exe in candidates:
        if Path(exe).exists():
            try:
                subprocess.Popen(
                    [exe, f"--app={url}", "--window-size=1080,720"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return
            except Exception:
                pass

    webbrowser.open(url)


def main() -> int:
    parser = argparse.ArgumentParser(description="LanDrop - Mac & Windows 局域网快传")
    parser.add_argument("--port", type=int, default=0, help="HTTP 端口（默认读取配置 8765）")
    parser.add_argument("--discovery-port", type=int, default=0, help="UDP 发现端口（默认 8766）")
    parser.add_argument("--name", type=str, default="", help="自定义设备名")
    parser.add_argument("--no-browser", action="store_true", help="启动时不自动打开界面")
    args = parser.parse_args()

    try:
        config = AppConfig.load()
    except (OSError, ValueError) as exc:
        print(f'[LanDrop] 无法读取配置，已保留原文件：{exc}', file=sys.stderr)
        return 1
    if args.port:
        config.http_port = args.port
    if args.discovery_port:
        config.discovery_port = args.discovery_port
    if args.name:
        config.device_name = args.name

    discovery = PeerDiscovery(config)
    state = TransferState(config, discovery)

    try:
        server = LanDropHTTPServer(("0.0.0.0", config.http_port), LanDropRequestHandler, state)
    except OSError as e:
        print(f"[LanDrop] 端口 {config.http_port} 被占用或无权限绑定: {e}")
        print(f"[LanDrop] 请关闭已运行的 LanDrop，或使用 --port 指定其他端口（如 --port 8768）。")
        return 1

    discovery.start()

    local_url = f"http://127.0.0.1:{config.http_port}"
    ips = get_local_ips()
    print("=" * 56)
    print(f"  LanDrop 局域网快传已启动  |  {config.device_name}")
    print("=" * 56)
    print(f"  本机界面 : {local_url}")
    for ip in ips:
        print(f"  局域网地址: https://{ip}:{config.http_port}")
    print(f"  接收目录 : {config.download_dir}")
    print(f"  共享目录 : {config.shared_dir}")
    print(f"  发现端口 : UDP {config.discovery_port}")
    print("=" * 56)
    print("  按 Ctrl+C 退出程序")

    if not args.no_browser:
        threading.Timer(0.4, lambda: open_ui(local_url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[LanDrop] 正在退出...")
    finally:
        state.tunnel.stop()
        state.wan.stop()
        discovery.stop()
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
