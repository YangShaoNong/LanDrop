"""LanDrop Windows desktop entry point. Only the parent owns the LAN service."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from datetime import datetime
from http.client import HTTPConnection, HTTPException
import json
import multiprocessing as mp
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import webbrowser

ROOT = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent.parent))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from app import __version__, config as app_config
    from app.config import AppConfig
    from app.discovery import PeerDiscovery
    from app.server import LanDropHTTPServer, LanDropRequestHandler, TransferState
except ImportError:
    if __name__ == '__main__':
        ctypes.windll.user32.MessageBoxW(None, '应用依赖缺失或无法加载。请检查打包是否完整；'
                                        '源码启动需要 Python 3.10+ 和 cryptography 43+。', 'LanDrop', 0x10)
        raise SystemExit(1)
    raise

TITLE = 'LanDrop · 局域网快传'
LOAD_TIMEOUT = 30
EXIT_WEBVIEW_ERROR = 1
EXIT_CLR_LOAD_FAILED = 2
EXIT_NO_WINDOW = 3


def dialog(text: str, flags: int = 0x10) -> int:
    return ctypes.windll.user32.MessageBoxW(None, text, TITLE, flags)


def log(directory: Path, stage: str, error: Exception | None = None) -> None:
    # Never log URLs, configuration, paths, response bodies or exception messages.
    if error is not None:
        stage += f' {type(error).__name__} code={getattr(error, "winerror", None)}'
    try:
        with (directory / 'startup.log').open('a', encoding='utf-8') as stream:
            stream.write(f'{datetime.now():%Y-%m-%d %H:%M:%S} {stage}\n')
    except OSError:
        pass


def writable_directory(path: Path) -> Path:
    path.mkdir(exist_ok=True, parents=True)
    with tempfile.NamedTemporaryFile(dir=path):
        pass
    return path


def _fallback_base() -> Path:
    if getattr(sys, 'frozen', False):
        return Path(sys.executable).resolve().parent / 'LanDrop'
    try:
        return writable_directory(ROOT / 'LanDrop')
    except OSError:
        return Path(tempfile.gettempdir()) / 'LanDrop'


def _activate_fallback(exc: Exception) -> Path:
    base = writable_directory(_fallback_base())
    local_dir = writable_directory(base / 'LocalAppData')
    temp_dir = writable_directory(base / 'Temp')
    appdata_dir = writable_directory(base / 'AppData')
    profile_dir = writable_directory(base / 'Profile')
    writable_directory(base / 'WebView2')
    os.environ['LOCALAPPDATA'] = str(local_dir)
    os.environ['TEMP'] = str(temp_dir)
    os.environ['TMP'] = str(temp_dir)
    os.environ['APPDATA'] = str(appdata_dir)
    os.environ['USERPROFILE'] = str(profile_dir)
    os.environ['HOME'] = str(profile_dir)
    os.environ['LANDROP_WRITABLE_FALLBACK'] = '1'
    tempfile.tempdir = str(temp_dir)
    app_config.set_config_dir(profile_dir / '.landrop')
    log(base, 'local-appdata-unavailable', exc)
    log(base, 'config-fallback')
    return base


def app_directory() -> Path:
    local = os.environ.get('LOCALAPPDATA') or Path.home() / 'AppData' / 'Local'
    try:
        app_dir = writable_directory(Path(local) / 'LanDrop')
        writable_directory(Path(tempfile.gettempdir()))
        return app_dir
    except OSError as exc:
        return _activate_fallback(exc)


def server_ready(port: int) -> bool:
    # Direct loopback only: no system proxy, redirects or untrusted port fallback.
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        conn = HTTPConnection('127.0.0.1', port, timeout=2)
        try:
            conn.request('GET', '/api/info')
            response = conn.getresponse()
            if response.status == 200:
                info = json.loads(response.read(65536))
                return (isinstance(info, dict) and info.get('http_port') == port
                        and info.get('version') == __version__ and bool(info.get('device_id'))
                        and info.get('pid') == os.getpid() and bool(info.get('fingerprint')))
        except (OSError, HTTPException, ValueError):
            pass
        finally:
            conn.close()
        time.sleep(0.15)
    return False


def _is_clr_load_error(exc: BaseException) -> bool:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        text = str(cur)
        if any(token in text for token in ('Python.Runtime.Loader.Initialize', 'clr_loader', 'pythonnet')):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def webview_child(url: str, directory: Path, profile: Path, private: bool, ready) -> None:
    # Keep WebView2 and its native event loop isolated: even a blocked .NET call
    # cannot hang the parent, which can stop only this specific child on timeout.
    os.environ['WEBVIEW2_USER_DATA_FOLDER'] = str(profile)
    try:
        import webview
        window = webview.create_window(TITLE, url, width=1040, height=700,
                                       min_size=(720, 500), text_select=True)

        def verify_page() -> None:
            window.events.loaded.wait()
            log(directory, 'webview-document-loaded')
            try:
                while not window.events.closed.is_set():
                    if window.evaluate_js('window.__landropReady === true') is True:
                        ready.set()
                        return
                    time.sleep(0.2)
            except Exception as exc:
                log(directory, 'webview-script-check-failed', exc)

        threading.Thread(target=verify_page, daemon=True).start()
        webview.start(gui='edgechromium', private_mode=private, storage_path=str(profile))
        if not window.events.closed.is_set():
            log(directory, 'webview-no-window')
            raise SystemExit(EXIT_NO_WINDOW)
    except SystemExit:
        raise
    except Exception as exc:
        if _is_clr_load_error(exc):
            log(directory, 'webview-clr-load-failed', exc)
            raise SystemExit(EXIT_CLR_LOAD_FAILED)
        log(directory, 'webview-start-failed', exc)
        raise SystemExit(EXIT_WEBVIEW_ERROR)


def native_window(url: str, directory: Path, profile: Path, private: bool) -> int:
    ready = mp.Event()
    child = mp.Process(target=webview_child, args=(url, directory, profile, private, ready))
    child.start()
    try:
        deadline = time.monotonic() + LOAD_TIMEOUT
        while child.is_alive() and not ready.is_set():
            if time.monotonic() >= deadline:
                log(directory, 'webview-load-timeout')
                return EXIT_WEBVIEW_ERROR
            child.join(0.15)
        if ready.is_set():
            log(directory, 'webview-ui-ready')
            child.join()
        # An explicit close during loading is also a request to exit.
        code = child.exitcode
        if code != 0:
            log(directory, f'webview-exit-code={code}')
            return code if isinstance(code, int) and code != 0 else EXIT_WEBVIEW_ERROR
        return 0
    finally:
        if child.is_alive():
            child.terminate()
            child.join(3)
        child.close()


def show_ui(url: str, directory: Path) -> int:
    clr_failed = False
    try:
        profile = writable_directory(directory / 'WebView2')
        log(directory, 'webview-start')
        status = native_window(url, directory, profile, False)
        if status == 0:
            return 0
        if status == EXIT_CLR_LOAD_FAILED:
            clr_failed = True
    except Exception as exc:
        log(directory, 'webview-profile-failed', exc)
    if not clr_failed:
        try:
            log(directory, 'webview-retry-private')
            with tempfile.TemporaryDirectory(prefix='LanDrop-', ignore_cleanup_errors=True) as fresh:
                status = native_window(url, directory, Path(fresh), True)
                if status == 0:
                    return 0
                if status == EXIT_CLR_LOAD_FAILED:
                    clr_failed = True
        except Exception as exc:
            log(directory, 'webview-retry-failed', exc)

    if clr_failed:
        prompt = (
            '无法加载 .NET/pythonnet 窗口组件（常见原因：程序目录带有 Windows 低完整性标签或被系统安全策略限制）。\n'
            '请将压缩包重新解压到普通本地目录（如 D:\\LanDrop），或右键压缩包属性取消“解除锁定”后重新解压。\n'
            f'启动日志：{directory / "startup.log"}\n'
            '是否改用默认浏览器？浏览器可能保留历史记录。选择“否”将停止服务。'
        )
    else:
        prompt = (
            'WebView2 启动失败或加载超时。请检查运行时和用户目录权限。\n'
            f'启动日志：{directory / "startup.log"}\n'
            '改用默认浏览器？浏览器可能保留历史记录。选择“否”将停止服务。'
        )

    # A browser can hand off to an existing process. Closing this explicit
    # controller, rather than waiting on a browser PID, ends the service.
    if dialog(prompt, 0x24) != 6:
        return 1
    if not webbrowser.open(url):
        dialog('未能打开默认浏览器，即将停止服务。')
        return 1
    log(directory, 'browser-fallback')
    dialog('LanDrop 服务正在运行。关闭浏览器标签页不会停止服务。\n'
           '传输结束后，请关闭标签页，再点“确定”或关闭此对话框以停止服务。', 0x40)
    return 0


def run(directory: Path) -> int:
    log(directory, 'startup')
    try:
        config = AppConfig.load()
        discovery = PeerDiscovery(config)
        state = TransferState(config, discovery)
    except (ValueError, OSError, RuntimeError) as exc:
        log(directory, 'config-unavailable', exc)
        dialog('无法读取配置或初始化设备身份。请检查 %USERPROFILE%\\.landrop 的权限，'
               '并确认使用原 Windows 账户和原目录访问 DPAPI 保护的密钥。\n'
               '未启动服务。请勿删除身份文件、配置或改用管理员身份运行。')
        return 1
    try:
        server = LanDropHTTPServer(('0.0.0.0', config.http_port), LanDropRequestHandler, state)
    except OSError as exc:
        log(directory, 'bind-failed', exc)
        dialog(f'无法监听 TCP {config.http_port}，可能已被占用或无权限。\n'
               '请检查端口和已运行的程序。本次未打开任何网页。')
        return 1

    with server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            if not server_ready(server.server_port):
                log(directory, 'server-not-ready')
                dialog('本机服务未就绪，请检查应用版本、端口和网络环境。服务将停止。')
                return 1
            log(directory, 'server-ready')
            discovery.start()
            return show_ui(f'http://127.0.0.1:{server.server_port}/v3/', directory)
        finally:
            discovery.stop()
            server.shutdown()
            worker.join()
            log(directory, 'shutdown')


def main() -> int:
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    kernel.CreateMutexW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    ctypes.set_last_error(0)
    mutex = kernel.CreateMutexW(None, False, r'Local\LanDrop.Desktop')
    if not mutex:
        dialog('无法检查运行实例，已取消启动。')
        return 1
    directory = None
    try:
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            dialog('LanDrop 已在运行，请切换到现有窗口或浏览器控制对话框。', 0x40)
            return 0
        directory = app_directory()
        return run(directory)
    except Exception as exc:
        if directory is not None:
            log(directory, 'startup-failed', exc)
        dialog(f'启动失败（{type(exc).__name__}）。请检查用户应用数据、临时目录权限及运行环境。')
        return 1
    finally:
        kernel.CloseHandle(mutex)


if __name__ == '__main__':
    mp.freeze_support()
    raise SystemExit(main())
