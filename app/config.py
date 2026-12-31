"""Configuration, network helpers, and persistent state for LanDrop."""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Dict, Any

DEFAULT_HTTP_PORT = 8765
DEFAULT_DISCOVERY_PORT = 8766
MAX_MANUAL_PEERS = 256
MAX_UNPINNED_PEERS = 512
MAX_PEER_ADDRESS = 256
CONFIG_DIR = Path.home() / ".landrop"
CONFIG_FILE = CONFIG_DIR / "config.json"


def set_config_dir(path: str | Path) -> Path:
    global CONFIG_DIR, CONFIG_FILE
    CONFIG_DIR = Path(path).expanduser().resolve()
    CONFIG_FILE = CONFIG_DIR / "config.json"
    return CONFIG_DIR


def default_device_name() -> str:
    hostname = socket.gethostname().split(".")[0] or "Device"
    system = platform.system()
    if system == "Darwin":
        return f"{hostname} (Mac)"
    if system == "Windows":
        return f"{hostname} (Windows)"
    return f"{hostname} ({system})"


def default_download_dir() -> Path:
    return Path.home() / "Downloads" / "LanDrop"


def default_shared_dir() -> Path:
    return Path.home() / "LanDrop_Shared"


def _is_lan_ipv4(ip: str) -> bool:
    """Return True for an IPv4 address a phone on the LAN can actually reach."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        return False
    # 198.18.0.0/15 is a benchmark range commonly used as a fake-IP TUN by
    # Clash/Surge and similar proxies. It is NOT reachable from another device.
    if addr in ipaddress.ip_network("198.18.0.0/15"):
        return False
    return True


_PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_VIRTUAL_LAN = (ipaddress.IPv4Network("100.64.0.0/10"),)
_FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")


@dataclass(frozen=True)
class LanInterface:
    address: ipaddress.IPv4Interface
    gateway: str = ""

    def direct_private(self, host: str) -> bool:
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            return False
        net = self.address.network
        return (ip in net and ip not in (self.address.ip, net.network_address, net.broadcast_address)
                and any(net.subnet_of(block) for block in _PRIVATE))


def _output(*cmd: str) -> str:
    try:
        return subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=2,
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                                       encoding="ascii", errors="ignore")
    except (OSError, subprocess.SubprocessError):
        return ""


def _interface_rows():
    if platform.system() == "Darwin":
        routes = _output("/usr/sbin/netstat", "-rn", "-f", "inet")
        gateways = {parts[3]: parts[1] for parts in map(str.split, routes.splitlines())
                    if len(parts) >= 4 and parts[0] == "default"}
        for block in re.split(r"(?m)(?=^\w+: flags=)", _output("/sbin/ifconfig", "-a")):
            name = block.partition(":")[0]
            if (name.startswith(("utun", "lo", "gif", "stf", "awdl", "llw", "anpi", "ppp"))
                    or "status: inactive" in block or "BROADCAST" not in block):
                continue
            for ip, mask in re.findall(r"\binet ([\d.]+) netmask (0x[\da-fA-F]{8})", block):
                yield ip, str(ipaddress.IPv4Address(int(mask, 16))), gateways.get(name, "")
    elif platform.system() == "Windows":
        # .NET exposes masks and gateways without depending on localized ipconfig labels.
        script = r"""
        foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($nic.OperationalStatus -ne 'Up' -or $nic.NetworkInterfaceType -in 'Loopback','Tunnel','Ppp') { continue }
            $props = $nic.GetIPProperties()
            $gw = $props.GatewayAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
            foreach ($u in $props.UnicastAddresses) {
                if ($u.Address.AddressFamily -eq 'InterNetwork') { "$($u.Address) $($u.IPv4Mask) $($gw.Address)" }
            }
        }"""
        exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\WindowsPowerShell\v1.0\powershell.exe")
        for line in _output(exe, "-NoProfile", "-NonInteractive", "-Command", script).splitlines():
            parts = line.split()
            if len(parts) in (2, 3):
                yield parts[0], parts[1], parts[2] if len(parts) == 3 else ""


_interfaces = ()
_next_scan = 0.0
_scan_lock = threading.Lock()


def lan_interfaces(force: bool = False) -> tuple[LanInterface, ...]:
    global _interfaces, _next_scan
    if (not force and time.monotonic() < _next_scan) or not _scan_lock.acquire(False):
        return _interfaces
    try:
        current = []
        for ip, mask, gateway in _interface_rows():
            if not _is_lan_ipv4(ip):
                continue
            try:
                address = ipaddress.IPv4Interface(f"{ip}/{mask}")
            except ValueError:
                continue
            if 0 < address.network.prefixlen <= 30:
                current.append(LanInterface(address, gateway))
        _interfaces = tuple(sorted(current, key=lambda nic: not nic.direct_private(nic.gateway)))
        _next_scan = time.monotonic() + 7
        return _interfaces
    finally:
        _scan_lock.release()


def get_local_ips() -> List[str]:
    """Return reachable IPv4 LAN addresses, physical/default-route IP first."""
    ips: List[str] = []

    def add(ip: str) -> None:
        if ip and _is_lan_ipv4(ip) and ip not in ips:
            ips.append(ip)

    for nic in lan_interfaces():
        add(str(nic.address.ip))
    if ips:
        return ips

    # 2. The primary outbound interface. On machines with a TUN proxy enabled,
    #    the returned address may be a fake-IP, which _is_lan_ipv4 filters out.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            add(s.getsockname()[0])
    except OSError:
        pass

    # 3. Additional interface addresses via hostname resolution.
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            add(info[4][0])
    except OSError:
        pass

    if not ips:
        ips.append("127.0.0.1")
    return ips


def get_virtual_lan_ips() -> List[str]:
    """Return local virtual LAN IPv4 addresses (e.g., Tailscale / EasyTier 100.64.0.0/10)."""
    found: List[str] = []

    def _add(ip: str, allow_private: bool = False) -> None:
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            return
        if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast or addr in _FAKE_IP_NET:
            return
        in_vlan = any(addr in net for net in _VIRTUAL_LAN)
        in_priv = allow_private and any(addr in net for net in _PRIVATE)
        if (in_vlan or in_priv) and str(addr) not in found:
            found.append(str(addr))

    system = platform.system()
    if system == "Darwin":
        for block in re.split(r"(?m)(?=^\w+: flags=)", _output("/sbin/ifconfig", "-a")):
            first_line = block.splitlines()[0] if block else ""
            name = block.partition(":")[0].lower()
            if not name.startswith(("utun", "tailscale", "zt", "et", "tun", "wg")):
                continue
            flags_up = "UP" in first_line
            explicit = name.startswith(("tailscale", "zt", "et", "wg"))
            for ip, peer_ip, mask in re.findall(r"\binet ([\d.]+)(?: --> ([\d.]+))? netmask (0x[\da-fA-F]{8})", block):
                is_proxy_tun = (mask.lower() == "0xfffffffc") or (bool(peer_ip) and peer_ip == ip)
                allow_priv = explicit or (flags_up and name.startswith(("utun", "tun")) and not is_proxy_tun)
                _add(ip, allow_private=allow_priv)
    elif system == "Windows":
        script = r"""
        foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($nic.OperationalStatus -ne 'Up' -or $nic.NetworkInterfaceType -eq 'Loopback') { continue }
            $props = $nic.GetIPProperties()
            foreach ($u in $props.UnicastAddresses) {
                if ($u.Address.AddressFamily -eq 'InterNetwork') { "$($nic.Name)|$($u.Address)" }
            }
        }"""
        exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\WindowsPowerShell\v1.0\powershell.exe")
        for line in _output(exe, "-NoProfile", "-NonInteractive", "-Command", script).splitlines():
            parts = line.split("|", 1)
            if len(parts) == 2:
                n = parts[0].lower()
                explicit = any(k in n for k in ("tailscale", "zerotier", "easytier", "wireguard"))
                _add(parts[1].strip(), allow_private=explicit)
    else:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                _add(info[4][0], allow_private=False)
        except OSError:
            pass
    return found


def _prepare_config_dir() -> None:
    CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix":
        CONFIG_DIR.chmod(0o700)


def read_state_json(path: Path, limit: int = 1024 * 1024) -> Any:
    """Bound reads before decoding local configuration or disposable history."""
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("配置文件过大")
    return json.loads(raw.decode("utf-8"))


def atomic_json(path: Path, data: Any) -> None:
    """Replace only after a complete, flushed write on the same filesystem."""
    tmp = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                      prefix=path.name + ".", delete=False)
    try:
        with tmp:
            json.dump(data, tmp, ensure_ascii=False, indent=2)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp.name, path)  # Both handles must be closed on Windows.
    finally:
        Path(tmp.name).unlink(missing_ok=True)


@dataclass
class AppConfig:
    device_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    device_name: str = field(default_factory=default_device_name)
    http_port: int = DEFAULT_HTTP_PORT
    discovery_port: int = DEFAULT_DISCOVERY_PORT
    download_dir: str = field(default_factory=lambda: str(default_download_dir()))
    shared_dir: str = field(default_factory=lambda: str(default_shared_dir()))
    shared_roots: List[Dict[str, str]] = field(default_factory=list)
    wan_relay_url: str = ""
    wan_relay_token: str = ""
    wan_custom_tunnel_url: str = ""
    pin: str = field(default="", repr=False)  # Legacy constructor compatibility only.
    manual_peers: List[str] = field(default_factory=list)  # List of "host:port"
    unpinned_peers: List[str] = field(default_factory=list)  # Trusted device_ids unpinned from sidebar
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    history_file: Path | None = field(default=None, init=False, repr=False, compare=False)

    def ensure_dirs(self) -> None:
        _prepare_config_dir()
        Path(self.download_dir).mkdir(parents=True, exist_ok=True)
        Path(self.shared_dir).mkdir(parents=True, exist_ok=True)

    def all_shared_roots(self) -> List[Dict[str, Any]]:
        roots: List[Dict[str, Any]] = [{
            "id": "default",
            "name": "默认共享箱",
            "path": self.shared_dir,
            "removable": False,
        }]
        for item in self.shared_roots:
            if isinstance(item, dict) and item.get("id") and item.get("path"):
                roots.append({
                    "id": str(item["id"]),
                    "name": str(item.get("name") or Path(item["path"]).name or "自定义目录"),
                    "path": str(item["path"]),
                    "removable": True,
                })
        return roots

    def to_dict(self) -> Dict[str, Any]:
        return {
            "device_id": self.device_id,
            "device_name": self.device_name,
            "http_port": self.http_port,
            "discovery_port": self.discovery_port,
            "download_dir": self.download_dir,
            "shared_dir": self.shared_dir,
            "shared_roots": list(self.shared_roots),
            "wan_relay_url": self.wan_relay_url,
            "wan_relay_token": self.wan_relay_token,
            "wan_custom_tunnel_url": self.wan_custom_tunnel_url,
            "manual_peers": list(self.manual_peers),
            "unpinned_peers": list(self.unpinned_peers),
        }

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "device_id": self.device_id,
            "device_name": self.device_name,
            "http_port": self.http_port,
            "discovery_port": self.discovery_port,
            "download_dir": self.download_dir,
            "shared_dir": self.shared_dir,
            "shared_roots": self.all_shared_roots(),
            "wan_relay_url": self.wan_relay_url,
            "wan_relay_token_set": bool(self.wan_relay_token),
            "wan_custom_tunnel_url": self.wan_custom_tunnel_url,
            "secure": True,
            "os": platform.system(),
            "local_ips": get_local_ips(),
            "virtual_lan_ips": get_virtual_lan_ips(),
            "manual_peers": list(self.manual_peers),
            "unpinned_peers": list(self.unpinned_peers),
        }

    def save(self) -> None:
        with self._lock:
            _prepare_config_dir()
            data = self.to_dict()
            self._parse(data)
            # Neither copy retains the obsolete plaintext PIN on a new save.
            atomic_json(CONFIG_FILE.with_suffix(".json.bak"), data)
            atomic_json(CONFIG_FILE, data)

    @classmethod
    def _parse(cls, raw: Any) -> "AppConfig":
        if (not isinstance(raw, dict) or not isinstance(raw.get("device_id"), str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", raw["device_id"])):
            raise ValueError("无效的设备身份配置")

        def valid_text(value: Any, limit: int) -> bool:
            return (isinstance(value, str) and len(value) <= limit and bool(value.strip())
                    and not re.search(r"[\x00-\x1f\x7f\ud800-\udfff]", value))

        for key, limit in (("device_name", 256), ("download_dir", 32767), ("shared_dir", 32767)):
            if key in raw and not valid_text(raw[key], limit):
                raise ValueError(f"无效配置: {key}")
        peers = raw.get("manual_peers", [])
        if (not isinstance(peers, list) or len(peers) > MAX_MANUAL_PEERS
                or not all(valid_text(p, MAX_PEER_ADDRESS) for p in peers)):
            raise ValueError("无效的手动设备列表")
        unpinned_raw = raw.get("unpinned_peers", [])
        if (not isinstance(unpinned_raw, list) or len(unpinned_raw) > MAX_UNPINNED_PEERS
                or not all(isinstance(p, str) and bool(re.fullmatch(r"[A-Za-z0-9_-]{1,128}", p)) for p in unpinned_raw)):
            raise ValueError("无效的取消固定设备列表")
        unpinned_peers = list(dict.fromkeys(unpinned_raw))
        roots = raw.get("shared_roots", [])
        if not isinstance(roots, list) or len(roots) > 32:
            raise ValueError("无效的自定义共享目录列表")
        cleaned_roots: List[Dict[str, str]] = []
        for item in roots:
            if (not isinstance(item, dict) or not valid_text(item.get("id"), 64)
                    or not valid_text(item.get("name"), 128) or not valid_text(item.get("path"), 32767)):
                raise ValueError("无效的共享目录项")
            cleaned_roots.append({
                "id": item["id"].strip(),
                "name": item["name"].strip(),
                "path": item["path"].strip(),
            })
        relay_url = raw.get("wan_relay_url", "")
        if relay_url and not valid_text(relay_url, 512):
            raise ValueError("无效的中继节点地址")
        relay_token = raw.get("wan_relay_token", "")
        if relay_token and not valid_text(relay_token, 256):
            raise ValueError("无效的中继访问令牌")
        custom_tunnel_url = raw.get("wan_custom_tunnel_url", "")
        if custom_tunnel_url and not valid_text(custom_tunnel_url, 512):
            raise ValueError("无效的自定义隧道地址")
        for key in ("http_port", "discovery_port"):
            if key in raw and (type(raw[key]) is not int or not 1 <= raw[key] <= 65535):
                raise ValueError(f"无效端口: {key}")
        kwargs = {key: raw[key] for key in ("device_id", "device_name", "http_port",
                 "discovery_port", "download_dir", "shared_dir", "manual_peers") if key in raw}
        kwargs["shared_roots"] = cleaned_roots
        kwargs["wan_relay_url"] = str(relay_url or "").strip()
        kwargs["wan_relay_token"] = str(relay_token or "").strip()
        kwargs["wan_custom_tunnel_url"] = str(custom_tunnel_url or "").strip()
        kwargs["unpinned_peers"] = unpinned_peers
        return cls(**kwargs)

    @classmethod
    def load(cls) -> "AppConfig":
        _prepare_config_dir()
        backup = CONFIG_FILE.with_suffix(".json.bak")
        invalid = False
        for path in (CONFIG_FILE, backup):
            try:
                if os.name == "posix":
                    path.chmod(0o600)
                cfg = cls._parse(read_state_json(path))
            except FileNotFoundError:
                continue
            except (ValueError, RecursionError):
                invalid = True
                continue
            if path == backup:
                atomic_json(CONFIG_FILE, cfg.to_dict())
            else:
                # Repair a stale/damaged mirror as well, e.g. after an interrupted save.
                try:
                    if os.name == "posix":
                        backup.chmod(0o600)
                    mirror = read_state_json(backup)
                except (FileNotFoundError, ValueError, RecursionError):
                    mirror = None
                if mirror != cfg.to_dict():
                    atomic_json(backup, cfg.to_dict())
            break
        else:
            if invalid:
                raise ValueError(f"配置文件损坏且无可用备份，已保留原文件：{CONFIG_FILE}")
            cfg = cls()
            cfg.save()
        cfg.history_file = CONFIG_DIR / "recent-peers.json"
        # An unplugged drive or denied shared folder must never reset credentials.
        for folder in (cfg.download_dir, cfg.shared_dir):
            try:
                Path(folder).mkdir(parents=True, exist_ok=True)
            except OSError:
                continue
        return cfg


def _reveal_windows_file(target: Path) -> bool:
    """Select an existing file via the Windows Shell, not an explorer.exe child."""
    import ctypes as c

    ole = c.WinDLL('ole32.dll', winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    shell = c.WinDLL('shell32.dll', winmode=0x800)
    ptr, uint, hr = c.c_void_p, c.c_uint32, c.c_int32
    ole.CoInitializeEx.argtypes = [ptr, uint]
    ole.CoInitializeEx.restype = hr
    ole.CoUninitialize.argtypes = []
    ole.CoUninitialize.restype = None
    ole.CoTaskMemFree.argtypes = [ptr]
    ole.CoTaskMemFree.restype = None
    shell.SHParseDisplayName.argtypes = [c.c_wchar_p, ptr, c.POINTER(ptr), uint, ptr]
    shell.SHParseDisplayName.restype = hr
    shell.SHOpenFolderAndSelectItems.argtypes = [ptr, uint, c.POINTER(ptr), uint]
    shell.SHOpenFolderAndSelectItems.restype = hr
    # HTTP requests run on worker threads. Both S_OK and S_FALSE need cleanup.
    if ole.CoInitializeEx(None, 2) < 0:  # COINIT_APARTMENTTHREADED
        return False
    item = ptr()
    try:
        if shell.SHParseDisplayName(str(target), None, c.byref(item), 0, None) < 0 or not item:
            return False
        # With cidl=0 the absolute PIDL identifies the single item to select.
        return shell.SHOpenFolderAndSelectItems(item, 0, None, 0) >= 0
    finally:
        if item:
            ole.CoTaskMemFree(item)
        ole.CoUninitialize()


def open_in_file_manager(path: str | Path) -> bool:
    """Open a directory or reveal a file in Finder (macOS) or Explorer (Windows)."""
    import subprocess

    target = Path(path).expanduser().resolve()
    if not target.exists():
        return False

    system = platform.system()
    try:
        if system == "Darwin":
            if target.is_file():
                subprocess.Popen(["open", "-R", str(target)])
            else:
                subprocess.Popen(["open", str(target)])
            return True
        if system == "Windows":
            if target.is_file():
                return _reveal_windows_file(target)
            if not target.is_dir():
                return False
            os.startfile(str(target))  # type: ignore[attr-defined]
            return True
        subprocess.Popen(["xdg-open", str(target if target.is_dir() else target.parent)])
        return True
    except Exception:
        return False
