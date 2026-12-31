"""Untrusted LAN discovery hints and bounded TLS-only availability checks."""

from __future__ import annotations

import errno
import ipaddress
import json
import platform
import queue
import re
import socket
import threading
import time
from typing import Any, Dict, List, Optional

from .config import (AppConfig, DEFAULT_HTTP_PORT, MAX_MANUAL_PEERS, MAX_PEER_ADDRESS,
                     _PRIVATE, _VIRTUAL_LAN, atomic_json, lan_interfaces, read_state_json)
from .transport import HEX, ID, inspect_endpoint

MAGIC = "LANDROP_DISCOVER_V1"
BROADCAST_INTERVAL = 2.5
PEER_TTL = 15.0
OFFLINE_TTL = 90.0
MAX_RECENT = 24
MAX_HINTS = 64
MAX_PEERS = 256
HINT_INTERVAL = 5.0
WORKERS = 4
_INVALID_TEXT = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")


def _endpoint(address: str, default_port: int) -> Optional[tuple[str, int]]:
    # Schemes are accepted as input labels only; probes always use TLS.
    if (not isinstance(address, str) or len(address) > MAX_PEER_ADDRESS
            or _INVALID_TEXT.search(address)):
        return None
    addr = address.strip().lower().rstrip("/")
    if addr.startswith(("http://", "https://")):
        addr = addr.partition("://")[2]
    host, sep, number = addr.partition(":")
    if sep and not re.fullmatch(r"[0-9]{1,5}", number):
        return None
    try:
        ip = ipaddress.IPv4Address("127.0.0.1" if host.lower() == "localhost" else host)
        port = int(number) if sep else default_port
    except ValueError:
        return None
    if type(port) is not int or not 1 <= port <= 65535 or not (ip.is_loopback or any(ip in net for net in (_PRIVATE + _VIRTUAL_LAN))):
        return None
    return str(ip), port


class PeerDiscovery:
    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.fingerprint = ""
        self._peers: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._manual_lock = threading.Lock()
        self._manual_slots = threading.BoundedSemaphore(2)
        self._stop_event = threading.Event()
        self._refresh = threading.Event()
        self._threads: List[threading.Thread] = []
        self._jobs = queue.Queue(maxsize=16)
        self._pending = set()
        self._hints = {}  # (ip, port) -> (claimed id, last beacon, next allowed TLS check)
        self._interfaces = ()
        self._cursor = 0
        self._recent = {}
        self._dirty = False
        if config.history_file:
            try:
                entries = read_state_json(config.history_file, 32 * 1024)
                if isinstance(entries, dict):
                    for key, addr in list(entries.items())[-MAX_RECENT:]:
                        if ID.fullmatch(key) and key != config.device_id and _endpoint(addr, DEFAULT_HTTP_PORT):
                            self._recent[key] = addr
            except (OSError, ValueError, RecursionError):
                pass  # History is disposable; it never supplies identity or credentials.

    def start(self) -> None:
        if any(t.is_alive() for t in self._threads):
            return
        self._stop_event.clear()
        self._threads.clear()
        tasks = [(self._listen_loop, "udp-listen"), (self._broadcast_loop, "udp-broadcast")]
        tasks.extend((self._probe_loop, f"probe-{i}") for i in range(WORKERS))
        for fn, name in tasks:
            t = threading.Thread(target=fn, name="landrop-" + name, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop_event.set()
        self._refresh.set()
        self._flush_recent()

    def refresh(self) -> None:
        """Coalesce UI refresh requests without blocking a server thread."""
        self._refresh.set()

    def _flush_recent(self) -> None:
        path = self.config.history_file
        with self._lock:
            if not self._dirty or not path:
                return
            snapshot = dict(self._recent)
            self._dirty = False
        try:
            atomic_json(path, snapshot)
        except (OSError, ValueError):
            with self._lock:
                self._dirty = True

    def _build_beacon(self) -> bytes:
        payload = {
            "magic": MAGIC,
            "device_id": self.config.device_id,
            "device_name": self.config.device_name,
            "http_port": self.config.http_port,
            "os": platform.system(),
            "secure": True,
            "fingerprint": self.fingerprint,
        }
        return json.dumps(payload, ensure_ascii=False).encode("utf-8")

    def _direct_client_locked(self, ip: str) -> bool:
        # Two adapters can be on the same subnet; exclude all of our addresses.
        return (not any(str(n.address.ip) == ip for n in self._interfaces)
                and any(n.direct_private(ip) for n in self._interfaces))

    def _queue_hint_locked(self, endpoint, now: float, force: bool = False) -> None:
        device_id, seen, due = self._hints[endpoint]
        # Reserve space for gateway/history/manual checks. Never probe arbitrary
        # routed targets based on unauthenticated broadcast traffic.
        if (endpoint in self._pending or self._jobs.qsize() >= 8
                or (not force and now < due)
                or not self._direct_client_locked(endpoint[0])):
            return
        self._hints[endpoint] = (device_id, seen, now + HINT_INTERVAL)
        self._pending.add(endpoint)
        self._jobs.put_nowait((endpoint, ("beacon", device_id), self._interfaces))

    def _remember_hint_locked(self, endpoint, device_id: str) -> None:
        now = time.monotonic()
        previous = self._hints.pop(endpoint, None)
        self._hints[endpoint] = (device_id, now, previous[2] if previous else now)
        if len(self._hints) > MAX_HINTS:
            del self._hints[next(iter(self._hints))]
        self._queue_hint_locked(endpoint, now)

    def hint_client(self, ip: str, device_id: str) -> None:
        # Hotspot gateways may receive HTTPS probes but never see client UDP.
        # Never accept a claimed destination, add a peer or grant trust here.
        if (not isinstance(device_id, str) or not ID.fullmatch(device_id)
                or device_id == self.config.device_id or not isinstance(ip, str) or len(ip) > 15):
            return
        endpoint = (ip, DEFAULT_HTTP_PORT)
        with self._lock:
            if not self._direct_client_locked(ip):
                return
            self._remember_hint_locked(endpoint, device_id)

    def _record_peer(self, info: Dict[str, Any], ip: str, source: str = "udp") -> None:
        if not isinstance(info, dict) or info.get("secure") is not True:
            return
        device_id = info.get("device_id")
        if (not isinstance(device_id, str) or not ID.fullmatch(device_id)
                or device_id == self.config.device_id):
            return
        port = info.get("http_port", DEFAULT_HTTP_PORT)
        if type(port) is not int or _endpoint(ip, port) != (ip, port):
            return
        fingerprint = info.get("fingerprint")
        if not isinstance(fingerprint, str) or not HEX.fullmatch(fingerprint):
            if source != "udp":
                return
            fingerprint = ""  # Older beacons may omit the optional hint.
        name = info.get("device_name")
        system = info.get("os")
        name = _INVALID_TEXT.sub("", name[:128]).strip() if isinstance(name, str) else ""
        system = _INVALID_TEXT.sub("", system[:64]).strip() if isinstance(system, str) else ""
        now = time.time()
        with self._lock:
            old = self._peers.get(device_id)
            if source == "udp":
                self._remember_hint_locked((ip, port), device_id)
                # Even repeated same-IP beacons must not extend TLS freshness.
                # A changed address can win as soon as its own check succeeds.
                if old and old["fingerprint_verified"]:
                    return
            elif (ip, port) in self._hints:
                # A gateway/history/manual probe also covers the same UDP hint.
                _, seen, _ = self._hints[ip, port]
                self._hints[ip, port] = (device_id, seen, time.monotonic() + HINT_INTERVAL)
            # Don't replace a working manually selected route with an alternate NIC.
            if old and source != "manual" and now - old["last_seen"] < PEER_TTL:
                if old["source"] == "manual":
                    return
                if (old["fingerprint_verified"] and old["fingerprint"] != fingerprint
                        and (old["ip"], old["port"]) != (ip, port)):
                    return  # A different certificate claiming the same ID on another route.
            if not old and len(self._peers) >= MAX_PEERS:
                # Entries are moved to the end on update. UDP hints may evict
                # other hints, never a TLS-observed peer.
                victim = next((k for k, v in self._peers.items() if not v["fingerprint_verified"]), None)
                if victim is None and source == "udp":
                    return
                del self._peers[victim or next(iter(self._peers))]
            self._peers.pop(device_id, None)
            self._peers[device_id] = {
                "device_id": device_id,
                "device_name": name or f"Device@{ip}",
                "ip": ip,
                "port": port,
                "url": f"http://{ip}:{port}",  # Local routing label, not the wire protocol.
                "os": system or "Unknown",
                "secure": True,
                "fingerprint": fingerprint,
                # An observed certificate is not a pairing or trust decision.
                "fingerprint_verified": source != "udp",
                "source": source,
                "last_seen": now,
            }
            endpoint = f"{ip}:{port}"
            if source not in ("manual", "udp") and self._recent.get(device_id) != endpoint:
                self._recent.pop(device_id, None)
                self._recent[device_id] = endpoint
                if len(self._recent) > MAX_RECENT:
                    del self._recent[next(iter(self._recent))]
                self._dirty = True

    def list_peers(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            for key, peer in list(self._peers.items()):
                if now - peer["last_seen"] > OFFLINE_TTL:
                    del self._peers[key]
            peers = [dict(v, online=now - v["last_seen"] <= PEER_TTL) for v in self._peers.values()]
        return sorted(peers, key=lambda x: (not x["online"], x["device_name"].lower(), x["ip"]))

    def get_peer(self, device_id: str) -> Optional[Dict[str, Any]]:
        if not isinstance(device_id, str):
            return None
        with self._lock:
            peer = self._peers.get(device_id)
            if not peer:
                return None
            age = time.time() - peer["last_seen"]
            if age > OFFLINE_TTL:
                del self._peers[device_id]
                return None
            return dict(peer, online=age <= PEER_TTL)

    def add_manual_peer(self, address: str) -> Optional[Dict[str, Any]]:
        endpoint = _endpoint(address, self.config.http_port)
        if not endpoint or not self._manual_slots.acquire(blocking=False):
            return None
        host, port = endpoint
        try:
            info = self._probe_host(host, port)
        finally:
            self._manual_slots.release()
        if not info or info["device_id"] == self.config.device_id:
            return None
        normalized = f"{host}:{port}"
        with self._manual_lock:
            if not any(_endpoint(addr, self.config.http_port) == endpoint for addr in self.config.manual_peers):
                if len(self.config.manual_peers) >= MAX_MANUAL_PEERS:
                    return None
                self.config.manual_peers.append(normalized)
                try:
                    self.config.save()
                except Exception:
                    self.config.manual_peers.remove(normalized)
                    raise
            self._record_peer(info, host, source="manual")
            return self.get_peer(info["device_id"])

    def remove_manual_peer(self, address: str) -> None:
        if not isinstance(address, str) or len(address) > MAX_PEER_ADDRESS:
            return
        addr = address.strip()
        route = _endpoint(addr, self.config.http_port)
        if route:
            addr = f"{route[0]}:{route[1]}"
        with self._manual_lock:
            previous = list(self.config.manual_peers)
            retained = [p for p in previous if p != addr and
                        (not route or _endpoint(p, self.config.http_port) != route)]
            if retained != previous:
                self.config.manual_peers[:] = retained
                try:
                    self.config.save()
                except Exception:
                    self.config.manual_peers[:] = previous
                    raise
            with self._lock:
                for key, peer in list(self._peers.items()):
                    if peer["source"] == "manual" and f"{peer['ip']}:{peer['port']}" == addr:
                        del self._peers[key]
                for key, value in list(self._recent.items()):
                    if value == addr:
                        del self._recent[key]
                        self._dirty = True

    def _probe_host(self, host: str, port: int, *, advertise=True) -> Optional[Dict[str, Any]]:
        if _endpoint(host, port) != (host, port):
            return None
        try:
            announce = advertise and self.config.http_port == DEFAULT_HTTP_PORT
            data = inspect_endpoint(host, port, timeout=4.0,
                                    advertise=self.config.device_id if announce else None)
        except Exception:
            return None  # Offline, incompatible or failed TLS; never retry over HTTP.
        if (isinstance(data, dict) and data.get("secure") is True
                and isinstance(data.get("fingerprint"), str) and HEX.fullmatch(data["fingerprint"])
                and isinstance(data.get("device_id"), str) and ID.fullmatch(data["device_id"])
                and isinstance(data.get("device_name"), str)
                and type(data.get("http_port")) is int and data["http_port"] == port):
            return data
        return None

    def _schedule(self, interfaces, force: bool) -> None:
        candidates = {}
        local = {str(nic.address.ip) for nic in interfaces}
        for nic in interfaces:
            if nic.gateway not in local and nic.direct_private(nic.gateway):
                for port in (DEFAULT_HTTP_PORT, self.config.http_port):
                    candidates[nic.gateway, port] = ("gateway", None)
        with self._lock:
            # On hotplug, immediately retire routes whose local network vanished.
            # Don't discard the saved endpoint: it may be useful after reconnect.
            if self._interfaces != interfaces:
                for peer in self._peers.values():
                    if (any(n.direct_private(peer["ip"]) for n in self._interfaces)
                            and not any(n.direct_private(peer["ip"]) for n in interfaces)):
                        peer["last_seen"] = min(peer["last_seen"], time.time() - PEER_TTL - 1)
                self._interfaces = interfaces
            for key, addr in self._recent.items():
                peer = self._peers.get(key)
                if not force and peer and peer["fingerprint_verified"] and time.time() - peer["last_seen"] < 8:
                    continue
                ep = _endpoint(addr, DEFAULT_HTTP_PORT)
                if ep and ep[0] not in local and any(n.direct_private(ep[0]) for n in interfaces):
                    candidates.setdefault(ep, ("history", key))
        for addr in list(self.config.manual_peers):
            ep = _endpoint(addr, self.config.http_port)
            if ep:
                candidates[ep] = ("manual", addr)
        # Rotate through long lists instead of starving the last entries on every tick.
        jobs = list(candidates.items())
        for _ in range(len(jobs)):
            self._cursor %= len(jobs)
            endpoint, meta = jobs[self._cursor]
            with self._lock:
                if self._jobs.full():
                    break
                self._cursor += 1
                if endpoint not in self._pending:
                    self._pending.add(endpoint)
                    self._jobs.put_nowait((endpoint, meta, interfaces))
        # Retry startup beacons received before interface enumeration, and
        # recheck alternate addresses on refresh even without another beacon.
        with self._lock:
            stamp = time.monotonic()
            for endpoint, (_, seen, _) in list(self._hints.items()):
                if stamp - seen > PEER_TTL:
                    del self._hints[endpoint]
                else:
                    self._queue_hint_locked(endpoint, stamp, force)

    def _probe_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                endpoint, (source, expected), snapshot = self._jobs.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                if snapshot != lan_interfaces():
                    continue
                info = self._probe_host(*endpoint, advertise=source != 'beacon')
                if not info or self._stop_event.is_set() or snapshot != lan_interfaces():
                    continue
                if source in ("history", "beacon") and info["device_id"] != expected:
                    continue
                if source == "manual":
                    with self._manual_lock:
                        if expected in self.config.manual_peers:
                            self._record_peer(info, endpoint[0], source)
                else:
                    self._record_peer(info, endpoint[0], source)
            finally:
                with self._lock:
                    self._pending.discard(endpoint)
                self._jobs.task_done()

    def _broadcast_loop(self) -> None:
        previous = None
        next_probe = 0.0
        while not self._stop_event.is_set():
            force = self._refresh.is_set()
            self._refresh.clear()
            interfaces = lan_interfaces(force=force)
            beacon = self._build_beacon()
            targets = {(str(nic.address.ip), str(nic.address.network.broadcast_address)) for nic in interfaces}
            targets.add(("", "255.255.255.255"))
            for local, dest in targets:
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                        s.settimeout(1.0)
                        if local:
                            s.bind((local, 0))
                        s.sendto(beacon, (dest, self.config.discovery_port))
                except OSError:
                    continue
            if force or previous != interfaces or time.monotonic() >= next_probe:
                self._schedule(interfaces, force or previous != interfaces)
                previous = interfaces
                next_probe = time.monotonic() + 4
            self._flush_recent()
            if self._refresh.wait(BROADCAST_INTERVAL):
                self._stop_event.wait(0.2)

    def _listen_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    if hasattr(socket, "SO_REUSEPORT"):
                        try:
                            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                        except OSError:
                            pass
                    sock.bind(("", self.config.discovery_port))
                    sock.settimeout(0.5)
                    while not self._stop_event.is_set():
                        try:
                            data, addr = sock.recvfrom(4097)
                            if len(data) > 4096:
                                continue
                            info = json.loads(data.decode("utf-8"))
                            if isinstance(info, dict) and info.get("magic") == MAGIC:
                                self._record_peer(info, addr[0])
                        except (socket.timeout, ValueError, RecursionError):
                            continue
                        except OSError as exc:
                            # Windows reports a truncated datagram as WSAEMSGSIZE.
                            if exc.errno == errno.EMSGSIZE or getattr(exc, "winerror", None) == 10040:
                                continue
                            raise
            except OSError:
                self._stop_event.wait(2)
