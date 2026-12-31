"""Zero-dependency WAN P2P engine for LanDrop-WAN-v2.

Implements:
- RFC 5389 STUN Binding Request client & NAT classification (cone/symmetric/ipv6/unknown)
- Global unicast IPv6 endpoint discovery
- Zero-server LDP2P-... zlib+base64url ticket codec
- P-256 ECDH ephemeral key exchange + ECDSA identity signature authentication
- AES-256-GCM binary framing (PUNCH_SYN/ACK, ENC_DATA, ENC_ACK, PING/PONG)
- Reliable UDP ARQ (sliding window W=64, 64-bit SACK bitmap, delayed ACK, adaptive RTO)
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import secrets
import socket
import struct
import threading
import time
import zlib
from typing import Any, Callable, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b'LD'
TYPE_PUNCH_SYN = 0x01
TYPE_PUNCH_ACK = 0x02
TYPE_ENC_DATA = 0x10
TYPE_ENC_ACK = 0x11
TYPE_PING = 0x12
TYPE_PONG = 0x13

KIND_CTRL_JSON = 1
KIND_FILE_SLICE = 2

UDP_SLICE_MAX = 1024
RELAY_SLICE_MAX = 256 * 1024

STUN_MAGIC_COOKIE = 0x2112A442
STUN_SERVERS: Tuple[Tuple[str, int], ...] = (
    ('stun.miwifi.com', 3478),
    ('stun.l.google.com', 19302),
    ('stun1.l.google.com', 19302),
    ('stun2.l.google.com', 19302),
    ('stun.cloudflare.com', 3478),
)

_FAKE_IP_NET = ipaddress.IPv4Network('198.18.0.0/15')

TICKET_PREFIX = 'LDP2P-'
WINDOW_SIZE = 64
DELAYED_ACK_COUNT = 8
DELAYED_ACK_MS = 20.0
MIN_RTO_S = 0.12
MAX_RTO_S = 1.50
PING_INTERVAL_S = 3.0
PUNCH_INTERVAL_S = 0.20


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def b64u_decode(text: str) -> bytes:
    clean = ''.join(text.strip().split())
    pad = '=' * ((4 - len(clean) % 4) % 4)
    return base64.urlsafe_b64decode(clean + pad)


def gen_session_id() -> str:
    return secrets.token_hex(8)  # 16 hex chars -> 8 bytes


def sid_to_bytes(session_id: str) -> bytes:
    clean = session_id.strip().lower()
    raw = bytes.fromhex(clean)
    if len(raw) != 8:
        raise ValueError('session_id 必须为 16 位十六进制')
    return raw


def generate_ephemeral_keypair() -> Tuple[ec.EllipticCurvePrivateKey, str]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_der = priv.public_key().public_bytes(
        ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
    )
    return priv, b64u_encode(pub_der)


def load_ephemeral_pubkey(pub_b64u: str) -> ec.EllipticCurvePublicKey:
    der = b64u_decode(pub_b64u)
    pub = ser.load_der_public_key(der)
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise ValueError('对方临时公钥不是有效的 P-256 公钥')
    return pub


def identity_sign_transcript(session_id: str, self_ephem_b64u: str, self_device_id: str) -> str:
    return f'LanDrop-WAN-v2|{session_id.strip().lower()}|{self_ephem_b64u}|{self_device_id}'


def derive_session_key(
    priv: ec.EllipticCurvePrivateKey,
    peer_pub_b64u: str,
    session_id: str,
    fp_a: str,
    fp_b: str,
) -> bytes:
    peer_pub = load_ephemeral_pubkey(peer_pub_b64u)
    shared = priv.exchange(ec.ECDH(), peer_pub)  # 32B raw X-coordinate
    sid_ascii = session_id.strip().lower().encode('ascii')
    fps = sorted([fp_a.strip().lower(), fp_b.strip().lower()])
    material = (
        b'LanDrop-WAN-v2-Key|'
        + sid_ascii
        + b'|'
        + fps[0].encode('ascii')
        + b'|'
        + fps[1].encode('ascii')
        + b'|'
        + shared
    )
    return hashlib.sha256(material).digest()


def encode_ticket(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    compressed = zlib.compress(raw, level=6)
    return TICKET_PREFIX + b64u_encode(compressed)


def decode_ticket(ticket: str) -> Dict[str, Any]:
    clean = ''.join(str(ticket or '').strip().split())
    if not clean.startswith(TICKET_PREFIX):
        raise ValueError('直连口令格式无效（应以 LDP2P- 开头）')
    compressed = b64u_decode(clean[len(TICKET_PREFIX):])
    if len(compressed) > 16384:
        raise ValueError('直连口令过大')
    decomp = zlib.decompressobj()
    raw = decomp.decompress(compressed, 32768)
    if len(raw) >= 32768 and not decomp.eof:
        raise ValueError('直连口令解压后过大')
    data = json.loads(raw.decode('utf-8'))
    if not isinstance(data, dict) or data.get('v') != 2:
        raise ValueError('不支持的直连口令版本')
    for req in ('s', 'id', 'n', 'f', 'k'):
        if not isinstance(data.get(req), str) or not data[req]:
            raise ValueError(f'直连口令缺少字段: {req}')
    sid_to_bytes(data['s'])
    if len(data['f']) != 64:
        raise ValueError('直连口令指纹无效')
    eps = data.get('e', [])
    if not isinstance(eps, list):
        raise ValueError('直连口令地址列表无效')
    return data


def format_endpoint(host: str, port: int) -> str:
    if ':' in host:
        return f'[{host}]:{port}'
    return f'{host}:{port}'


def parse_endpoint(ep: str) -> Optional[Tuple[str, int]]:
    s = str(ep or '').strip()
    if not s:
        return None
    if s.startswith('['):
        rb = s.find(']')
        if rb < 0 or rb + 1 >= len(s) or s[rb + 1] != ':':
            return None
        host = s[1:rb]
        port_s = s[rb + 2:]
    else:
        host, sep, port_s = s.rpartition(':')
        if not sep:
            return None
    try:
        port = int(port_s)
        if not (1 <= port <= 65535):
            return None
        ipaddress.ip_address(host)
        return host, port
    except ValueError:
        return None


def _is_fake_ip_v6(addr_str: str) -> bool:
    try:
        ip = ipaddress.IPv6Address(addr_str.split('%')[0])
    except ValueError:
        return False
    return ip.ipv4_mapped is not None and ip.ipv4_mapped in _FAKE_IP_NET


def _is_global_ipv6(addr_str: str) -> bool:
    try:
        ip = ipaddress.IPv6Address(addr_str.split('%')[0])
    except ValueError:
        return False
    if ip.ipv4_mapped is not None:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    # Exclude ULA fc00::/7
    if ip in ipaddress.IPv6Network('fc00::/7'):
        return False
    return ip.is_global


def build_stun_request(tx_id: bytes) -> bytes:
    if len(tx_id) != 12:
        raise ValueError('STUN tx_id must be 12 bytes')
    return struct.pack('>HHI', 0x0001, 0, STUN_MAGIC_COOKIE) + tx_id


def parse_stun_response(packet: bytes, expected_tx_id: bytes) -> Optional[Tuple[str, int]]:
    if len(packet) < 20:
        return None
    msg_type, msg_len, cookie = struct.unpack('>HHI', packet[:8])
    tx_id = packet[8:20]
    if msg_type != 0x0101 or cookie != STUN_MAGIC_COOKIE or tx_id != expected_tx_id:
        return None
    end = min(len(packet), 20 + msg_len)
    pos = 20
    fallback_mapped: Optional[Tuple[str, int]] = None
    while pos + 4 <= end:
        attr_type, attr_len = struct.unpack('>HH', packet[pos:pos + 4])
        pos += 4
        if pos + attr_len > end:
            break
        val = packet[pos:pos + attr_len]
        pos += (attr_len + 3) & ~3
        if attr_type == 0x0020 and attr_len >= 8:  # XOR-MAPPED-ADDRESS
            family = val[1]
            xport = struct.unpack('>H', val[2:4])[0]
            port = xport ^ (STUN_MAGIC_COOKIE >> 16)
            if family == 0x01 and attr_len >= 8:
                xip = struct.unpack('>I', val[4:8])[0]
                ip = socket.inet_ntoa(struct.pack('>I', xip ^ STUN_MAGIC_COOKIE))
                return ip, port
            if family == 0x02 and attr_len >= 20:
                mask = struct.pack('>I', STUN_MAGIC_COOKIE) + expected_tx_id
                ip_bytes = bytes(a ^ b for a, b in zip(val[4:20], mask))
                return str(ipaddress.IPv6Address(ip_bytes)), port
        elif attr_type == 0x0001 and attr_len >= 8 and fallback_mapped is None:  # MAPPED-ADDRESS
            family = val[1]
            port = struct.unpack('>H', val[2:4])[0]
            if family == 0x01:
                ip = socket.inet_ntoa(val[4:8])
                fallback_mapped = (ip, port)
    return fallback_mapped


def pack_punch(msg_type: int, payload: Dict[str, Any]) -> bytes:
    if msg_type not in (TYPE_PUNCH_SYN, TYPE_PUNCH_ACK):
        raise ValueError('Invalid punch type')
    return MAGIC + bytes([msg_type]) + json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def unpack_punch(packet: bytes) -> Optional[Tuple[int, Dict[str, Any]]]:
    if len(packet) < 4 or packet[:2] != MAGIC or packet[2] not in (TYPE_PUNCH_SYN, TYPE_PUNCH_ACK):
        return None
    try:
        data = json.loads(packet[3:].decode('utf-8'))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    return packet[2], data


def pack_enc_data(key: bytes, sid_bytes: bytes, seq: int, kind: int, body: bytes) -> bytes:
    nonce = os.urandom(12)
    pt = struct.pack('>IB', seq & 0xFFFFFFFF, kind & 0xFF) + body
    aad = b'LDW2' + sid_bytes
    ct = AESGCM(key).encrypt(nonce, pt, aad)
    return MAGIC + bytes([TYPE_ENC_DATA]) + sid_bytes + nonce + ct


def unpack_enc_data(key: bytes, packet: bytes) -> Optional[Tuple[bytes, int, int, bytes]]:
    if len(packet) < 3 + 8 + 12 + 16 + 5 or packet[:2] != MAGIC or packet[2] != TYPE_ENC_DATA:
        return None
    sid_bytes = packet[3:11]
    nonce = packet[11:23]
    ct = packet[23:]
    aad = b'LDW2' + sid_bytes
    try:
        pt = AESGCM(key).decrypt(nonce, ct, aad)
    except Exception:
        return None
    if len(pt) < 5:
        return None
    seq, kind = struct.unpack('>IB', pt[:5])
    return sid_bytes, seq, kind, pt[5:]


def pack_enc_ack(key: bytes, sid_bytes: bytes, ack_seq: int, sack_mask: int) -> bytes:
    nonce = os.urandom(12)
    pt = struct.pack('>IQ', ack_seq & 0xFFFFFFFF, sack_mask & 0xFFFFFFFFFFFFFFFF)
    aad = b'LDW2A' + sid_bytes
    ct = AESGCM(key).encrypt(nonce, pt, aad)
    return MAGIC + bytes([TYPE_ENC_ACK]) + sid_bytes + nonce + ct


def unpack_enc_ack(key: bytes, packet: bytes) -> Optional[Tuple[bytes, int, int]]:
    if len(packet) < 3 + 8 + 12 + 16 + 12 or packet[:2] != MAGIC or packet[2] != TYPE_ENC_ACK:
        return None
    sid_bytes = packet[3:11]
    nonce = packet[11:23]
    ct = packet[23:]
    aad = b'LDW2A' + sid_bytes
    try:
        pt = AESGCM(key).decrypt(nonce, ct, aad)
    except Exception:
        return None
    if len(pt) != 12:
        return None
    ack_seq, sack_mask = struct.unpack('>IQ', pt)
    return sid_bytes, ack_seq, sack_mask


def pack_ping(msg_type: int, sid_bytes: bytes, ts_ms: int) -> bytes:
    return MAGIC + bytes([msg_type]) + sid_bytes + struct.pack('>Q', ts_ms & 0xFFFFFFFFFFFFFFFF)


def unpack_ping(packet: bytes) -> Optional[Tuple[int, bytes, int]]:
    if len(packet) != 19 or packet[:2] != MAGIC or packet[2] not in (TYPE_PING, TYPE_PONG):
        return None
    sid_bytes = packet[3:11]
    ts_ms = struct.unpack('>Q', packet[11:19])[0]
    return packet[2], sid_bytes, ts_ms


def pack_file_slice(upload_id_hex: str, offset: int, raw: bytes) -> bytes:
    uid_bytes = bytes.fromhex(upload_id_hex)
    if len(uid_bytes) != 16:
        raise ValueError('upload_id 必须为 32 位十六进制')
    return uid_bytes + struct.pack('>Q', offset) + raw


def unpack_file_slice(body: bytes) -> Optional[Tuple[str, int, bytes]]:
    if len(body) < 24:
        return None
    uid_hex = body[:16].hex()
    offset = struct.unpack('>Q', body[16:24])[0]
    return uid_hex, offset, body[24:]


def _is_usable_local_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        return False
    if addr in _FAKE_IP_NET:
        return False
    return True


def gather_local_endpoints(port4: int, port6: int = 0) -> List[str]:
    eps: List[str] = []
    # Collect non-loopback private IPv4 for same-LAN/hairpin P2P fallback
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if _is_usable_local_ipv4(ip):
                ep = format_endpoint(ip, port4)
                if ep not in eps:
                    eps.append(ep)
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(('10.255.255.255', 1))
            ip = s.getsockname()[0]
            if _is_usable_local_ipv4(ip):
                ep = format_endpoint(ip, port4)
                if ep not in eps:
                    eps.insert(0, ep)
    except OSError:
        pass
    # Collect global IPv6 addresses if sock6 bound (kernel route probe catches SLAAC on macOS)
    if port6 > 0:
        for probe_ip in ('2400:3200::1', '2606:4700:4700::1111'):
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s6:
                    s6.connect((probe_ip, 80))
                    ip6 = s6.getsockname()[0].split('%')[0]
                    if _is_global_ipv6(ip6):
                        ep = format_endpoint(ip6, port6)
                        if ep not in eps:
                            eps.append(ep)
            except OSError:
                pass
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6):
                ip = info[4][0].split('%')[0]
                if _is_global_ipv6(ip):
                    ep = format_endpoint(ip, port6)
                    if ep not in eps:
                        eps.append(ep)
        except OSError:
            pass
    return eps


class ReliableChannel:
    """Sliding-window reliable ordered transport over encrypted UDP datagrams."""

    def __init__(
        self,
        key: bytes,
        sid_bytes: bytes,
        send_raw: Callable[[bytes], None],
        on_deliver: Callable[[int, bytes], None],
        window_size: int = WINDOW_SIZE,
    ) -> None:
        self.key = key
        self.sid_bytes = sid_bytes
        self._send_raw = send_raw
        self._on_deliver = on_deliver
        self.window_size = window_size

        self._cond = threading.Condition(threading.Lock())
        self._closed = False
        self._next_seq = 0
        self._send_base = 0
        # seq -> [packet, sent_at, rto, retries]
        self._inflight: Dict[int, List[Any]] = {}
        self._rtt_s = 0.08
        self._rto_s = MIN_RTO_S

        # Receiver state
        self._recv_next = 0
        self._recv_buf: Dict[int, Tuple[int, bytes]] = {}
        self._unacked_count = 0
        self._last_ack_at = time.monotonic()
        self._need_ack = False

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def send(self, kind: int, body: bytes, timeout: float = 15.0) -> int:
        deadline = time.monotonic() + timeout
        with self._cond:
            while not self._closed and (self._next_seq - self._send_base) >= self.window_size:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError('P2P 发送窗口已满，对方响应超时')
                self._cond.wait(timeout=min(rem, 0.2))
            if self._closed:
                raise ConnectionError('P2P 连接已关闭')
            seq = self._next_seq
            self._next_seq += 1
            packet = pack_enc_data(self.key, self.sid_bytes, seq, kind, body)
            now = time.monotonic()
            self._inflight[seq] = [packet, now, self._rto_s, 0]
        self._send_raw(packet)
        return seq

    def on_data_packet(self, packet: bytes) -> bool:
        parsed = unpack_enc_data(self.key, packet)
        if parsed is None or parsed[0] != self.sid_bytes:
            return False
        _, seq, kind, body = parsed
        deliver_list: List[Tuple[int, bytes]] = []
        ack_packet: Optional[bytes] = None
        with self._cond:
            if self._closed:
                return False
            if seq >= self._recv_next:
                if seq not in self._recv_buf and (seq - self._recv_next) < self.window_size * 2:
                    self._recv_buf[seq] = (kind, body)
                while self._recv_next in self._recv_buf:
                    deliver_list.append(self._recv_buf.pop(self._recv_next))
                    self._recv_next += 1
                gap = seq > self._recv_next
            else:
                gap = False
            self._unacked_count += 1
            self._need_ack = True
            if gap or self._unacked_count >= DELAYED_ACK_COUNT:
                ack_packet = self._build_ack_locked()
        if ack_packet is not None:
            self._send_raw(ack_packet)
        for d_kind, d_body in deliver_list:
            self._on_deliver(d_kind, d_body)
        return True

    def on_ack_packet(self, packet: bytes) -> bool:
        parsed = unpack_enc_ack(self.key, packet)
        if parsed is None or parsed[0] != self.sid_bytes:
            return False
        _, ack_seq, sack_mask = parsed
        now = time.monotonic()
        with self._cond:
            # Cumulative ACK for all seq < ack_seq
            for s in list(self._inflight.keys()):
                if s < ack_seq:
                    entry = self._inflight.pop(s)
                    if entry[3] == 0:
                        sample = max(0.005, now - entry[1])
                        self._rtt_s = 0.8 * self._rtt_s + 0.2 * sample
                        self._rto_s = max(MIN_RTO_S, min(MAX_RTO_S, self._rtt_s * 2.0))
                else:
                    bit = s - ack_seq
                    if 0 <= bit < 64 and (sack_mask & (1 << bit)):
                        entry = self._inflight.pop(s)
                        if entry[3] == 0:
                            sample = max(0.005, now - entry[1])
                            self._rtt_s = 0.8 * self._rtt_s + 0.2 * sample
                            self._rto_s = max(MIN_RTO_S, min(MAX_RTO_S, self._rtt_s * 2.0))
            if ack_seq > self._send_base:
                self._send_base = ack_seq
            self._cond.notify_all()
        return True

    def _build_ack_locked(self) -> bytes:
        base = self._recv_next
        mask = 0
        for s in self._recv_buf:
            bit = s - base
            if 0 <= bit < 64:
                mask |= (1 << bit)
        self._unacked_count = 0
        self._need_ack = False
        self._last_ack_at = time.monotonic()
        return pack_enc_ack(self.key, self.sid_bytes, base, mask)

    def tick(self) -> None:
        now = time.monotonic()
        to_send: List[bytes] = []
        with self._cond:
            if self._closed:
                return
            if self._need_ack and (now - self._last_ack_at) * 1000.0 >= DELAYED_ACK_MS:
                to_send.append(self._build_ack_locked())
            for seq, entry in self._inflight.items():
                packet, sent_at, rto, retries = entry
                if now - sent_at >= rto:
                    entry[1] = now
                    entry[2] = min(MAX_RTO_S, rto * 1.5)
                    entry[3] = retries + 1
                    to_send.append(packet)
        for pkt in to_send:
            self._send_raw(pkt)

    def wait_drained(self, timeout: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout
        with self._cond:
            while self._inflight and not self._closed:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._cond.wait(timeout=min(rem, 0.1))
            return not self._inflight

    def inflight_count(self) -> int:
        with self._cond:
            return len(self._inflight)


class UdpP2PNode:
    """Manages bound IPv4 (+ optional IPv6) UDP sockets for STUN, punching, and sessions."""

    def __init__(
        self,
        on_punch: Callable[[int, Dict[str, Any], Tuple[str, int], bool], None],
        on_session_packet: Callable[[bytes, bytes, Tuple[str, int], bool], None],
    ) -> None:
        self._on_punch = on_punch
        self._on_session_packet = on_session_packet
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._stun_waiters: Dict[bytes, Callable[[Optional[Tuple[str, int]]], None]] = {}

        self.sock4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock4.bind(('0.0.0.0', 0))
        self.sock4.settimeout(0.25)
        self.port4: int = self.sock4.getsockname()[1]

        self.sock6: Optional[socket.socket] = None
        self.port6: int = 0
        try:
            s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s6.bind(('::', 0))
            s6.settimeout(0.25)
            self.sock6 = s6
            self.port6 = s6.getsockname()[1]
        except OSError:
            self.sock6 = None
            self.port6 = 0

        self._threads: List[threading.Thread] = []
        self._start_threads()

    def _start_threads(self) -> None:
        t4 = threading.Thread(target=self._recv_loop, args=(self.sock4, False), name='landrop-wan-udp4', daemon=True)
        t4.start()
        self._threads.append(t4)
        if self.sock6 is not None:
            t6 = threading.Thread(target=self._recv_loop, args=(self.sock6, True), name='landrop-wan-udp6', daemon=True)
            t6.start()
            self._threads.append(t6)

    def stop(self) -> None:
        self._stop.set()
        for s in (self.sock4, self.sock6):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    def send_to(self, packet: bytes, addr: Tuple[str, int], is_v6: Optional[bool] = None) -> None:
        if is_v6 is None:
            is_v6 = ':' in addr[0]
        sock = self.sock6 if is_v6 else self.sock4
        if sock is None:
            return
        try:
            sock.sendto(packet, addr)
        except OSError:
            pass

    def _recv_loop(self, sock: socket.socket, is_v6: bool) -> None:
        while not self._stop.is_set():
            try:
                packet, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            host_port = (addr[0], addr[1])
            # Check STUN responses first (type 0x0101, magic cookie at bytes 4..8)
            if len(packet) >= 20 and packet[0] == 0x01 and packet[1] == 0x01:
                tx_id = packet[8:20]
                with self._lock:
                    waiter = self._stun_waiters.pop(tx_id, None)
                if waiter is not None:
                    waiter(parse_stun_response(packet, tx_id))
                    continue
            if len(packet) < 3 or packet[:2] != MAGIC:
                continue
            mtype = packet[2]
            if mtype in (TYPE_PUNCH_SYN, TYPE_PUNCH_ACK):
                parsed = unpack_punch(packet)
                if parsed is not None:
                    try:
                        self._on_punch(parsed[0], parsed[1], host_port, is_v6)
                    except Exception:
                        pass
            elif mtype in (TYPE_ENC_DATA, TYPE_ENC_ACK, TYPE_PING, TYPE_PONG) and len(packet) >= 11:
                sid_bytes = packet[3:11]
                try:
                    self._on_session_packet(sid_bytes, packet, host_port, is_v6)
                except Exception:
                    pass

    def probe_stun(self, servers: Tuple[Tuple[str, int], ...] = STUN_SERVERS, timeout: float = 2.0) -> Dict[str, Any]:
        proxy_tun = False
        mapped4: List[Tuple[str, int]] = []
        mapped6: List[Tuple[str, int]] = []
        responded4: set[Tuple[str, int]] = set()
        responded6: set[Tuple[str, int]] = set()
        done_txs: set[bytes] = set()
        tx_ids: List[bytes] = []
        workers_done = 0
        total_workers = len(servers)
        v4_done_at: Optional[float] = None
        cond = threading.Condition()
        deadline = time.monotonic() + timeout

        def _make_cb(tx: bytes, srv: Tuple[str, int], is_v6: bool) -> Callable[[Optional[Tuple[str, int]]], None]:
            def _cb(res: Optional[Tuple[str, int]]) -> None:
                nonlocal v4_done_at
                with cond:
                    done_txs.add(tx)
                    if res is not None:
                        if is_v6:
                            if _is_global_ipv6(res[0]):
                                responded6.add(srv)
                                mapped6.append(res)
                        else:
                            responded4.add(srv)
                            mapped4.append(res)
                            if len(responded4) >= 2 and v4_done_at is None:
                                v4_done_at = time.monotonic()
                    cond.notify_all()
            return _cb

        def _send_probe(srv: Tuple[str, int], target: Tuple[str, int], is_v6: bool) -> None:
            sock = self.sock6 if is_v6 else self.sock4
            if sock is None or self._stop.is_set():
                return
            tx_id = os.urandom(12)
            req = build_stun_request(tx_id)
            with cond:
                tx_ids.append(tx_id)
            with self._lock:
                self._stun_waiters[tx_id] = _make_cb(tx_id, srv, is_v6)
            try:
                sock.sendto(req, target)
            except OSError:
                with self._lock:
                    self._stun_waiters.pop(tx_id, None)
                with cond:
                    done_txs.add(tx_id)
                    cond.notify_all()

        def _probe_worker(srv: Tuple[str, int]) -> None:
            nonlocal proxy_tun, workers_done
            host, port = srv
            try:
                if not self._stop.is_set():
                    try:
                        infos4 = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
                    except OSError:
                        infos4 = []
                    if infos4:
                        target4 = infos4[0][4][:2]
                        try:
                            if ipaddress.IPv4Address(target4[0]) in _FAKE_IP_NET:
                                with cond:
                                    proxy_tun = True
                        except ValueError:
                            pass
                        _send_probe(srv, target4, False)

                if self.sock6 is not None and not self._stop.is_set():
                    try:
                        infos6 = socket.getaddrinfo(host, port, socket.AF_INET6, socket.SOCK_DGRAM)
                    except OSError:
                        infos6 = []
                    if infos6:
                        ip6 = infos6[0][4][0].split('%')[0]
                        if _is_fake_ip_v6(ip6):
                            with cond:
                                proxy_tun = True
                        elif _is_global_ipv6(ip6):
                            _send_probe(srv, (ip6, port), True)
            finally:
                with cond:
                    workers_done += 1
                    cond.notify_all()

        for srv in servers:
            threading.Thread(target=_probe_worker, args=(srv,), name='landrop-stun', daemon=True).start()

        if total_workers > 0:
            with cond:
                while not self._stop.is_set():
                    now = time.monotonic()
                    rem = deadline - now
                    if rem <= 0:
                        break
                    all_done = workers_done >= total_workers and len(done_txs) >= len(tx_ids)
                    v4_ready = len(responded4) >= 2
                    v6_settled = len(responded6) >= 1 or (v4_done_at is not None and now >= v4_done_at + 0.4)
                    if all_done or (v4_ready and v6_settled):
                        break
                    wait_for = min(rem, 0.2)
                    if v4_ready and v4_done_at is not None:
                        wait_for = min(wait_for, max(0.02, (v4_done_at + 0.4) - now))
                    cond.wait(timeout=wait_for)

        with self._lock:
            for tx_id in tx_ids:
                self._stun_waiters.pop(tx_id, None)

        public_v4: List[str] = []
        for ip, p in mapped4:
            ep = format_endpoint(ip, p)
            if ep not in public_v4:
                public_v4.append(ep)
        public_v6: List[str] = []
        for ip, p in mapped6:
            ep = format_endpoint(ip, p)
            if ep not in public_v6:
                public_v6.append(ep)
        public_endpoints: List[str] = list(public_v4)
        for ep in public_v6:
            if ep not in public_endpoints:
                public_endpoints.append(ep)

        local_eps = gather_local_endpoints(self.port4, self.port6)
        has_ipv6 = bool(public_v6) or any(ep.startswith('[') for ep in local_eps)
        endpoints: List[str] = list(public_endpoints)
        for ep in local_eps:
            if ep not in endpoints:
                endpoints.append(ep)

        if len(mapped4) >= 2:
            nat_type = 'cone' if len(set(mapped4)) == 1 else 'symmetric'
        elif has_ipv6:
            nat_type = 'ipv6'
        else:
            nat_type = 'unknown'

        return {
            'nat_type': nat_type,
            'stun_ok': len(mapped4) > 0,
            'ipv6_ok': has_ipv6,
            'ipv6_stun_ok': bool(public_v6),
            'proxy_tun': proxy_tun,
            'public_endpoints': public_endpoints,
            'endpoints': endpoints,
            'port4': self.port4,
            'port6': self.port6,
        }
