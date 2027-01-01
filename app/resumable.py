"""Resumable, chunk-verified upload session manager for LanDrop 2.3.0."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO, Callable, Dict, Tuple

from .storage import (
    CHUNK_SIZE,
    CONFLICT_POLICIES,
    DEFAULT_RESUMABLE_CHUNK,
    InsufficientSpaceError,
    PARTIAL_DIR_NAME,
    check_disk_space,
    inside,
    open_regular,
    publish_from_path,
    sanitize_rel_path,
    target_exists,
)

HEX64 = re.compile(r'^[a-fA-F0-9]{64}$')
HEX32 = re.compile(r'^[a-fA-F0-9]{32}$')
MIN_CHUNK_SIZE = 64 * 1024
MAX_CHUNK_SIZE = 8 * 1024 * 1024
MAX_SESSIONS = 64
SESSION_TTL = 24 * 3600


class ResumableError(ValueError):
    def __init__(self, message: str, status: int = 400, code: str = 'bad_request') -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class ResumableStore:
    """Manages partial chunked uploads under <download_dir>/.landrop-partial."""

    def __init__(self, root_getter: Callable[[], Path]) -> None:
        self._root_getter = root_getter
        self._lock = threading.Lock()
        self._session_locks: Dict[str, threading.Lock] = {}

    def _root(self) -> Path:
        root = self._root_getter().resolve()
        if not root.is_dir():
            raise OSError('接收目录不可用，请在设置中重新选择')
        return root

    def _partial_dir(self, root: Path) -> Path:
        directory = root / PARTIAL_DIR_NAME
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == 'posix':
            try:
                directory.chmod(0o700)
            except OSError:
                pass
        return directory

    def _session_lock(self, upload_id: str) -> threading.Lock:
        with self._lock:
            lock = self._session_locks.get(upload_id)
            if lock is None:
                lock = threading.Lock()
                self._session_locks[upload_id] = lock
            return lock

    def _paths(self, root: Path, upload_id: str) -> Tuple[Path, Path]:
        base = self._partial_dir(root)
        return base / f'{upload_id}.part', base / f'{upload_id}.meta.json'

    def _read_meta(self, meta_path: Path) -> Dict[str, Any] | None:
        try:
            raw = meta_path.read_bytes()
            if len(raw) > 256 * 1024:
                return None
            data = json.loads(raw.decode('utf-8'))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def _write_meta(self, meta_path: Path, data: Dict[str, Any], *, sync: bool = False) -> None:
        tmp = meta_path.with_suffix('.tmp')
        payload = json.dumps(data, ensure_ascii=False).encode('utf-8')
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
            if sync:
                os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, meta_path)

    def _remove_files(self, part_path: Path, meta_path: Path) -> None:
        for path in (part_path, meta_path, meta_path.with_suffix('.tmp')):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    def cleanup_expired(self, root: Path | None = None) -> None:
        try:
            base = (root or self._root()) / PARTIAL_DIR_NAME
            if not base.is_dir():
                return
        except OSError:
            return
        now = time.time()
        metas = []
        for meta_path in base.glob('*.meta.json'):
            meta = self._read_meta(meta_path)
            uid = meta_path.name[:-len('.meta.json')]
            part_path = base / f'{uid}.part'
            if not meta or now - float(meta.get('updated_at', 0)) > SESSION_TTL:
                self._remove_files(part_path, meta_path)
            else:
                metas.append((float(meta.get('updated_at', 0)), part_path, meta_path))
        if len(metas) > MAX_SESSIONS:
            metas.sort(key=lambda item: item[0])
            for _, part_path, meta_path in metas[:-MAX_SESSIONS]:
                self._remove_files(part_path, meta_path)

    @staticmethod
    def _received_bytes(meta: Dict[str, Any]) -> int:
        size = int(meta['size'])
        chunk_size = int(meta['chunk_size'])
        total_chunks = int(meta['total_chunks'])
        total = 0
        for idx in meta.get('received_chunks', []):
            if 0 <= idx < total_chunks:
                if idx == total_chunks - 1:
                    rem = size - idx * chunk_size
                    total += max(0, min(chunk_size, rem))
                else:
                    total += chunk_size
        return min(total, size)

    def init_session(
        self,
        sender_id: str,
        sender_name: str,
        rel_path_raw: str,
        size: int,
        sha256: str,
        chunk_size: int = DEFAULT_RESUMABLE_CHUNK,
        conflict: str = 'rename',
    ) -> Dict[str, Any]:
        if not isinstance(size, int) or size < 0:
            raise ResumableError('文件大小无效', 400)
        if not isinstance(sha256, str) or not HEX64.fullmatch(sha256):
            raise ResumableError('SHA-256 格式无效', 400)
        if conflict not in CONFLICT_POLICIES:
            raise ResumableError('无效的冲突处理策略', 400)
        if not isinstance(chunk_size, int) or not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
            chunk_size = DEFAULT_RESUMABLE_CHUNK

        rel = sanitize_rel_path(rel_path_raw or 'file.bin')
        root = self._root()
        inside(root, rel)  # Validate early against links/traversal
        self.cleanup_expired(root)

        if conflict == 'skip' and target_exists(root, rel):
            return {
                'ok': True,
                'upload_id': '',
                'chunk_size': chunk_size,
                'total_chunks': math.ceil(size / chunk_size) if size > 0 else 0,
                'received_chunks': [],
                'received_bytes': size,
                'skipped': True,
                'rel_path': rel.as_posix(),
                'filename': rel.name,
            }

        sha_lower = sha256.lower()
        if conflict == 'overwrite' and target_exists(root, rel):
            try:
                with open_regular(root, rel.as_posix(), shared=False) as existing_fp:
                    if os.fstat(existing_fp.fileno()).st_size == size:
                        h = hashlib.sha256()
                        while True:
                            buf = existing_fp.read(CHUNK_SIZE)
                            if not buf:
                                break
                            h.update(buf)
                        if h.hexdigest() == sha_lower:
                            return {
                                'ok': True,
                                'upload_id': '',
                                'chunk_size': chunk_size,
                                'total_chunks': math.ceil(size / chunk_size) if size > 0 else 0,
                                'received_chunks': [],
                                'received_bytes': size,
                                'skipped': True,
                                'identical': True,
                                'rel_path': rel.as_posix(),
                                'filename': rel.name,
                            }
            except (ValueError, OSError):
                pass
        key_src = f'{sender_id}:{rel.as_posix()}:{size}:{sha_lower}'.encode('utf-8')
        upload_id = hashlib.sha256(key_src).hexdigest()[:32]
        total_chunks = math.ceil(size / chunk_size) if size > 0 else 0

        with self._session_lock(upload_id):
            part_path, meta_path = self._paths(root, upload_id)
            existing = self._read_meta(meta_path)
            if (existing and part_path.is_file()
                    and existing.get('sender_id') == sender_id
                    and existing.get('size') == size
                    and existing.get('sha256') == sha_lower
                    and existing.get('rel_path') == rel.as_posix()):
                # Reuse existing chunk_size so offsets remain consistent
                chunk_size = int(existing['chunk_size'])
                total_chunks = int(existing['total_chunks'])
                existing['conflict'] = conflict
                existing['sender_name'] = sender_name
                existing['updated_at'] = time.time()
                already = self._received_bytes(existing)
                try:
                    check_disk_space(root, max(0, size - already))
                except InsufficientSpaceError as exc:
                    raise ResumableError(str(exc), 507, 'no_space') from exc
                self._write_meta(meta_path, existing)
                return {
                    'ok': True,
                    'upload_id': upload_id,
                    'chunk_size': chunk_size,
                    'total_chunks': total_chunks,
                    'received_chunks': sorted(existing.get('received_chunks', [])),
                    'received_bytes': already,
                    'skipped': False,
                }

            # New session: check space before allocating
            try:
                check_disk_space(root, size)
            except InsufficientSpaceError as exc:
                raise ResumableError(str(exc), 507, 'no_space') from exc

            self._remove_files(part_path, meta_path)
            fd = os.open(part_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_BINARY', 0), 0o600)
            os.close(fd)
            meta = {
                'upload_id': upload_id,
                'sender_id': sender_id,
                'sender_name': sender_name,
                'rel_path': rel.as_posix(),
                'size': size,
                'sha256': sha_lower,
                'chunk_size': chunk_size,
                'total_chunks': total_chunks,
                'conflict': conflict,
                'received_chunks': [],
                'created_at': time.time(),
                'updated_at': time.time(),
            }
            self._write_meta(meta_path, meta)
            return {
                'ok': True,
                'upload_id': upload_id,
                'chunk_size': chunk_size,
                'total_chunks': total_chunks,
                'received_chunks': [],
                'received_bytes': 0,
                'skipped': False,
            }

    def write_chunk(
        self,
        sender_id: str,
        upload_id: str,
        chunk_index: int,
        stream: BinaryIO,
        length: int,
        expected_sha256: str,
    ) -> Dict[str, Any]:
        if not HEX32.fullmatch(upload_id):
            raise ResumableError('无效的上传会话 ID', 400)
        if not HEX64.fullmatch(expected_sha256):
            raise ResumableError('缺少分块 SHA-256 校验值', 400)

        root = self._root()
        # Validate session metadata briefly under lock, then stream & hash OUTSIDE the lock
        # so concurrent chunk uploads saturate the network in parallel.
        with self._session_lock(upload_id):
            part_path, meta_path = self._paths(root, upload_id)
            meta = self._read_meta(meta_path)
            if not meta or not part_path.is_file():
                raise ResumableError('上传会话不存在或已过期', 404, 'not_found')
            if meta.get('sender_id') != sender_id:
                raise ResumableError('无权访问此上传会话', 403, 'forbidden')

            total_chunks = int(meta['total_chunks'])
            chunk_size = int(meta['chunk_size'])
            size = int(meta['size'])
            if not (0 <= chunk_index < total_chunks):
                raise ResumableError('分块索引超出范围', 400)

            expected_len = min(chunk_size, size - chunk_index * chunk_size)
            if length != expected_len:
                raise ResumableError(f'分块长度不匹配（期望 {expected_len}，收到 {length}）', 400)

        # Buffer single chunk in memory (<= 8 MiB) to verify SHA-256 BEFORE touching disk
        buf = bytearray()
        digest = hashlib.sha256()
        remaining = length
        while remaining > 0:
            piece = stream.read(min(CHUNK_SIZE, remaining))
            if not piece:
                raise ResumableError('分块数据读取中断', 400, 'short_read')
            buf.extend(piece)
            digest.update(piece)
            remaining -= len(piece)

        if digest.hexdigest() != expected_sha256.lower():
            raise ResumableError('分块 SHA-256 校验失败，请重试该分块', 400, 'chunk_mismatch')

        offset = chunk_index * chunk_size
        with self._session_lock(upload_id):
            part_path, meta_path = self._paths(root, upload_id)
            meta = self._read_meta(meta_path)
            if not meta or not part_path.is_file():
                raise ResumableError('上传会话不存在或已过期', 404, 'not_found')
            if meta.get('sender_id') != sender_id:
                raise ResumableError('无权访问此上传会话', 403, 'forbidden')

            with open(part_path, 'r+b') as fh:
                fh.seek(offset)
                fh.write(buf)

            received = set(meta.get('received_chunks', []))
            received.add(chunk_index)
            meta['received_chunks'] = sorted(received)
            meta['updated_at'] = time.time()
            self._write_meta(meta_path, meta, sync=False)

            return {
                'ok': True,
                'chunk_index': chunk_index,
                'received_count': len(received),
                'received_bytes': self._received_bytes(meta),
            }

    def complete_session(self, sender_id: str, upload_id: str) -> Tuple[Path, int, str, bool, str, float]:
        """Verify whole file SHA-256 and publish. Returns (dest, size, digest, skipped, sender_name, elapsed)."""
        if not HEX32.fullmatch(upload_id):
            raise ResumableError('无效的上传会话 ID', 400)
        root = self._root()
        with self._session_lock(upload_id):
            part_path, meta_path = self._paths(root, upload_id)
            meta = self._read_meta(meta_path)
            if not meta or not part_path.is_file():
                raise ResumableError('上传会话不存在或已过期', 404, 'not_found')
            if meta.get('sender_id') != sender_id:
                raise ResumableError('无权完成此上传会话', 403, 'forbidden')

            total_chunks = int(meta['total_chunks'])
            received = set(meta.get('received_chunks', []))
            if len(received) != total_chunks:
                raise ResumableError(f'仍有分块未完成（已收 {len(received)}/{total_chunks}）', 400, 'incomplete')

            expected_size = int(meta['size'])
            actual_size = part_path.stat().st_size
            if actual_size != expected_size:
                raise ResumableError('临时文件大小异常', 400, 'size_mismatch')

            digest = hashlib.sha256()
            with open(part_path, 'rb') as fh:
                while True:
                    chunk = fh.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    digest.update(chunk)
            actual_sha = digest.hexdigest()
            if actual_sha != meta['sha256']:
                self._remove_files(part_path, meta_path)
                raise ResumableError('整文件 SHA-256 校验失败，已清理损坏的临时文件', 400, 'digest_mismatch')

            rel = sanitize_rel_path(meta['rel_path'])
            conflict = str(meta.get('conflict') or 'rename')
            dest, skipped = publish_from_path(part_path, root, rel, conflict=conflict)
            elapsed = max(time.time() - float(meta.get('created_at', time.time())), 0.001)
            sender_name = str(meta.get('sender_name') or sender_id)
            self._remove_files(part_path, meta_path)
            return dest, expected_size, actual_sha, skipped, sender_name, elapsed

    def cancel_session(self, sender_id: str, upload_id: str) -> bool:
        if not HEX32.fullmatch(upload_id):
            raise ResumableError('无效的上传会话 ID', 400)
        root = self._root()
        with self._session_lock(upload_id):
            part_path, meta_path = self._paths(root, upload_id)
            meta = self._read_meta(meta_path)
            if meta and meta.get('sender_id') != sender_id:
                raise ResumableError('无权取消此上传会话', 403, 'forbidden')
            self._remove_files(part_path, meta_path)
            return True
