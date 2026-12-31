"""Validated, no-clobber publication of completed transfers."""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import stat
import sys
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import BinaryIO

CHUNK_SIZE = 256 * 1024
DEFAULT_RESUMABLE_CHUNK = 2 * 1024 * 1024
DISK_RESERVE_BYTES = 16 * 1024 * 1024
CONFLICT_POLICIES = ('rename', 'overwrite', 'skip')
PARTIAL_DIR_NAME = '.landrop-partial'
RESERVED = re.compile(r'^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³]) *(?:\.|$)', re.I)


class InsufficientSpaceError(OSError):
    """Raised when the destination volume lacks space for an incoming file."""


def check_disk_space(root: Path, needed_bytes: int, reserve_bytes: int = DISK_RESERVE_BYTES) -> None:
    if needed_bytes <= 0:
        return
    try:
        free = shutil.disk_usage(root).free
    except OSError:
        return
    required = needed_bytes + reserve_bytes
    if free < required:
        raise InsufficientSpaceError(
            f'接收端磁盘空间不足（需要约 {required // (1024 * 1024)} MB，剩余 {free // (1024 * 1024)} MB）'
        )


def sanitize_filename(name: str) -> str:
    leaf = name.replace('\\', '/').split('/')[-1]
    leaf = re.sub(r'[\x00-\x1f<>:"/\\|?*]+', '_', leaf).rstrip(' .')
    if RESERVED.match(leaf):
        leaf = '_' + leaf
    # Leave space for the collision suffix, including on UTF-8 filesystems.
    raw = leaf.encode('utf-8')
    if len(raw) > 240:
        suffix = Path(leaf).suffix
        if len(suffix.encode('utf-8')) > 48:
            suffix = ''
        tail = '~' + hashlib.sha256(raw).hexdigest()[:12] + suffix
        leaf = raw[:240 - len(tail.encode('utf-8'))].decode('utf-8', 'ignore') + tail
    return leaf or 'unnamed_file'


def sanitize_rel_path(raw: str) -> Path:
    parts = [sanitize_filename(p) for p in raw.replace('\\', '/').split('/') if p not in ('', '.', '..')]
    return Path(*parts) if parts else Path('unnamed_file')


def _check_info(info: os.stat_result, shared: bool) -> None:
    if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError('路径不能包含链接或重解析点')
    if shared and (getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_HIDDEN
                   or getattr(info, 'st_flags', 0) & getattr(stat, 'UF_HIDDEN', 0)):
        raise ValueError('不能共享隐藏文件')


def inside(base: Path, relative: Path) -> Path:
    # Never resolve a peer-chosen link, even one pointing back into the root.
    if relative.anchor or not relative.parts or '..' in relative.parts:
        raise ValueError('路径超出指定目录')
    root = base.resolve()
    target = root
    for component in relative.parts:
        if component != sanitize_filename(component):
            raise ValueError('接收路径无效')
        target = target / component
        try:
            _check_info(target.lstat(), False)
        except FileNotFoundError:
            continue
    return target


def _lock_windows_path(path: Path, stack: ExitStack, *, directory=True, shared=False) -> None:
    """Hold each ancestor without FILE_SHARE_DELETE until publication finishes."""
    import ctypes as ct
    from ctypes import wintypes as wt

    kernel = ct.WinDLL('kernel32', use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ct.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
    create.restype = wt.HANDLE
    close = kernel.CloseHandle
    close.argtypes = [wt.HANDLE]
    # FILE_SHARE_READ | WRITE; OPEN_EXISTING; BACKUP_SEMANTICS | OPEN_REPARSE_POINT.
    handle = create(str(path), 0, 3, None, 3, 0x02200000, None)
    if handle == wt.HANDLE(-1).value:
        raise ct.WinError(ct.get_last_error())
    stack.callback(close, handle)
    info = path.lstat()
    _check_info(info, shared)
    if directory and not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError(str(path))


@contextmanager
def _parent(root: Path, relative: Path, *, create=False, shared=False):
    """Walk one directory at a time. Keep POSIX operations relative to an open fd."""
    if os.name == 'nt':
        with ExitStack() as stack:
            parent = root
            _lock_windows_path(parent, stack)
            for part in relative.parts:
                parent /= part
                if create:
                    parent.mkdir(exist_ok=True)
                _lock_windows_path(parent, stack, shared=shared)
            yield None
        return

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        for part in relative.parts:
            if create:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            _check_info(os.fstat(fd), shared)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def open_regular(base: Path, rel: str, *, shared: bool):
    """Read an existing file by its exact name; never sanitize or create a path here."""
    if not isinstance(rel, str) or '\x00' in rel:
        raise ValueError('文件路径无效')
    parts = rel.replace('\\', '/').split('/')
    for part in parts:
        if part in ('', '.', '..') or part.casefold() == PARTIAL_DIR_NAME or (shared and part.startswith('.')):
            raise ValueError('文件路径无效')
        if os.name == 'nt' and (':' in part or part.endswith((' ', '.')) or RESERVED.match(part)):
            raise ValueError('Windows 文件路径无效')
    name = parts[-1].casefold()
    if name.startswith('.landrop-') and name.endswith('.part'):
        raise ValueError('文件正在传输中')
    relative = Path(*parts)
    root = base.resolve(strict=True)
    target = root / relative
    with _parent(root, relative.parent, shared=shared) as fd, ExitStack() as stack:
        if fd is None:
            _lock_windows_path(target, stack, directory=False, shared=shared)
        leaf = target if fd is None else relative.name
        before = os.lstat(leaf, dir_fd=fd)
        _check_info(before, shared)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('仅支持普通文件')

        def opener(_, flags):
            if fd is not None:
                flags |= os.O_NOFOLLOW | os.O_NONBLOCK
            return os.open(leaf, flags, dir_fd=fd)

        with open(target, 'rb', opener=opener) as stream:
            current = os.fstat(stream.fileno())
            _check_info(current, shared)
            if not stat.S_ISREG(current.st_mode) or not os.path.samestat(before, current):
                raise ValueError('文件已变化')
            yield stream


def _mac_publish(fd: int, source: str, destination: str) -> None:
    # RENAME_EXCL works on external volumes that do not support hard links.
    import ctypes as ct

    rename = ct.CDLL(None, use_errno=True).renameatx_np
    rename.argtypes = [ct.c_int, ct.c_char_p, ct.c_int, ct.c_char_p, ct.c_uint]
    if rename(fd, os.fsencode(source), fd, os.fsencode(destination), 0x4):
        error = ct.get_errno()
        raise OSError(error, os.strerror(error), destination)


def _publish(tmp: Path, target: Path, fd: int | None) -> Path:
    # Never use replace(): a peer or another app may create the name during I/O.
    for index in range(10000):
        name = target if not index else target.with_name(f'{target.stem} ({index}){target.suffix}')
        try:
            if os.name == 'nt':
                os.rename(tmp, name)  # Windows rename fails when the target exists.
            elif sys.platform == 'darwin':
                _mac_publish(fd, tmp.name, name.name)
            else:
                os.link(tmp.name, name.name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            return name
        except FileExistsError:
            continue
    raise FileExistsError('同名文件过多，请更换接收目录')


def target_exists(root: Path, rel: Path) -> bool:
    """Safely check whether a regular file already exists at root / rel."""
    root = root.resolve()
    dest = inside(root, rel)
    try:
        info = dest.lstat()
        _check_info(info, False)
        return stat.S_ISREG(info.st_mode)
    except FileNotFoundError:
        return False


def publish_from_path(src_file: Path, root: Path, rel: Path, conflict: str = 'rename') -> tuple[Path, bool]:
    """Atomically publish a validated temporary file into root / rel with conflict policy.

    Returns (final_path, skipped). Never overwrites symlinks or directories.
    """
    if conflict not in CONFLICT_POLICIES:
        raise ValueError('无效的冲突处理策略')
    root = root.resolve()
    if not root.is_dir():
        raise OSError('接收目录不可用，请在设置中重新选择')
    dest = inside(root, rel)
    src_info = src_file.lstat()
    _check_info(src_info, False)
    if not stat.S_ISREG(src_info.st_mode):
        raise ValueError('临时文件无效')

    with _parent(root, rel.parent, create=True) as fd:
        if conflict == 'skip':
            try:
                existing = os.lstat(dest if fd is None else dest.name, dir_fd=fd)
                _check_info(existing, False)
                if stat.S_ISREG(existing.st_mode):
                    return dest, True
            except FileNotFoundError:
                pass
        elif conflict == 'overwrite':
            try:
                existing = os.lstat(dest if fd is None else dest.name, dir_fd=fd)
                _check_info(existing, False)
                if not stat.S_ISREG(existing.st_mode):
                    raise ValueError('不能覆盖非普通文件')
            except FileNotFoundError:
                pass
            if fd is not None and not os.path.samestat(os.fstat(fd), dest.parent.stat(follow_symlinks=False)):
                raise ValueError('接收目录已变化')
            try:
                os.replace(src_file, dest)
            except OSError:
                # Cross-device fallback (should not happen when partial dir is under root)
                tmp = dest.with_name('.landrop-' + secrets.token_hex(16) + '.part')
                shutil.copyfile(src_file, tmp)
                os.replace(tmp, dest)
                src_file.unlink(missing_ok=True)
            return dest, False

        # Default: 'rename' (or 'skip' when target does not exist)
        # Move into the exact parent dir first so _publish can use dir_fd atomically.
        staged = dest.with_name('.landrop-' + secrets.token_hex(16) + '.part')
        try:
            os.rename(src_file, staged)
        except OSError:
            shutil.copyfile(src_file, staged)
            src_file.unlink(missing_ok=True)
        try:
            if fd is not None and not os.path.samestat(os.fstat(fd), dest.parent.stat(follow_symlinks=False)):
                raise ValueError('接收目录已变化')
            final = _publish(staged, dest, fd)
            return final, False
        finally:
            try:
                if staged.exists():
                    staged.unlink(missing_ok=True)
            except OSError:
                pass


def receive(stream: BinaryIO, root: Path, rel: Path, length: int | None, expected: str = '') -> tuple[Path, int, str]:
    if length is not None and length < 0:
        raise ValueError('文件大小无效')
    if expected and not re.fullmatch('[a-fA-F0-9]{64}', expected):
        raise ValueError('SHA-256 格式无效')
    root = root.resolve()
    if not root.is_dir():
        raise OSError('接收目录不可用，请在设置中重新选择')
    dest = inside(root, rel)
    digest = hashlib.sha256()
    total = 0
    with _parent(root, rel.parent, create=True) as fd:
        tmp = dest.with_name('.landrop-' + secrets.token_hex(16) + '.part')
        path = tmp if fd is None else tmp.name
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0)
        original = None
        out = open(path, 'wb', opener=lambda name, _: os.open(name, flags, 0o600, dir_fd=fd))
        try:
            with out:
                original = os.fstat(out.fileno())
                while length is None or total < length:
                    chunk = stream.read(CHUNK_SIZE if length is None else min(CHUNK_SIZE, length - total))
                    if not chunk:
                        break
                    out.write(chunk)
                    digest.update(chunk)
                    total += len(chunk)
                if length is not None and total != length:
                    raise ValueError('传输中断，文件不完整')
                actual = digest.hexdigest()
                if expected and actual != expected.lower():
                    raise ValueError('文件 SHA-256 校验失败')
                out.flush()
                os.fsync(out.fileno())
            if fd is not None and not os.path.samestat(os.fstat(fd), dest.parent.stat(follow_symlinks=False)):
                raise ValueError('接收目录已变化')
            if not os.path.samestat(original, os.lstat(path, dir_fd=fd)):
                raise ValueError('临时文件已变化')
            return _publish(tmp, dest, fd), total, actual
        finally:
            try:
                if original is None or os.path.samestat(original, os.lstat(path, dir_fd=fd)):
                    os.unlink(path, dir_fd=fd)
            except FileNotFoundError:
                pass
