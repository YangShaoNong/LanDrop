"""Storage contract tests. Only temporary directories and in-memory input."""
from __future__ import annotations

import hashlib
import os
import stat
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import storage  # noqa: E402


class TestStorage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def test_portable_names(self):
        for original, expected in [('CON.txt', '_CON.txt'), ('NUL .jpg', '_NUL .jpg'),
                                   ('lpt²', '_lpt²'), ('COM1.log', '_COM1.log'),
                                   ('conout$', '_conout$'), ('notes. ', 'notes'),
                                   ('文档:2026?.pdf', '文档_2026_.pdf'), ('.env', '.env')]:
            self.assertEqual(storage.sanitize_filename(original), expected)
        self.assertEqual(storage.sanitize_rel_path(r'C:\files\.github\AUX.txt'),
                         Path('C_', 'files', '.github', '_AUX.txt'))
        self.assertEqual(storage.sanitize_rel_path('..'), Path('unnamed_file'))

    def test_long_names_and_duplicates(self):
        name = storage.sanitize_rel_path('相片' * 70 + '.jpg')
        self.assertLessEqual(len(name.name.encode()), 240)
        self.assertEqual(name.suffix, '.jpg')
        a, *_ = storage.receive(BytesIO(b'a'), self.root, name, 1)
        b, *_ = storage.receive(BytesIO(b'b'), self.root, name, 1)
        self.assertEqual(a.read_bytes(), b'a')
        self.assertEqual(b.read_bytes(), b'b')
        self.assertTrue(b.name.endswith(' (1).jpg'))

    def test_binary_streaming_and_empty_files(self):
        data = b'\r\n\x1a\0' * storage.CHUNK_SIZE
        for payload in (data, b''):
            sha = hashlib.sha256(payload).hexdigest()
            dest, total, digest = storage.receive(BytesIO(payload), self.root, Path('a/b.dat'), None, sha.upper())
            self.assertEqual((total, digest), (len(payload), sha))
            self.assertEqual(dest.read_bytes(), payload)
            if os.name == 'posix':
                self.assertFalse(stat.S_IMODE(dest.stat().st_mode) & 0o077)

    def test_concurrent_no_clobber(self):
        existing = self.root / 'file.txt'
        existing.write_bytes(b'original')
        def send(i):
            data = bytes([i]) * 128
            dest, *_ = storage.receive(BytesIO(data), self.root, Path('file.txt'), len(data))
            self.assertEqual(dest.read_bytes(), data)
            return dest
        with ThreadPoolExecutor(max_workers=6) as pool:
            files = set(pool.map(send, range(20)))
        self.assertEqual(existing.read_bytes(), b'original')
        self.assertEqual(len(files), 20)
        self.assertEqual(set(self.root.iterdir()), files | {existing})

    def test_failure_cleanup(self):
        for length, digest in ((-1, ''), (10, ''), (4, '0' * 64), (4, 'invalid')):
            with self.assertRaises(ValueError):
                storage.receive(BytesIO(b'data'), self.root, Path('file'), length, digest)
            self.assertEqual(list(self.root.iterdir()), [])
        for operation in ('os.fsync', '_publish'):
            with patch('app.storage.' + operation, side_effect=OSError('disk unavailable')):
                with self.assertRaises(OSError):
                    storage.receive(BytesIO(b'data'), self.root, Path('file'), 4)
            self.assertEqual(list(self.root.iterdir()), [])

    def test_existing_temp_is_preserved(self):
        previous = self.root / '.landrop-existing.part'
        previous.write_bytes(b'partial')
        with patch('app.storage.secrets.token_hex', return_value='existing'):
            with self.assertRaises(FileExistsError):
                storage.receive(BytesIO(b'new'), self.root, Path('file'), 3)
        self.assertEqual(previous.read_bytes(), b'partial')

    def test_only_relative_normalized_paths(self):
        for path in (Path(), self.root / 'file', Path('..', 'file'), Path('NUL.txt')):
            with self.assertRaises(ValueError):
                storage.receive(BytesIO(), self.root, path, 0)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_existing_folder_link_is_not_followed(self):
        folder = self.root / 'folder'
        folder.mkdir()
        link = self.root / 'alias'
        try:
            link.symlink_to(folder, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f'Directory symlinks unavailable: {exc}')
        with self.assertRaises(ValueError):
            storage.receive(BytesIO(), self.root, Path('alias/file'), 0)
        self.assertEqual(list(folder.iterdir()), [])
        (folder / 'file').write_bytes(b'original')
        (self.root / 'alias.txt').symlink_to(folder / 'file')
        for name in ('alias/file', 'alias.txt'):
            with self.assertRaises((ValueError, OSError)):
                with storage.open_regular(self.root, name, shared=False):
                    self.fail('link opened')

    def test_read_preserves_existing_names(self):
        name = '文' * 82 + '.txt'
        path = self.root / name
        path.write_bytes(b'content')
        with storage.open_regular(self.root, name, shared=True) as stream:
            self.assertEqual(stream.read(), b'content')
            self.assertEqual(Path(stream.name), path)
        self.assertTrue(stream.closed)

    def test_hidden_files_are_local_only(self):
        for name in ('folder/.env', '.github/actions.yml'):
            dest = self.root / name
            dest.parent.mkdir()
            dest.write_bytes(b'local')
            with storage.open_regular(self.root, name, shared=False) as stream:
                self.assertEqual(stream.read(), b'local')
            with self.assertRaises(ValueError):
                with storage.open_regular(self.root, name, shared=True):
                    self.fail('hidden file shared')

    def test_read_requires_completed_regular_file(self):
        (self.root / '.landrop-test.part').touch()
        (self.root / 'folder').mkdir()
        for name in ('.landrop-test.part', 'folder', 'missing/file', '../file', '', '/file'):
            for shared in (False, True):
                with self.assertRaises((ValueError, OSError)):
                    with storage.open_regular(self.root, name, shared=shared):
                        self.fail('unexpected file opened')
        self.assertFalse((self.root / 'missing').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
