#!/usr/bin/env python3
"""Build a portable Windows source kit and a matching SHA-256 sidecar."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
NAME = 'LanDrop-Windows-build'
REQUIRED = (
    'README.md', 'Windows端DSH打包指导.md', 'landrop.py',
    'app/__init__.py', 'app/config.py', 'app/discovery.py', 'app/server.py',
    'app/identity.py', 'app/storage.py', 'app/transport.py', 'app/relay.py',
    'app/resumable.py', 'app/diagnostics.py', 'app/wan.py', 'app/tunnel.py',
    'app/web/index.html', 'assets/landrop_1024.png', 'assets/landrop.ico',
    'windows/windows_gui.py', 'windows/version.txt', 'windows/打包成EXE.bat', 'windows/启动_LanDrop.bat',
    'windows/启动_LanDrop_后台静默.vbs', 'windows/放行防火墙.bat',
)


def sources(root: Path) -> list[Path]:
    files = {Path(name) for name in REQUIRED}
    for folder in ('app', 'windows', 'frontend'):
        for path in (root / folder).rglob('*'):
            rel = path.relative_to(root)
            if any(p.startswith('.') or p in {'__pycache__', 'node_modules', 'build', 'dist'}
                   for p in rel.parts) or not path.is_file():
                continue
            suffix = path.suffix.lower()
            if folder == 'windows':
                if suffix in {'.bat', '.cmd', '.vbs', '.py', '.ps1', '.spec', '.manifest'}:
                    files.add(rel)
            elif folder == 'frontend':
                if suffix in {'.html', '.js', '.css', '.svg', '.png', '.webp'}:
                    files.add(rel)
            elif suffix == '.py' or (rel.parts[:2] == ('app', 'web') and
                                     suffix in {'.html', '.js', '.css', '.svg', '.png', '.webmanifest'}):
                files.add(rel)
    for rel in files:
        path = root / rel
        if not path.is_file() or path.resolve() != path:
            raise ValueError(f'Missing file or symlink: {rel}')
    return sorted(files, key=Path.as_posix)


def package(root: Path = ROOT) -> Path:
    root = root.resolve()
    files = sources(root)
    dest = root / 'dist' / f'{NAME}.zip'
    if dest.parent.resolve() != dest.parent:
        raise ValueError('Build output must not be a symlink or junction')
    dest.parent.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=dest.parent) as temp:
        archive = Path(temp) / dest.name
        with ZipFile(archive, 'w') as out:
            for rel in files:
                info = ZipInfo(f'{NAME}/{rel.as_posix()}')
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                data = (root / rel).read_bytes()
                if rel.suffix.lower() in {'.bat', '.cmd', '.vbs'}:
                    data = data.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
                out.writestr(info, data, compress_type=ZIP_DEFLATED)
        digest = sha256(archive.read_bytes()).hexdigest()
        sidecar = archive.with_suffix('.zip.sha256')
        sidecar.write_bytes(f'{digest}  {dest.name}\n'.encode('ascii'))
        archive.replace(dest)
        sidecar.replace(dest.with_suffix('.zip.sha256'))
    return dest


if __name__ == '__main__':
    result = package()
    print(result)
    print(result.with_suffix('.zip.sha256'))
