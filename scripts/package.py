"""Build a deterministic source ZIP and checksum from the project allowlist."""
import argparse
import hashlib
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = '1.0.1'


def package(out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    files = [ROOT / x for x in ('README.md','README.en.md','LICENSE','SECURITY.md','CONTRIBUTING.md','CHANGELOG.md','RELEASE_NOTES.md','pyproject.toml','.gitignore','.gitattributes')]
    for directory, extensions in {'src':{'.py'},'tests':{'.py'},'scripts':{'.py'},'docs':{'.md'},'examples':{'.json'},'.github':{'.yml'}}.items():
        files.extend(p for p in (ROOT/directory).rglob('*') if p.is_file() and p.suffix in extensions and '__pycache__' not in p.parts)
    archive = out / f'clocktrust-guard-v{VERSION}.zip'
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_STORED) as z:
        for path in sorted(files, key=lambda p:p.relative_to(ROOT).as_posix()):
            if path.is_symlink():
                raise ValueError('symlink not allowed in release')
            entry = zipfile.ZipInfo(path.relative_to(ROOT).as_posix(), date_time=(2026,1,1,0,0,0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            z.writestr(entry,path.read_bytes())
    digest=hashlib.sha256(archive.read_bytes()).hexdigest()
    (out/'SHA256SUMS.txt').write_bytes(f'{digest}  {archive.name}\n'.encode('ascii'))
    return archive


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',default='dist');a=p.parse_args();print(package(a.out))
