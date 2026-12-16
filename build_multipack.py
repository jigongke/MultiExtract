"""Build the independent MultiPack Windows x64 EXE."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from build_windows import ROOT, prepare_sse, prepare_tk, write_version
from multipack import VERSION
from multipack_core import find_7zip


def prepare_encryptor(work):
    native = prepare_sse(work)
    compiler = Path(os.environ['SystemRoot']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
    library = native / 'BouncyCastle.Cryptography.dll'
    helper = native / 'SseEncrypt.exe'
    src = ROOT / 'sse/native'
    subprocess.run([str(compiler), '/nologo', '/target:exe', '/platform:x64', '/optimize+',
                    '/main:SseEncrypt', f'/reference:{library}', f'/out:{helper}',
                    str(src / 'SseEncrypt.cs'), str(src / 'SseDecrypt.cs'), str(src / 'Shacal2CtrEngine.cs')],
                   check=True)
    vendor = src / 'blake3'
    units = sorted(vendor.glob('*.c')) + sorted(vendor.glob('*.S'))
    subprocess.run([os.environ.get('MULTIPACK_CC', 'gcc'), '-shared', '-static', '-O3', '-s',
                    str(src / 'PackAes.c'), *map(str, units), '-lbcrypt',
                    '-o', str(native / 'MultiPackAes.dll')], check=True)
    return helper


def main():
    parser = argparse.ArgumentParser(description='Build MultiPack for Windows x64')
    parser.add_argument('--7zip-dir', dest='seven_zip_dir', type=Path)
    args = parser.parse_args()
    installed = find_7zip()
    directory = args.seven_zip_dir or (installed.parent if installed else None)
    if directory is None:
        parser.error('Install x64 7-Zip or specify --7zip-dir.')
    tools = [directory.resolve() / name for name in ('7z.exe', '7z.dll', 'License.txt')]
    for path in tools:
        if not path.is_file():
            parser.error(f'Missing 7-Zip build input: {path}')

    name = 'MultiPack-' + VERSION + '-Windows-x64'
    with tempfile.TemporaryDirectory(prefix='multipack-build-') as temporary:
        work = Path(temporary)
        env = dict(os.environ, PYINSTALLER_CONFIG_DIR=str(work / 'cache'))
        prepare_tk(env, work)
        helper = prepare_encryptor(work)
        version_file = work / 'version.txt'
        write_version(version_file, name='套壳压缩', version=VERSION, internal_name='MultiPack')
        assets = [(helper, 'multipack-tools'),
                  (helper.with_name('MultiPackAes.dll'), 'multipack-tools'),
                  (ROOT / 'sse/native/blake3/BLAKE3-LICENSE.txt', 'multipack-tools'),
                  (helper.with_name('BouncyCastle.Cryptography.dll'), 'multipack-tools'),
                  (helper.with_name('BouncyCastle-LICENSE.md'), 'multipack-tools')]
        assets.extend((path, 'multipack-tools/7zip') for path in tools)
        assets.append((ROOT / 'MULTIPACK.md', '.'))
        data = [arg for path, target in assets for arg in ('--add-data', f'{path}{os.pathsep}{target}')]
        subprocess.run([sys.executable, '-m', 'PyInstaller', '--onefile', '--windowed', '--noupx',
                        '--name', name, '--distpath', str(ROOT / 'dist'),
                        '--workpath', str(work / 'build'), '--specpath', str(work),
                        '--version-file', str(version_file), *data, str(ROOT / 'multipack.py')],
                       cwd=ROOT, env=env, check=True)


if __name__ == '__main__':
    main()
