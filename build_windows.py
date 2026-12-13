"""Build the Windows release with: python build_windows.py [--onefile]"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from urllib.request import urlopen

from PyInstaller.utils.win32 import versioninfo


ROOT = Path(__file__).resolve().parent
NAME = '破壳解压'
VERSION = '3.6.9'
PRODUCT = f'{NAME}v{VERSION}'
BOUNCY_CASTLE_VERSION = '2.7.0'
BOUNCY_CASTLE_SHA256 = 'f091ffccab4d03993e660bace277659a79dee0972f54d7f1f4bd46d680966241'


def prepare_tk(env, work):
    # Some Windows Python distributions ship Tcl/Tk's scripts in ZIP files.
    tcl_dir = Path(sys.base_prefix) / 'tcl'
    for prefix, directory in (('tcl', 'tcl_library'), ('tk', 'tk_library')):
        archive = next(tcl_dir.glob(f'lib{prefix}9*.zip'), None)
        variable = f'{prefix.upper()}_LIBRARY'
        if archive and not env.get(variable):
            with zipfile.ZipFile(archive) as package:
                package.extractall(work)
            env[variable] = str(work / directory)


def prepare_sse(work):
    package_path = os.environ.get('MULTIEXTRACT_BOUNCYCASTLE_PACKAGE')
    if package_path:
        package_file = Path(package_path)
    else:
        name = f'bouncycastle.cryptography.{BOUNCY_CASTLE_VERSION}.nupkg'
        url = ('https://api.nuget.org/v3-flatcontainer/bouncycastle.cryptography/'
               f'{BOUNCY_CASTLE_VERSION}/{name}')
        package_file = work / name
        with urlopen(url, timeout=60) as download, package_file.open('wb') as target:
            shutil.copyfileobj(download, target)
    with package_file.open('rb') as package_data:
        if hashlib.file_digest(package_data, 'sha256').hexdigest() != BOUNCY_CASTLE_SHA256:
            raise ValueError('Bouncy Castle package SHA-256 does not match the pinned version')

    bundle = work / 'sse-native'
    bundle.mkdir()
    library = bundle / 'BouncyCastle.Cryptography.dll'
    with zipfile.ZipFile(package_file) as package:
        library.write_bytes(package.read(f'lib/net461/{library.name}'))
        (bundle / 'BouncyCastle-LICENSE.md').write_bytes(package.read('LICENSE.md'))

    compiler = Path(os.environ['SystemRoot']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
    subprocess.run([
        str(compiler), '/nologo', '/target:exe', '/platform:x64', '/optimize+',
        f'/reference:{library}', f'/out:{bundle / "SseDecrypt.exe"}',
        str(ROOT / 'sse/native/SseDecrypt.cs'), str(ROOT / 'sse/native/Shacal2CtrEngine.cs'),
    ], check=True)
    return bundle


def write_version(path):
    parts = tuple(map(int, VERSION.split('.'))) + (0,)
    info = {
        'FileDescription': f'{NAME} v{VERSION}',
        'FileVersion': VERSION,
        'InternalName': 'MultiExtract',
        'OriginalFilename': f'{PRODUCT}.exe',
        'ProductName': NAME,
        'ProductVersion': VERSION,
    }
    resource = versioninfo.VSVersionInfo(
        versioninfo.FixedFileInfo(filevers=parts, prodvers=parts),
        [
            versioninfo.StringFileInfo([
                versioninfo.StringTable('080404b0', [
                    versioninfo.StringStruct(key, value) for key, value in info.items()
                ]),
            ]),
            versioninfo.VarFileInfo([versioninfo.VarStruct('Translation', [2052, 1200])]),
        ],
    )
    path.write_text(str(resource), encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description='Build 破壳解压 for Windows')
    parser.add_argument('--onefile', action='store_true', help='包内附带运行库，生成独立 EXE')
    parser.add_argument('--service-url', default=os.environ.get('MULTIEXTRACT_SERVICE_URL', ''),
                        help='更新服务的 HTTPS 地址，未指定独立反馈地址时也用于反馈')
    parser.add_argument('--feedback-url', default=os.environ.get('MULTIEXTRACT_FEEDBACK_URL', ''),
                        help='反馈提交和工单查询的独立 HTTPS 地址')
    args = parser.parse_args()
    mode = '--onefile' if args.onefile else '--onedir'
    with tempfile.TemporaryDirectory(prefix='multiextract-build-') as temp:
        work = Path(temp)
        env = dict(os.environ, PYINSTALLER_CONFIG_DIR=str(work / 'cache'))
        prepare_tk(env, work)
        native_sse = prepare_sse(work)
        version_file = work / 'version.txt'
        write_version(version_file)
        service_data = []
        for filename, url in (('service-url.txt', args.service_url), ('feedback-url.txt', args.feedback_url)):
            if url:
                service_config = work / filename
                service_config.write_text(url, encoding='utf-8')
                service_data.extend(['--add-data', f'{service_config}{os.pathsep}.'])
        subprocess.run([
            sys.executable, '-m', 'PyInstaller', mode, '--windowed', '--noupx',
            '--name', PRODUCT, '--distpath', str(ROOT / 'dist'),
            '--workpath', str(work / 'build'), '--specpath', str(work),
            '--exclude-module', 'numpy', '--icon', str(ROOT / 'assets' / 'app.ico'),
            '--version-file', str(version_file),
            '--add-data', f'{ROOT / "assets"}{os.pathsep}assets',
            '--add-data', f'{native_sse}{os.pathsep}sse/native',
            *service_data,
            str(ROOT / 'multiextract.py'),
        ], cwd=ROOT, env=env, check=True)


if __name__ == '__main__':
    main()
