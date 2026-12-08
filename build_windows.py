"""Build the Windows release with: python build_windows.py [--onefile]"""

import argparse
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from PyInstaller.utils.win32 import versioninfo


ROOT = Path(__file__).resolve().parent
NAME = '破壳解压'
VERSION = '3.5.15'
PRODUCT = f'{NAME}v{VERSION}'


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
    mode = '--onefile' if parser.parse_args().onefile else '--onedir'
    with tempfile.TemporaryDirectory(prefix='multiextract-build-') as temp:
        work = Path(temp)
        env = dict(os.environ, PYINSTALLER_CONFIG_DIR=str(work / 'cache'))
        prepare_tk(env, work)
        version_file = work / 'version.txt'
        write_version(version_file)
        subprocess.run([
            sys.executable, '-m', 'PyInstaller', mode, '--windowed', '--noupx',
            '--name', PRODUCT, '--distpath', str(ROOT / 'dist'),
            '--workpath', str(work / 'build'), '--specpath', str(work),
            '--exclude-module', 'numpy', '--icon', str(ROOT / 'assets' / 'app.ico'),
            '--version-file', str(version_file),
            '--add-data', f'{ROOT / "assets"}{os.pathsep}assets',
            '--add-data', f'{ROOT / "sse"}{os.pathsep}sse',
            str(ROOT / 'multiextract.py'),
        ], cwd=ROOT, env=env, check=True)


if __name__ == '__main__':
    main()
