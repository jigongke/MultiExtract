"""Create layers in order and publish the finished package."""

from dataclasses import dataclass, field
from pathlib import Path
from queue import Empty, SimpleQueue
import os
import re
import shutil
import subprocess
import struct
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import zipfile


FORMATS = {
    '7z': ('7z', '7z'),
    'zip': ('ZIP', 'zip'),
    'mp4': ('ZIP 伪装为 MP4', 'mp4'),
    'enc': ('ENC · S.S.E. AES-256', 'enc'),
}
LAYER_SUFFIXES = {f'.{extension}' for _, extension in FORMATS.values()}
MP4_ENC_SUFFIX = '.mp4.enc'
RESOURCE_ROOT = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent))
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)


class PackError(Exception):
    pass


class Cancelled(PackError):
    pass


@dataclass(frozen=True)
class Layer:
    kind: str
    password: str = field(default='', repr=False)
    carrier: Path | None = None


def package_stem(path):
    while path.suffix.lower() in LAYER_SUFFIXES:
        path = path.with_suffix('')
    return path.name


def package_destination(path, suffix):
    return path.with_name(package_stem(path) + suffix)


def normalize_output_stem(name):
    name = name.strip()
    if not name or re.search(r'[<>:"/\\|?*\x00-\x1f]', name):
        raise ValueError('请输入文件主名，不能包含路径或 Windows 文件名禁用字符。')
    stem = package_stem(Path(name))
    if not stem or stem.endswith(('.', ' ')) or stem.lower() in LAYER_SUFFIXES:
        raise ValueError('请输入有效的文件主名。')
    device = stem.split('.', 1)[0].rstrip()
    if re.fullmatch(r'CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]', device, re.IGNORECASE):
        raise ValueError('此名称由 Windows 保留，请换一个文件主名。')
    return stem


def _cancel(stop):
    if stop.is_set():
        raise Cancelled('已取消打包。')


def _linked(path):
    return path.is_symlink() or getattr(path, 'is_junction', lambda: False)()


def _entries(path, name, stop):
    _cancel(stop)
    if _linked(path):
        raise PackError(f'输入含符号链接或目录联接：{path.name}')
    directory = path.is_dir()
    if not directory and not path.is_file():
        raise PackError(f'无法读取文件：{path.name}')
    yield path, name, directory
    if directory:
        for child in sorted(path.iterdir(), key=lambda item: item.name.casefold()):
            yield from _entries(child, f'{name}/{child.name}', stop)


def _boxes(stream, start, end):
    while start + 8 <= end:
        stream.seek(start)
        fixed = stream.read(8)
        if len(fixed) != 8:
            break
        size, kind = struct.unpack('>I4s', fixed)
        header = 8
        if size == 1:
            extended = stream.read(8)
            if len(extended) != 8:
                break
            size = int.from_bytes(extended, 'big')
            header = 16
        elif size == 0:
            size = end - start
        if size < header or start + size > end:
            break
        yield kind, start + header, start + size
        start += size


def _has_video_track(path, stop):
    if _linked(path) or not path.is_file() or path.suffix.lower() != '.mp4':
        return False
    with path.open('rb') as stream:
        if stream.read(8)[4:8] != b'ftyp':
            return False
        has_media = has_video = False
        for kind, start, end in _boxes(stream, 0, path.stat().st_size):
            _cancel(stop)
            if kind == b'mdat' and start < end:
                has_media = True
            if kind != b'moov':
                continue
            for child, track, track_end in _boxes(stream, start, end):
                if child != b'trak':
                    continue
                for media_type, media, media_end in _boxes(stream, track, track_end):
                    if media_type != b'mdia':
                        continue
                    for box, data, data_end in _boxes(stream, media, media_end):
                        if box == b'hdlr' and data + 12 <= data_end:
                            stream.seek(data + 8)
                            if stream.read(4) == b'vide':
                                has_video = True
        return has_media and has_video


def _validate(sources, layers, destination, stop):
    if not sources or not 1 <= len(layers) <= 5:
        raise PackError('请选择输入，并设置一到五层。')
    for index, layer in enumerate(layers, 1):
        if layer.kind not in FORMATS:
            raise PackError(f'第 {index} 层格式无效。')
        if layer.kind == 'enc' and not layer.password:
            raise PackError(f'请填写第 {index} 层的 ENC 密码。')
        if any(c in layer.password for c in '\0\r\n') or len(layer.password) > 256:
            raise PackError(f'第 {index} 层密码须在 256 字符以内。')
        if layer.kind in ('zip', 'mp4') and any(not ' ' <= c <= '~' for c in layer.password):
            raise PackError(f'第 {index} 层 ZIP 密码请使用英文、数字或半角符号。')
        if layer.kind == 'mp4':
            if layer.carrier is None:
                raise PackError(f'请选择第 {index} 层的伪装视频。')
            if not _has_video_track(Path(layer.carrier), stop):
                raise PackError(f'第 {index} 层请选择包含视频轨的有效 MP4 文件。')
    if destination.suffix.lower() != '.' + FORMATS[layers[-1].kind][1]:
        raise PackError('保存文件的扩展名需要与最外层格式一致。')
    if os.path.lexists(destination):
        raise PackError('保存位置已有同名文件，请换一个名称。')
    if not destination.parent.is_dir():
        raise PackError('请选择一个存在的输出文件夹。')
    names = set()
    for src in sources:
        if not src.name or src.name.casefold() in names:
            raise PackError('请选择名称各不相同的文件或文件夹。')
        names.add(src.name.casefold())
        if src.is_dir() and destination.resolve().is_relative_to(src.resolve()):
            raise PackError('请选择输入文件夹以外的位置保存打包结果。')
        for _ in _entries(src, src.name, stop):
            pass


def find_7zip():
    candidates = [RESOURCE_ROOT / 'multipack-tools' / '7zip' / '7z.exe',
                  Path(sys.executable).parent / '7z.exe']
    for variable in ('ProgramW6432', 'ProgramFiles', 'ProgramFiles(x86)'):
        if root := os.environ.get(variable):
            candidates.append(Path(root) / '7-Zip' / '7z.exe')
    for path in candidates:
        if path.is_file():
            return path
    found = shutil.which('7z') or shutil.which('7z.exe')
    return Path(found).resolve() if found else None


def _pipe_messages(pipe, messages):
    with pipe:
        carry = b''
        for chunk in iter(lambda: pipe.read1(4096), b''):
            *lines, carry = re.split(rb'[\r\n]+', carry + chunk)
            for line in lines:
                messages.put(line)
            carry = carry[-4096:]
        if carry:
            messages.put(carry)


def _run(command, work, stop, progress, password=None, env=None):
    _cancel(stop)
    process = subprocess.Popen(command, cwd=work, env=env, creationflags=NO_WINDOW,
                               stdin=subprocess.PIPE if password else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    messages = SimpleQueue()
    reader = Thread(target=_pipe_messages, args=(process.stdout, messages), daemon=True)
    reader.start()

    def consume():
        while True:
            try:
                line = messages.get_nowait()
            except Empty:
                return
            if line == b'KEY':
                progress(None, '正在派生 ENC 密钥…')
            elif match := re.fullmatch(rb'DATA (\d+) (\d+)', line):
                done, total = map(int, match.groups())
                progress(done / max(1, total) * 100, '正在加密并生成校验…')
            elif match := re.match(rb'\s*(\d{1,3})%', line.strip(b'\b ')):
                progress(int(match[1]), '正在压缩…')

    try:
        if password:
            try:
                with process.stdin as stream:
                    stream.write(((password + '\n') * 2).encode('utf-8'))
            except BrokenPipeError:
                pass
        while process.poll() is None:
            if stop.wait(.1):
                raise Cancelled('已取消打包。')
            consume()
        reader.join()
        consume()
        if process.returncode:
            raise PackError(f'打包组件返回错误码 {process.returncode}，请检查输入文件、密码和可用空间。')
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        reader.join()


def _compress(engine, inputs, destination, layer, stop, progress, *, wrapping):
    kind = '7z' if layer.kind == '7z' else 'zip'
    command = [str(engine), 'a', '-t' + kind, '-mx=0' if wrapping else '-mx=3',
               '-mmt=4', '-y', '-sccUTF-8', '-bsp1', '-bso1', '-bse1']
    if layer.password:
        command += ['-p', '-mhe=on' if kind == '7z' else '-mem=AES256']
    command += ['--', str(destination), *(str(path) for path in inputs)]
    _run(command, destination.parent, stop, progress, password=layer.password)


def _wrap_mp4(video, archive, output, stop, progress):
    progress(None, '正在把 ZIP 附到 MP4 视频…')
    size = archive.stat().st_size
    with output.open('xb') as dst:
        with Path(video).open('rb') as src:
            while chunk := src.read(1024 * 1024):
                _cancel(stop)
                dst.write(chunk)
        # A free-space box keeps the carrier structure valid while preserving the ZIP tail.
        if size + 8 <= 0xffffffff:
            dst.write(struct.pack('>I4s', size + 8, b'free'))
        else:
            dst.write(struct.pack('>I4sQ', 1, b'free', size + 16))
        with archive.open('rb') as src:
            while chunk := src.read(1024 * 1024):
                _cancel(stop)
                dst.write(chunk)
    archive.unlink()


def _encrypt(helper, inputs, destination, password, stop, progress):
    progress(None, '正在准备 ENC 内容…')
    plaintext = destination.with_suffix('.zip')
    with zipfile.ZipFile(plaintext, 'x', compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
        for src in inputs:
            for path, name, folder in _entries(src, src.name, stop):
                if folder:
                    archive.write(path, name)
                    continue
                metadata = zipfile.ZipInfo.from_file(path, name, strict_timestamps=False)
                with path.open('rb') as stream, archive.open(metadata, 'w', force_zip64=True) as member:
                    while chunk := stream.read(1024 * 1024):
                        _cancel(stop)
                        member.write(chunk)
    env = dict(os.environ, _MULTIEXTRACT_SSE_PASSPHRASE=password)
    _run([str(helper), str(plaintext), str(destination)], destination.parent, stop, progress, env=env)
    plaintext.unlink()


def create_package(sources, layers, destination, stop, report, *, engine=None, sse=None):
    sources = [Path(p).absolute() for p in sources]
    destination = Path(destination).absolute()
    _validate(sources, layers, destination, stop)
    if any(layer.kind != 'enc' for layer in layers):
        engine = Path(engine).absolute() if engine else find_7zip()
        if not engine or not engine.is_file():
            raise PackError('未找到 7-Zip 压缩组件。')
    if any(layer.kind == 'enc' for layer in layers):
        sse = Path(sse).absolute() if sse else RESOURCE_ROOT / 'multipack-tools' / 'SseEncrypt.exe'
        if not sse.is_file():
            raise PackError('未找到 ENC 加密组件，请使用打包后的程序。')

    with TemporaryDirectory(prefix='.multipack-', dir=destination.parent) as directory:
        work = Path(directory)
        current = sources
        stem = package_stem(destination)
        for index, layer in enumerate(layers, 1):
            _cancel(stop)
            layer_dir = work / str(index)
            layer_dir.mkdir()
            kind, ext = FORMATS[layer.kind]
            report(index, len(layers), None, f'正在创建 {kind}…')
            progress = lambda pct, msg: report(index, len(layers), pct, msg)
            output = layer_dir / f'{stem}.{ext}'
            if layer.kind == 'enc':
                _encrypt(sse, current, output, layer.password, stop, progress)
            else:
                archive = output.with_suffix('.zip') if layer.kind == 'mp4' else output
                _compress(engine, current, archive, layer, stop, progress, wrapping=index > 1)
                if layer.kind == 'mp4':
                    _wrap_mp4(layer.carrier, archive, output, stop, progress)
            if index > 1:
                current[0].unlink()
            current = [output]
            report(index, len(layers), 100, '本层完成')
        _cancel(stop)
        try:
            if os.name == 'nt':
                current[0].rename(destination)
            else:
                os.link(current[0], destination)
        except FileExistsError:
            raise PackError('保存位置已出现同名文件，请换一个名称。') from None
    return destination
