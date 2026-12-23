"""Deliver finished MultiPack archives to Baidu Netdisk and China Mobile Cloud Drive."""

from base64 import b64encode
import ctypes
from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
from tempfile import NamedTemporaryFile
import time
from urllib.parse import quote, urlsplit
import uuid

from multipack_core import Cancelled, MP4_ENC_SUFFIX, PackError, _cancel, _linked
from password_vault import _dpapi


UPLOAD_METHODS = {
    'folder': '官方客户端目录投递',
    'openlist': 'OpenList / AList 直传',
    'webdav': 'WebDAV 直传',
}
TARGETS = {
    'baidu': '百度网盘',
    'mobile': '移动云盘',
}
DEFAULT_REMOTES = {
    'baidu': '/百度网盘',
    'mobile': '/移动云盘',
}
_CHUNK_COPY = 4 * 1024 * 1024
_CHUNK_HTTP = 256 * 1024
_FILE_ATTRIBUTE_HIDDEN = 0x2
_FILE_ATTRIBUTE_NORMAL = 0x80
_FILE_ATTRIBUTE_TEMPORARY = 0x100


class UploadError(PackError):
    def __init__(self, message, *, completed=()):
        super().__init__(message)
        self.completed = tuple(completed)


@dataclass(frozen=True)
class UploadConfig:
    method: str = 'folder'
    auto_upload: bool = False
    baidu_enabled: bool = True
    mobile_enabled: bool = True
    baidu_folder: Path | None = None
    mobile_folder: Path | None = None
    server_url: str = ''
    username: str = ''
    secret: str = ''
    baidu_remote: str = DEFAULT_REMOTES['baidu']
    mobile_remote: str = DEFAULT_REMOTES['mobile']
    as_task: bool = False

    def selected_targets(self):
        targets = []
        if self.baidu_enabled:
            targets.append('baidu')
        if self.mobile_enabled:
            targets.append('mobile')
        return tuple(targets)

    def active_targets(self):
        if not self.auto_upload:
            return ()
        return self.selected_targets()

    def folder_for(self, target):
        return self.baidu_folder if target == 'baidu' else self.mobile_folder

    def remote_for(self, target):
        return self.baidu_remote if target == 'baidu' else self.mobile_remote


def detect_default_folders():
    """Detect existing local sync folders created by Baidu Netdisk or China Mobile Cloud PC clients."""
    roots = [Path.home()]
    if os.name == 'nt':
        for letter in 'DEFGHIJKLMNOPQRSTUVWXYZC':
            drive = Path(f'{letter}:\\')
            if drive.exists() and drive not in roots:
                roots.append(drive)

    baidu_candidates = [
        *(root / '百度网盘' / '同步空间' for root in roots),
        *(root / 'BaiduNetdiskWorkspace' for root in roots),
    ]
    mobile_candidates = [
        *(root / '中国移动云盘' for root in roots),
        *(root / '移动云盘同步盘' for root in roots),
        *(root / '移动云盘' for root in roots),
    ]

    def first_valid(paths):
        for candidate in paths:
            try:
                if candidate.is_dir() and not _linked(candidate):
                    return candidate.resolve()
            except OSError:
                continue
        return None

    return first_valid(baidu_candidates), first_valid(mobile_candidates)


def upload_config_path():
    directory = os.environ.get('LOCALAPPDATA') or Path.home()
    return Path(directory) / 'MultiPack' / 'upload-config.dpapi'


def upload_staging_dir():
    return upload_config_path().parent / 'staging'


def _clean_optional_path(value):
    if value is None or value == '':
        return None
    if not isinstance(value, str) or '\0' in value:
        raise ValueError('目录路径无效。')
    path = Path(value.strip())
    if not path.is_absolute():
        raise ValueError('请选择完整的本地绝对路径。')
    return path


def normalize_remote_dir(path, *, label='远端目录'):
    if not isinstance(path, str) or '\0' in path or '\\' in path:
        raise ValueError(f'{label}格式无效，请使用 / 分隔路径。')
    cleaned = '/' + '/'.join(part for part in path.strip().split('/') if part and part != '.')
    if any(part == '..' for part in path.strip().split('/')):
        raise ValueError(f'{label}不能包含上级路径 ..。')
    return cleaned


def parse_server_url(url):
    text = (url or '').strip().rstrip('/')
    if not text:
        raise ValueError('请填写服务地址（例如 http://127.0.0.1:5244）。')
    parts = urlsplit(text)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise ValueError('服务地址须以 http:// 或 https:// 开头。')
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError('服务地址请勿包含账号密码、查询参数或片段。')
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError('服务地址端口无效。') from exc
    return parts.scheme, parts.hostname, port, parts.path.rstrip('/')


def load_upload_config(path=None):
    target = Path(path) if path is not None else upload_config_path()
    document = json.loads(_dpapi(target.read_bytes(), protect=False))
    if not isinstance(document, dict) or document.get('version') != 1:
        raise ValueError('不支持的上传配置版本。')
    method = document.get('method', 'folder')
    if method not in UPLOAD_METHODS:
        raise ValueError('无效的上传方式。')
    baidu_enabled = document.get('baidu_enabled', True)
    mobile_enabled = document.get('mobile_enabled', True)
    if 'auto_upload' in document:
        auto_upload = document.get('auto_upload')
    else:
        auto_upload = bool(baidu_enabled or mobile_enabled)
    as_task = document.get('as_task', False)
    if not all(type(flag) is bool for flag in (auto_upload, baidu_enabled, mobile_enabled, as_task)):
        raise ValueError('上传开关配置无效。')
    server_url = document.get('server_url', '')
    username = document.get('username', '')
    secret = document.get('secret', '')
    if not all(isinstance(item, str) for item in (server_url, username, secret)):
        raise ValueError('上传服务配置无效。')
    if server_url.strip():
        parse_server_url(server_url)
    baidu_remote = normalize_remote_dir(document.get('baidu_remote', DEFAULT_REMOTES['baidu']))
    mobile_remote = normalize_remote_dir(document.get('mobile_remote', DEFAULT_REMOTES['mobile']))
    return UploadConfig(
        method=method,
        auto_upload=auto_upload,
        baidu_enabled=baidu_enabled,
        mobile_enabled=mobile_enabled,
        baidu_folder=_clean_optional_path(document.get('baidu_folder')),
        mobile_folder=_clean_optional_path(document.get('mobile_folder')),
        server_url=server_url.strip().rstrip('/'),
        username=username.strip(),
        secret=secret,
        baidu_remote=baidu_remote,
        mobile_remote=mobile_remote,
        as_task=as_task,
    )


def save_upload_config(config, path=None):
    target = Path(path) if path is not None else upload_config_path()
    if config.method not in UPLOAD_METHODS:
        raise ValueError('无效的上传方式。')
    if config.server_url.strip():
        parse_server_url(config.server_url)
    document = {
        'version': 1,
        'method': config.method,
        'auto_upload': bool(config.auto_upload),
        'baidu_enabled': bool(config.baidu_enabled),
        'mobile_enabled': bool(config.mobile_enabled),
        'baidu_folder': str(config.baidu_folder.absolute()) if config.baidu_folder else None,
        'mobile_folder': str(config.mobile_folder.absolute()) if config.mobile_folder else None,
        'server_url': config.server_url.strip().rstrip('/'),
        'username': config.username.strip(),
        'secret': config.secret,
        'baidu_remote': normalize_remote_dir(config.baidu_remote),
        'mobile_remote': normalize_remote_dir(config.mobile_remote),
        'as_task': bool(config.as_task),
    }
    encrypted = _dpapi(json.dumps(document, ensure_ascii=False).encode('utf-8'), protect=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=target.parent, delete=False) as pending:
        temporary = Path(pending.name)
        try:
            pending.write(encrypted)
            pending.flush()
            os.fsync(pending.fileno())
            pending.close()
            temporary.replace(target)
        finally:
            pending.close()
            temporary.unlink(missing_ok=True)


def validate_upload_ready(config, destination=None, targets=None):
    selected = tuple(targets) if targets is not None else config.active_targets()
    if not selected:
        return
    if config.method == 'folder':
        dest_resolved = Path(destination).resolve() if destination is not None else None
        for key in selected:
            label = TARGETS[key]
            folder = config.folder_for(key)
            if folder is None:
                raise ValueError(f'请先在「上传设置」中选择{label}的本地自动备份目录。')
            if _linked(folder) or not folder.is_dir():
                raise ValueError(f'{label}自动备份目录不存在或为链接目录：{folder}')
            if dest_resolved is not None and dest_resolved.is_relative_to(folder.resolve()):
                raise ValueError(
                    f'打包保存位置不能直接设在{label}自动备份目录内，以免临时未加密层被抢先同步。'
                    '请保存到普通本地目录，完成后程序会自动原子投递。'
                )
    else:
        parse_server_url(config.server_url)
        for key in selected:
            normalize_remote_dir(config.remote_for(key), label=f'{TARGETS[key]}远端目录')


def split_archive_name(filename):
    lower = filename.lower()
    if lower.endswith(MP4_ENC_SUFFIX) and len(filename) > len(MP4_ENC_SUFFIX):
        cut = len(filename) - len(MP4_ENC_SUFFIX)
        return filename[:cut], filename[cut:]
    path = Path(filename)
    return (path.stem, path.suffix) if path.suffix else (filename, '')


def _format_rate(done_bytes, started_at):
    elapsed = max(0.001, time.monotonic() - started_at)
    speed = done_bytes / (1024 * 1024) / elapsed
    return f'{speed:.1f} MB/s'


def _long_path(path):
    text = os.fspath(Path(path).absolute())
    if os.name != 'nt' or text.startswith('\\\\?\\'):
        return text
    if text.startswith('\\\\'):
        return '\\\\?\\UNC\\' + text[2:]
    return '\\\\?\\' + text


def _set_hidden_temp(path, hidden):
    if os.name != 'nt':
        return
    attrs = (_FILE_ATTRIBUTE_HIDDEN | _FILE_ATTRIBUTE_TEMPORARY) if hidden else _FILE_ATTRIBUTE_NORMAL
    ctypes.windll.kernel32.SetFileAttributesW(_long_path(path), attrs)


def _move_no_overwrite(source, destination, stop):
    if os.name != 'nt':
        _cancel(stop)
        if os.path.lexists(destination):
            return False
        os.link(source, destination)
        os.unlink(source)
        return True
    kernel32 = ctypes.windll.kernel32
    kernel32.MoveFileExW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    kernel32.MoveFileExW.restype = ctypes.c_int
    src_w = _long_path(source)
    dst_w = _long_path(destination)
    delays = (0.015, 0.03, 0.06, 0.1, 0.15, 0.2, 0.25, 0.3)
    for attempt in range(len(delays) + 1):
        _cancel(stop)
        if kernel32.MoveFileExW(src_w, dst_w, 0):
            return True
        err = ctypes.GetLastError()
        if err in (80, 183) or os.path.lexists(destination):
            return False
        if err not in (5, 32, 33) or attempt >= len(delays):
            raise OSError(err, f'移动投递文件失败（系统错误 {err}）', str(destination))
        time.sleep(delays[attempt])
    return False


def _candidate_target(folder, filename, index):
    if index == 0:
        return folder / filename
    stem, suffix = split_archive_name(filename)
    return folder / f'{stem} ({index}){suffix}'


def _deliver_to_folder(package_path, folder, label, stop, progress):
    if _linked(folder) or not folder.is_dir():
        raise UploadError(f'{label}自动备份目录不可用：{folder}')
    progress(0, f'正在投递至{label}…')

    # Fast path: same-volume NTFS hard link (0 extra disk space, instant atomic publish).
    hardlink_unsupported = False
    for index in range(1000):
        _cancel(stop)
        candidate = _candidate_target(folder, package_path.name, index)
        if os.path.lexists(candidate):
            try:
                if not _linked(candidate) and os.path.samefile(package_path, candidate):
                    progress(100, f'已投递至{label}')
                    return candidate
            except OSError:
                pass
            continue
        try:
            os.link(package_path, candidate)
            progress(100, f'已硬链接投递至{label}')
            return candidate
        except FileExistsError:
            continue
        except OSError as exc:
            # Cross-volume (17/EXDEV) or filesystem without hardlink support (1, 50, 87).
            if getattr(exc, 'winerror', None) in (1, 17, 50, 87) or exc.errno in (1, 18, 95):
                hardlink_unsupported = True
                break
            raise UploadError(f'投递至{label}失败：{exc}') from exc

    if not hardlink_unsupported:
        raise UploadError(f'{label}目录中同名文件过多。')

    # Staged atomic copy: write outside watched folder when on same drive as LOCALAPPDATA,
    # otherwise write into a hidden temporary file inside folder, fsync, then atomically rename.
    staging_root = upload_staging_dir()
    same_stage_drive = False
    try:
        staging_root.mkdir(parents=True, exist_ok=True)
        same_stage_drive = (staging_root.resolve().drive.upper() == folder.resolve().drive.upper()
                            and bool(folder.resolve().drive))
    except OSError:
        same_stage_drive = False

    stage_dir = staging_root if same_stage_drive else folder
    temp_file = stage_dir / f'.multipack-upload-{uuid.uuid4().hex[:12]}.part'
    total = max(1, package_path.stat().st_size)
    started = time.monotonic()
    last_report = 0.0
    buffer = memoryview(bytearray(_CHUNK_COPY))
    try:
        with package_path.open('rb') as src, temp_file.open('xb') as dst:
            if not same_stage_drive:
                _set_hidden_temp(temp_file, True)
            copied = 0
            while n := src.readinto(buffer):
                _cancel(stop)
                dst.write(buffer[:n])
                copied += n
                now = time.monotonic()
                if now - last_report >= 0.12 or copied == total:
                    progress(copied * 100 / total, f'正在复制至{label} · {_format_rate(copied, started)}')
                    last_report = now
            dst.flush()
            os.fsync(dst.fileno())
        if not same_stage_drive:
            _set_hidden_temp(temp_file, False)
        for index in range(1000):
            candidate = _candidate_target(folder, package_path.name, index)
            if os.path.lexists(candidate):
                continue
            if _move_no_overwrite(temp_file, candidate, stop):
                progress(100, f'已投递至{label}')
                return candidate
        raise UploadError(f'{label}目录中同名文件过多。')
    except Cancelled:
        raise
    except UploadError:
        raise
    except OSError as exc:
        raise UploadError(f'复制投递至{label}失败：{exc}') from exc
    finally:
        try:
            if temp_file.exists():
                _set_hidden_temp(temp_file, False)
                temp_file.unlink(missing_ok=True)
        except OSError:
            pass


def _open_connection(scheme, host, port, timeout=20):
    if scheme == 'https':
        context = ssl.create_default_context()
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _await_response(conn, stop, max_wait=7200):
    deadline = time.monotonic() + max_wait
    sock = conn.sock
    if sock is not None:
        sock.settimeout(0.25)
    while True:
        _cancel(stop)
        try:
            response = conn.getresponse()
            if response.fp is not None and sock is not None:
                sock.settimeout(30)
            body = response.read(256 * 1024)
            return response.status, response.reason, body
        except (TimeoutError, socket.timeout):
            if time.monotonic() >= deadline:
                raise UploadError('等待网盘服务端响应超时。') from None


def _json_request(scheme, host, port, method, path, *, headers=None, payload=None, stop=None):
    if stop is not None:
        _cancel(stop)
    conn = _open_connection(scheme, host, port, timeout=15)
    try:
        req_headers = dict(headers or {})
        body = None
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
            req_headers['Content-Type'] = 'application/json; charset=utf-8'
            req_headers['Content-Length'] = str(len(body))
        conn.request(method, path, body=body, headers=req_headers)
        if stop is not None:
            status, reason, raw = _await_response(conn, stop, max_wait=30)
        else:
            resp = conn.getresponse()
            status, reason, raw = resp.status, resp.reason, resp.read(256 * 1024)
        try:
            data = json.loads(raw.decode('utf-8', errors='replace')) if raw else {}
        except ValueError:
            data = {}
        return status, reason, data
    finally:
        conn.close()


def _openlist_token(config, scheme, host, port, base_path, stop=None):
    if config.username:
        status, reason, data = _json_request(
            scheme, host, port, 'POST', f'{base_path}/api/auth/login',
            payload={'username': config.username, 'password': config.secret},
            stop=stop,
        )
        if status != 200 or data.get('code') != 200:
            msg = data.get('message') or f'HTTP {status} {reason}'
            raise UploadError(f'OpenList 登录失败：{msg}')
        token = (data.get('data') or {}).get('token') or ''
        if not token:
            raise UploadError('OpenList 登录未返回有效令牌。')
        return token
    return config.secret.strip()


def _upload_openlist(package_path, config, remote_dir, label, stop, progress, *, token=None):
    scheme, host, port, base_path = parse_server_url(config.server_url)
    auth = token if token is not None else _openlist_token(config, scheme, host, port, base_path, stop)
    remote_dir = normalize_remote_dir(remote_dir, label=f'{label}远端目录')
    auth_headers = {'Authorization': auth} if auth else {}

    if remote_dir != '/':
        try:
            _json_request(scheme, host, port, 'POST', f'{base_path}/api/fs/mkdir',
                          headers=auth_headers, payload={'path': remote_dir}, stop=stop)
        except OSError:
            pass

    remote_file = f'{remote_dir.rstrip("/")}/{package_path.name}'
    file_size = package_path.stat().st_size
    headers = {
        'File-Path': quote(remote_file, safe=''),
        'Content-Type': 'application/octet-stream',
        'Content-Length': str(file_size),
        'As-Task': 'true' if config.as_task else 'false',
    }
    if auth:
        headers['Authorization'] = auth

    conn = _open_connection(scheme, host, port, timeout=30)
    started = time.monotonic()
    last_report = 0.0
    buffer = memoryview(bytearray(_CHUNK_HTTP))
    try:
        progress(0, f'正在连接 OpenList（{label}）…')
        conn.putrequest('PUT', f'{base_path}/api/fs/put')
        for key, value in headers.items():
            conn.putheader(key, value)
        conn.endheaders()

        sent = 0
        with package_path.open('rb') as stream:
            while n := stream.readinto(buffer):
                _cancel(stop)
                conn.send(buffer[:n])
                sent += n
                now = time.monotonic()
                if now - last_report >= 0.12 or sent == file_size:
                    pct = sent * 100 / max(1, file_size)
                    progress(pct, f'正在上传至{label} · {_format_rate(sent, started)}')
                    last_report = now

        progress(100, f'已发送数据，等待{label}写入确认…')
        status, reason, raw = _await_response(conn, stop)
        try:
            payload = json.loads(raw.decode('utf-8', errors='replace')) if raw else {}
        except ValueError:
            payload = {}
        if not 200 <= status < 300 or (payload and payload.get('code', 200) != 200):
            detail = payload.get('message') or raw.decode('utf-8', errors='replace').strip()[:160] or f'HTTP {status} {reason}'
            raise UploadError(f'上传至{label}失败：{detail}')
        progress(100, f'{label}上传完成')
        return remote_file
    except (Cancelled, UploadError):
        raise
    except OSError as exc:
        raise UploadError(f'上传至{label}网络中断：{exc}') from exc
    finally:
        conn.close()


def _webdav_headers(config):
    if not config.username and not config.secret:
        return {}
    raw = f'{config.username}:{config.secret}'.encode('utf-8')
    return {'Authorization': 'Basic ' + b64encode(raw).decode('ascii')}


def _upload_webdav(package_path, config, remote_dir, label, stop, progress):
    scheme, host, port, base_path = parse_server_url(config.server_url)
    remote_dir = normalize_remote_dir(remote_dir, label=f'{label}远端目录')
    auth_headers = _webdav_headers(config)

    # Ensure WebDAV collection hierarchy exists (best-effort MKCOL).
    segments = [seg for seg in remote_dir.split('/') if seg]
    built = base_path
    for seg in segments:
        _cancel(stop)
        built = f'{built}/{quote(seg, safe="")}'
        conn = _open_connection(scheme, host, port, timeout=15)
        try:
            conn.request('MKCOL', built + '/', headers=auth_headers)
            _await_response(conn, stop, max_wait=20)
        except OSError:
            pass
        finally:
            conn.close()

    quoted_dir = '/'.join(quote(seg, safe='') for seg in segments)
    prefix = f'{base_path}/{quoted_dir}' if quoted_dir else base_path
    put_path = f'{prefix}/{quote(package_path.name, safe="")}' or f'/{quote(package_path.name, safe="")}'
    file_size = package_path.stat().st_size
    headers = {
        **auth_headers,
        'Content-Type': 'application/octet-stream',
        'Content-Length': str(file_size),
    }

    conn = _open_connection(scheme, host, port, timeout=30)
    started = time.monotonic()
    last_report = 0.0
    buffer = memoryview(bytearray(_CHUNK_HTTP))
    try:
        progress(0, f'正在连接 WebDAV（{label}）…')
        conn.putrequest('PUT', put_path)
        for key, value in headers.items():
            conn.putheader(key, value)
        conn.endheaders()

        sent = 0
        with package_path.open('rb') as stream:
            while n := stream.readinto(buffer):
                _cancel(stop)
                conn.send(buffer[:n])
                sent += n
                now = time.monotonic()
                if now - last_report >= 0.12 or sent == file_size:
                    pct = sent * 100 / max(1, file_size)
                    progress(pct, f'正在上传至{label} · {_format_rate(sent, started)}')
                    last_report = now

        progress(100, f'已发送数据，等待{label}写入确认…')
        status, reason, raw = _await_response(conn, stop)
        if status not in (200, 201, 204):
            detail = raw.decode('utf-8', errors='replace').strip()[:160] or f'HTTP {status} {reason}'
            raise UploadError(f'WebDAV 上传至{label}失败：{detail}')
        progress(100, f'{label}上传完成')
        return f'{remote_dir.rstrip("/")}/{package_path.name}'
    except (Cancelled, UploadError):
        raise
    except OSError as exc:
        raise UploadError(f'WebDAV 上传至{label}网络中断：{exc}') from exc
    finally:
        conn.close()


def test_upload_connection(config, targets=None):
    """Verify configured folders or remote endpoints before actual packing."""
    selected = tuple(targets) if targets is not None else (config.selected_targets() or ('baidu', 'mobile'))
    if config.method == 'folder':
        checked = []
        for key in selected:
            folder = config.folder_for(key)
            if folder is None:
                continue
            if _linked(folder) or not folder.is_dir():
                raise ValueError(f'{TARGETS[key]}目录不存在或不可用：{folder}')
            probe = folder / f'.multipack-probe-{uuid.uuid4().hex[:8]}.tmp'
            try:
                probe.write_bytes(b'ok')
            except OSError as exc:
                raise ValueError(f'{TARGETS[key]}目录无法写入：{exc}') from exc
            finally:
                try:
                    probe.unlink(missing_ok=True)
                except OSError:
                    pass
            checked.append(TARGETS[key])
        if not checked:
            raise ValueError('请至少填写一个网盘的本地自动备份目录。')
        return f'目录读写正常（{"、".join(checked)}）'

    scheme, host, port, base_path = parse_server_url(config.server_url)
    if config.method == 'openlist':
        token = _openlist_token(config, scheme, host, port, base_path)
        headers = {'Authorization': token} if token else {}
        status, reason, data = _json_request(scheme, host, port, 'GET', f'{base_path}/api/me', headers=headers)
        if status != 200 or data.get('code') != 200:
            detail = data.get('message') or f'HTTP {status} {reason}'
            raise ValueError(f'OpenList 鉴权失败：{detail}')
        checked = []
        for key in selected:
            remote = normalize_remote_dir(config.remote_for(key), label=f'{TARGETS[key]}远端目录')
            st, rs, info = _json_request(scheme, host, port, 'POST', f'{base_path}/api/fs/get',
                                         headers=headers, payload={'path': remote})
            if st != 200 or info.get('code') != 200:
                msg = info.get('message') or f'HTTP {st} {rs}'
                raise ValueError(f'{TARGETS[key]}远端路径 {remote} 不可用：{msg}')
            checked.append(f'{TARGETS[key]}({remote})')
        return f'OpenList 连接正常：{"、".join(checked)}'

    headers = {**_webdav_headers(config), 'Depth': '0'}
    checked = []
    for key in selected:
        remote = normalize_remote_dir(config.remote_for(key), label=f'{TARGETS[key]}远端目录')
        segments = '/'.join(quote(seg, safe='') for seg in remote.split('/') if seg)
        prop_path = (f'{base_path}/{segments}/' if segments else f'{base_path}/') or '/'
        conn = _open_connection(scheme, host, port, timeout=12)
        try:
            conn.request('PROPFIND', prop_path, headers=headers)
            resp = conn.getresponse()
            resp.read(65536)
            if resp.status not in (200, 207):
                raise ValueError(f'{TARGETS[key]} WebDAV 路径 {remote} 返回 HTTP {resp.status} {resp.reason}')
            checked.append(f'{TARGETS[key]}({remote})')
        except OSError as exc:
            raise ValueError(f'WebDAV 连接失败：{exc}') from exc
        finally:
            conn.close()
    return f'WebDAV 连接正常：{"、".join(checked)}'


def upload_package(package_path, config, stop, report, *, targets=None):
    """Upload or deliver a finished package to selected targets in order."""
    package_path = Path(package_path).absolute()
    if _linked(package_path) or not package_path.is_file():
        raise UploadError(f'找不到待上传的成品文件：{package_path.name}')
    selected = tuple(targets) if targets is not None else config.active_targets()
    if not selected:
        return ()
    try:
        validate_upload_ready(config, targets=selected)
    except ValueError as exc:
        raise UploadError(str(exc)) from exc

    completed = []
    token = None
    try:
        if config.method == 'openlist':
            scheme, host, port, base_path = parse_server_url(config.server_url)
            token = _openlist_token(config, scheme, host, port, base_path, stop)

        total = len(selected)
        for index, key in enumerate(selected, 1):
            _cancel(stop)
            label = TARGETS[key]
            progress = lambda pct, msg, idx=index: report(idx, total, pct, msg)
            if config.method == 'folder':
                _deliver_to_folder(package_path, config.folder_for(key), label, stop, progress)
            elif config.method == 'openlist':
                _upload_openlist(package_path, config, config.remote_for(key), label, stop, progress, token=token)
            elif config.method == 'webdav':
                _upload_webdav(package_path, config, config.remote_for(key), label, stop, progress)
            else:
                raise UploadError('不支持的上传方式。')
            completed.append(key)
        return tuple(completed)
    except Cancelled as exc:
        exc.completed = tuple(completed)
        raise
    except UploadError as exc:
        raise UploadError(str(exc), completed=completed) from None
