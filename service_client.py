"""Network client for update notices and explicitly submitted bug reports."""

import ipaddress
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


MAX_FEEDBACK_LOG_BYTES = 128 * 1024


def feedback_log_text(text):
    encoded = text.encode('utf-8', errors='replace')
    if len(encoded) <= MAX_FEEDBACK_LOG_BYTES:
        return encoded.decode('utf-8')
    marker = '［日志过长，以下为末尾部分］\n'
    tail_size = MAX_FEEDBACK_LOG_BYTES - len(marker.encode('utf-8'))
    return marker + encoded[-tail_size:].decode('utf-8', errors='ignore')


def _url(url):
    parts = urlsplit(url)
    if parts.username or parts.password or not parts.hostname or parts.fragment:
        raise ValueError('服务链接无效')
    if parts.scheme == 'https':
        return parts
    try:
        local = ipaddress.ip_address(parts.hostname).is_loopback
    except ValueError:
        local = parts.hostname == 'localhost'
    if parts.scheme != 'http' or not local:
        raise ValueError('服务地址需要 HTTPS')
    return parts


def _configured_url(resource_dir, variable, filename, fallback=''):
    text = os.environ.get(variable)
    try:
        if text is None:
            text = (Path(resource_dir) / filename).read_text(encoding='utf-8')
        text = text.strip().rstrip('/')
        parts = _url(text)
        return text if not parts.query else ''
    except FileNotFoundError:
        return fallback
    except (OSError, ValueError):
        return ''


def service_url(resource_dir):
    return _configured_url(resource_dir, 'MULTIEXTRACT_SERVICE_URL', 'service-url.txt')


def feedback_service_url(resource_dir):
    legacy_url = service_url(resource_dir)
    if 'MULTIEXTRACT_SERVICE_URL' in os.environ and 'MULTIEXTRACT_FEEDBACK_URL' not in os.environ:
        return legacy_url
    return _configured_url(resource_dir, 'MULTIEXTRACT_FEEDBACK_URL', 'feedback-url.txt', legacy_url)


def version_tuple(version):
    if not isinstance(version, str) or not re.fullmatch(r'[0-9]{1,6}(?:\.[0-9]{1,6}){2}', version):
        raise ValueError('版本号格式无效')
    return tuple(map(int, version.split('.')))


def validate_release(release, base_url=None):
    version, link, notes = (release.get(key) for key in ('version', 'url', 'notes'))
    version_tuple(version)
    if not isinstance(link, str) or len(link) > 2048 or any(char.isspace() for char in link) or '\\' in link:
        raise ValueError('下载链接无效')
    location = _url(link)
    github_release = (location.hostname == 'github.com' and location.port in (None, 443)
                      and location.path.startswith('/jigongke/MultiExtract/releases/'))
    if base_url and not github_release and location.netloc != _url(base_url).netloc:
        raise ValueError('下载链接必须来自更新服务器或项目发布页')
    if not isinstance(notes, str) or len(notes) > 3000:
        raise ValueError('更新说明格式无效')
    return {'version': version, 'url': link, 'notes': notes}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _request(base_url, route, data=None):
    _url(base_url)
    body = None if data is None else json.dumps(data, ensure_ascii=False).encode('utf-8')
    headers = {'Accept': 'application/json', 'User-Agent': 'MultiExtract-Client/1.0'}
    if body is not None:
        headers['Content-Type'] = 'application/json; charset=utf-8'
    request = Request(base_url + route, data=body, headers=headers)
    with build_opener(_NoRedirect()).open(request, timeout=6) as response:
        body = response.read(32769)
    if len(body) > 32768:
        raise ValueError('服务器响应过大')
    result = json.loads(body)
    if not isinstance(result, dict):
        raise ValueError('服务器响应格式无效')
    return result


def check_update(base_url, installed):
    response = _request(base_url, '/api/v1/update')
    if 'release' not in response:
        raise ValueError('服务器响应格式无效')
    release = response['release']
    if release is None:
        return None
    if not isinstance(release, dict):
        raise ValueError('服务器响应格式无效')
    release = validate_release(release, base_url)
    return release if version_tuple(release['version']) > version_tuple(installed) else None


def send_feedback(base_url, feedback):
    response = _request(base_url, '/api/v1/feedback', feedback)
    if response.get('id') != feedback['id']:
        raise ValueError('服务器未确认收到反馈')
    ticket = response.get('ticket', response['id'])
    if not isinstance(ticket, str) or (ticket != response['id']
            and not re.fullmatch(r'ME(?:-[0-9A-F]{6}){4}', ticket)):
        raise ValueError('服务器返回的查询编号无效')
    return ticket
