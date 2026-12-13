"""Allow two ticket front ends to share one authoritative SQLite ticket store."""

from hashlib import sha256
from hmac import compare_digest
import json
import re
import sqlite3
from urllib.error import HTTPError
from urllib.request import Request, build_opener

from service_client import _NoRedirect, _url


PATH = '/api/v1/ticket-store'
MAX_REQUEST = 1024 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
TOKEN = re.compile(r'[0-9a-f]{64}')


def authorized(header, verifier):
    return (verifier is not None and header.startswith('Bearer ')
            and TOKEN.fullmatch(header[7:]) is not None
            and compare_digest(sha256(header[7:].encode('ascii')).hexdigest(), verifier))


def primary_store(data_dir):
    try:
        config = json.loads((data_dir / 'ticket-primary.json').read_text(encoding='utf-8'))
    except FileNotFoundError:
        return None
    return RemoteTicketStore(config['url'], config['token'])


def primary_verifier(data_dir):
    try:
        verifier = (data_dir / 'ticket-sync.sha256').read_text(encoding='ascii').strip()
    except FileNotFoundError:
        return None
    if not TOKEN.fullmatch(verifier):
        raise ValueError('Invalid ticket store verifier')
    return verifier


def dispatch(store, message):
    actions = {
        'submit': (5, store.submit),
        'lookup': (1, store.lookup),
        'get': (1, store.get),
        'get_log': (1, store.get_log),
        'list': (2, lambda page, public: store.list(page, public=public)),
        'update': (6, store.update),
    }
    if not isinstance(message, dict):
        raise ValueError('Invalid ticket store request')
    operation, args = message.get('operation'), message.get('args')
    if not isinstance(operation, str) or operation not in actions or not isinstance(args, list):
        raise ValueError('Invalid ticket store request')
    length, apply = actions[operation]
    if len(args) != length:
        raise ValueError('Invalid ticket store request')
    result = apply(*args)
    if isinstance(result, sqlite3.Row):
        return dict(result)
    if operation == 'list':
        return [dict(row) for row in result]
    return result


class RemoteTicketStore:
    def __init__(self, url, token):
        parsed = _url(url)
        if parsed.path not in ('', '/') or parsed.query or not TOKEN.fullmatch(token):
            raise ValueError('Invalid primary ticket store configuration')
        self.endpoint = url.rstrip('/') + PATH
        self.headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                        'User-Agent': 'MultiExtract-Ticket-Store/1.0'}

    def _call(self, operation, *args):
        data = json.dumps({'operation': operation, 'args': args}, ensure_ascii=False).encode()
        request = Request(self.endpoint, data=data, headers=self.headers)
        try:
            with build_opener(_NoRedirect()).open(request, timeout=3) as response:
                result = response.read(MAX_RESPONSE + 1)
            if len(result) > MAX_RESPONSE:
                raise ValueError('Ticket response too large')
            return json.loads(result)['result']
        except HTTPError as error:
            if error.code == 422 and operation == 'update':
                raise ValueError('请填写有效的状态和字段。公开工单需要公开标题。') from error
            raise sqlite3.OperationalError('Primary ticket store unavailable') from error
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise sqlite3.OperationalError('Primary ticket store unavailable') from error

    def submit(self, report_id, version, description, error, log=None):
        return self._call('submit', report_id, version, description, error, log)

    def lookup(self, code):
        return self._call('lookup', code)

    def get(self, number):
        return self._call('get', number)

    def get_log(self, feedback_id):
        return self._call('get_log', feedback_id)

    def list(self, page, *, public=False):
        return self._call('list', page, public)

    def update(self, number, state, reply, title, summary, published):
        return self._call('update', number, state, reply, title, summary, published)
