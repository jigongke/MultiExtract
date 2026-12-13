"""HTTPS update and feedback service for MultiExtract."""

import argparse
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
from threading import BoundedSemaphore
from urllib.parse import urlsplit
from uuid import UUID

from service_client import MAX_FEEDBACK_LOG_BYTES, validate_release, version_tuple
from ticket_store import TicketStore
import ticket_sync
from ticket_web import TicketWeb


INTERNAL_PATH = re.compile(
    r'/internal/([A-Za-z0-9_-]{43})/(MultiExtract-[0-9]+(?:\.[0-9]+){2}-internal-Windows-x64\.exe|SHA256SUMS\.txt)'
)


def _feedback(data):
    if not isinstance(data, dict):
        raise ValueError('invalid report')
    report_id, version, description, error = (data.get(k) for k in ('id', 'version', 'description', 'error'))
    if not isinstance(report_id, str) or str(UUID(report_id)) != report_id:
        raise ValueError('invalid report id')
    version_tuple(version)
    if not isinstance(description, str) or not 1 <= len(description.strip()) <= 4000:
        raise ValueError('invalid description')
    description.encode('utf-8')
    if error is not None and (not isinstance(error, str) or not re.fullmatch(r'ERR_[A-Z_0-9]{1,80}', error)):
        raise ValueError('invalid error code')
    log = data.get('log')
    if log is not None and (not isinstance(log, str) or not 1 <= len(log.encode('utf-8')) <= MAX_FEEDBACK_LOG_BYTES):
        raise ValueError('invalid feedback log')
    return report_id, version, description.strip(), error, log


class Service(ThreadingHTTPServer):
    def __init__(self, address, data_dir, tls=None):
        self.data_dir = data_dir
        self.tls = tls
        self.slots = BoundedSemaphore(32)
        self.tickets = ticket_sync.primary_store(data_dir)
        self.ticket_sync_verifier = None
        if self.tickets is None:
            with closing(self.connect()) as db, db:
                db.execute('''CREATE TABLE IF NOT EXISTS feedback (
                    id TEXT PRIMARY KEY, received TEXT NOT NULL, version TEXT NOT NULL,
                    description TEXT NOT NULL, error TEXT
                )''')
            self.tickets = TicketStore(self.connect)
            self.tickets.migrate()
            self.ticket_sync_verifier = ticket_sync.primary_verifier(data_dir)
        self.ticket_web = TicketWeb(self.tickets, data_dir)
        super().__init__(address, Handler)

    def connect(self):
        return sqlite3.connect(self.data_dir / 'feedback.sqlite3', timeout=5)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        socket = request
        try:
            request.settimeout(8)
            if self.tls:
                socket = self.tls.wrap_socket(request, server_side=True)
            super().process_request_thread(socket, address)
        except OSError:
            self.shutdown_request(socket)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def _respond(self, status, body):
        encoded = json.dumps(body, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(encoded)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(encoded)

    def log_request(self, code='-', size='-'):
        if getattr(self, 'path', '').startswith('/internal/'):
            self.log_message('"%s /internal/[redacted] %s" %s %s',
                             self.command, self.request_version, str(code), str(size))
        else:
            super().log_request(code, size)

    def _download_internal(self, path):
        match = INTERNAL_PATH.fullmatch(path)
        if not match:
            self._respond(404, {'error': 'not found'})
            return
        token, name = match.groups()
        asset = self.server.data_dir / 'internal' / token / name
        try:
            stream = asset.open('rb')
        except OSError:
            self._respond(404, {'error': 'not found'})
            return
        with stream:
            size = os.fstat(stream.fileno()).st_size
            start, stop = 0, size
            byte_range = self.headers.get('Range')
            if byte_range:
                bounds = re.fullmatch(r'bytes=(\d{1,20})-(\d{0,20})', byte_range)
                if bounds:
                    start = int(bounds[1])
                    if bounds[2]:
                        stop = min(size, int(bounds[2]) + 1)
                if not bounds or start >= stop:
                    self.send_response(416)
                    self.send_header('Content-Range', f'bytes */{size}')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
            self.send_response(206 if byte_range else 200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8' if name.endswith('.txt')
                             else 'application/octet-stream')
            self.send_header('Content-Length', str(stop - start))
            self.send_header('Accept-Ranges', 'bytes')
            if byte_range:
                self.send_header('Content-Range', f'bytes {start}-{stop - 1}/{size}')
            self.send_header('Content-Disposition', f'attachment; filename="{name}"')
            self.send_header('Cache-Control', 'private, no-store')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Robots-Tag', 'noindex, nofollow')
            self.end_headers()
            if self.command == 'GET':
                self.connection.settimeout(30)
                stream.seek(start)
                remaining = stop - start
                while remaining:
                    chunk = stream.read(min(128 * 1024, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)

    def do_HEAD(self):
        self._download_internal(urlsplit(self.path).path)

    def do_GET(self):
        location = urlsplit(self.path)
        path = location.path
        if path.startswith('/internal/'):
            self._download_internal(path)
            return
        if self.server.ticket_web.get(self, path, location.query):
            return
        if path != '/api/v1/update':
            self._respond(404, {'error': 'not found'})
            return
        try:
            text = (self.server.data_dir / 'release.json').read_text(encoding='utf-8')
            release = validate_release(json.loads(text))
        except FileNotFoundError:
            release = None
        except (OSError, ValueError, AttributeError):
            self._respond(503, {'error': 'release unavailable'})
            return
        self._respond(200, {'release': release})

    def do_POST(self):
        path = urlsplit(self.path).path
        if path == ticket_sync.PATH:
            self._ticket_store()
            return
        if self.server.ticket_web.post(self, path):
            return
        if path != '/api/v1/feedback':
            self._respond(404, {'error': 'not found'})
            return
        if self.headers.get_content_type() != 'application/json' or self.headers.get('Transfer-Encoding'):
            self._respond(415, {'error': 'expected JSON'})
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 1 <= length <= 1024 * 1024:
                self._respond(413, {'error': 'invalid body size'})
                return
            report_id, version, description, error, log = _feedback(json.loads(self.rfile.read(length)))
        except (ValueError, TimeoutError):
            self._respond(400, {'error': 'invalid feedback'})
            return
        try:
            ticket = self.server.tickets.submit(report_id, version, description, error, log)
        except sqlite3.Error:
            self._respond(503, {'error': 'feedback unavailable'})
            return
        if ticket is None:
            self._respond(409, {'error': 'report id already used'})
            return
        self._respond(201, {'id': report_id, 'ticket': ticket})

    def _ticket_store(self):
        if not ticket_sync.authorized(self.headers.get('Authorization', ''), self.server.ticket_sync_verifier):
            self._respond(404, {'error': 'not found'})
            return
        if self.headers.get_content_type() != 'application/json' or self.headers.get('Transfer-Encoding'):
            self._respond(415, {'error': 'expected JSON'})
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 1 <= length <= ticket_sync.MAX_REQUEST:
                self._respond(413, {'error': 'invalid body size'})
                return
            data = json.loads(self.rfile.read(length))
            result = ticket_sync.dispatch(self.server.tickets, data)
        except (ValueError, TypeError):
            self._respond(422, {'error': 'invalid ticket store request'})
        except (sqlite3.Error, TimeoutError):
            self._respond(503, {'error': 'ticket store unavailable'})
        else:
            self._respond(200, {'result': result})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    serve = commands.add_parser('serve')
    serve.add_argument('--port', type=int, default=8789)
    serve.add_argument('--listen', choices=('127.0.0.1', '0.0.0.0'), default='127.0.0.1')
    serve.add_argument('--cert', type=Path)
    serve.add_argument('--key', type=Path)
    publish = commands.add_parser('publish')
    publish.add_argument('version')
    publish.add_argument('url')
    publish.add_argument('--notes', default='')
    commands.add_parser('feedback')
    args = parser.parse_args()

    os.umask(0o077)
    args.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.command == 'serve':
        if bool(args.cert) != bool(args.key) or (args.listen != '127.0.0.1' and not args.cert):
            serve.error('Direct public service requires both --cert and --key')
        tls = None
        if args.cert:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(args.cert, args.key)
        with Service((args.listen, args.port), args.data_dir, tls) as service:
            service.serve_forever()
    elif args.command == 'publish':
        release = validate_release({'version': args.version, 'url': args.url, 'notes': args.notes})
        pending = args.data_dir / 'release.json.new'
        pending.write_text(json.dumps(release, ensure_ascii=False), encoding='utf-8')
        pending.replace(args.data_dir / 'release.json')
    else:
        with closing(sqlite3.connect(args.data_dir / 'feedback.sqlite3')) as db:
            db.row_factory = sqlite3.Row
            for row in db.execute('SELECT * FROM feedback ORDER BY received DESC, id'):
                print(json.dumps(dict(row), ensure_ascii=False))


if __name__ == '__main__':
    main()
