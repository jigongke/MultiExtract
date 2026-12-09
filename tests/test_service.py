from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import re
from secrets import token_urlsafe
import tempfile
from threading import Thread
import unittest
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, urlopen
from uuid import uuid4

from service_client import _NoRedirect, check_update, send_feedback
from service_server import Service


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.server = self.enterContext(Service(('127.0.0.1', 0), self.directory))
        self.url = f'http://127.0.0.1:{self.server.server_port}'
        self.thread = Thread(target=self.server.serve_forever, kwargs={'poll_interval': .01})
        self.thread.start()
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.shutdown)

    def test_update_checks_version_and_download_origin(self):
        self.assertIsNone(check_update(self.url, '3.5.18'))
        release = {'version': '3.5.20', 'url': f'{self.url}/download/test.exe', 'notes': '内部测试'}
        file = self.directory / 'release.json'
        file.write_text(json.dumps(release), encoding='utf-8')
        self.assertEqual(check_update(self.url, '3.5.18'), release)
        self.assertIsNone(check_update(self.url, '3.5.20'))
        self.assertIsNone(check_update(self.url, '3.5.90'))
        file.write_text(json.dumps(dict(release, url='https://unrelated.invalid/test.exe')), encoding='utf-8')
        with self.assertRaises(ValueError):
            check_update(self.url, '3.5.18')

    def test_feedback_acknowledges_id_and_deduplicates_retries(self):
        item = {'id': str(uuid4()), 'version': '3.5.18', 'description': '测试复现步骤', 'error': 'ERR_FILE_LOCKED'}
        number = send_feedback(self.url, item)
        self.assertRegex(number, r'^ME(?:-[0-9A-F]{6}){4}$')
        self.assertEqual(send_feedback(self.url, item), number)
        with self.assertRaises(HTTPError) as exc:
            send_feedback(self.url, dict(item, description='different'))
        self.assertEqual(exc.exception.code, 409)
        with closing(self.server.connect()) as db:
            rows = db.execute('SELECT description, error FROM feedback').fetchall()
        self.assertEqual(rows, [(item['description'], item['error'])])

    def test_existing_feedback_keeps_original_lookup_code(self):
        report_id = str(uuid4())
        with closing(self.server.connect()) as db, db:
            db.execute('INSERT INTO feedback VALUES (?, ?, ?, ?, ?)',
                       (report_id, '2026-12-09T12:00:00+00:00', '3.5.18', '旧版反馈', None))
        self.server.tickets.migrate()
        record = self.server.tickets.lookup(report_id)
        self.assertEqual(record['description'], '旧版反馈')
        self.assertFalse(record['published'])
        self.server.tickets.migrate()
        self.assertEqual(self.server.tickets.lookup(report_id)['code'], record['code'])

    def test_staff_can_close_and_publish_summary_without_exposing_private_details(self):
        def get(path, cookie=''):
            with urlopen(Request(self.url + path, headers={'Cookie': cookie}), timeout=3) as response:
                return response.read().decode('utf-8')

        def post(path, fields, cookie='', *, redirect=False):
            wire = urlencode(fields).encode('ascii')
            req = Request(self.url + path, data=wire, headers={'Cookie': cookie})
            if redirect:
                with self.assertRaises(HTTPError) as result:
                    build_opener(_NoRedirect()).open(req, timeout=3)
                self.assertEqual(result.exception.code, 303)
                return result.exception.headers
            with urlopen(req, timeout=3) as response:
                return response.read().decode('utf-8')

        password = token_urlsafe(24)
        (self.directory / 'ticket-admin.sha256').write_text(sha256(password.encode()).hexdigest(),
                                                          encoding='ascii')
        raw = '原始描述 <script>测试</script>'
        item = {'id': str(uuid4()), 'version': '3.5.18', 'description': raw, 'error': 'ERR_FILE_LOCKED'}
        code = send_feedback(self.url, item)
        self.assertNotIn('原始描述', get('/tickets'))
        login = get('/admin/tickets')
        self.assertIn('工单管理登录', login)
        self.assertNotIn('原始描述', login)
        private = post('/tickets/lookup', {'number': item['id']})
        self.assertIn('待处理', private)
        self.assertIn('原始描述 &lt;script&gt;', private)
        self.assertNotIn('<script>', private)
        self.assertIn(code, private)
        headers = post('/admin/tickets', {'password': password}, redirect=True)
        cookie = headers['Set-Cookie'].split(';', 1)[0]
        self.assertIn('HttpOnly; Secure; SameSite=Strict', headers['Set-Cookie'])
        dashboard = get('/admin/tickets', cookie)
        detail = re.search(r'href="(/admin/tickets/\d+)"', dashboard)[1]
        with self.assertRaises(HTTPError) as denied:
            post(detail, {'state': 'closed', 'csrf': '错误'}, cookie)
        self.assertEqual(denied.exception.code, 403)
        page = get(detail, cookie)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]
        self.assertIn('ERR_FILE_LOCKED', page)
        post(detail, {'state': 'in_progress', 'csrf': csrf}, cookie, redirect=True)
        self.assertIn('处理中', post('/tickets/lookup', {'number': code}))
        post(detail, {'state': 'closed', 'reply': '仅给提交者的处理回复',
                      'title': '公开标题', 'summary': '公开摘要', 'published': '1', 'csrf': csrf},
             cookie, redirect=True)
        public = get('/tickets')
        for text in ('公开标题', '公开摘要', '已关闭'):
            self.assertIn(text, public)
        for text in ('原始描述', '仅给提交者', code, item['id'], 'ERR_FILE_LOCKED'):
            self.assertNotIn(text, public)
        self.assertIn('仅给提交者的处理回复', post('/tickets/lookup', {'number': code}))

    def test_internal_binary_requires_its_link_and_keeps_update_feed_empty(self):
        token = token_urlsafe(32)
        directory = self.directory / 'internal' / token
        directory.mkdir(parents=True)
        name = 'MultiExtract-3.5.18-internal-Windows-x64.exe'
        (directory / name).write_bytes(b'fixture')
        link = f'{self.url}/internal/{token}/{name}'
        with urlopen(Request(link, method='HEAD'), timeout=3) as response:
            self.assertEqual(response.headers['Content-Length'], '7')
            self.assertEqual(response.headers['Content-Disposition'], f'attachment; filename="{name}"')
            self.assertEqual(response.read(), b'')
        with urlopen(link, timeout=3) as response:
            self.assertEqual(response.read(), b'fixture')
        with urlopen(Request(link, headers={'Range': 'bytes=2-4'}), timeout=3) as response:
            self.assertEqual(response.status, 206)
            self.assertEqual(response.headers['Content-Range'], 'bytes 2-4/7')
            self.assertEqual(response.read(), b'xtu')
        with self.assertRaises(HTTPError) as exc:
            urlopen(Request(link, headers={'Range': 'bytes=9-'}), timeout=3)
        self.assertEqual(exc.exception.code, 416)
        for path in (f'internal/{token_urlsafe(32)}/{name}', f'internal/{token}/feedback.sqlite3',
                     f'internal/{token}/', f'internal/{name}'):
            with self.subTest(path=path), self.assertRaises(HTTPError) as exc:
                urlopen(f'{self.url}/{path}', timeout=3)
            self.assertEqual(exc.exception.code, 404)
        self.assertIsNone(check_update(self.url, '3.5.17'))
