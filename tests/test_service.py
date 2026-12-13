from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from secrets import token_urlsafe
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, urlopen
from uuid import uuid4

from service_client import (MAX_FEEDBACK_LOG_BYTES, _NoRedirect, check_update, feedback_log_text,
                            feedback_service_url, send_feedback, service_url)
from service_server import Service
import ticket_sync


class ServiceUrlTests(unittest.TestCase):
    def test_feedback_can_use_a_distinct_origin_with_legacy_and_environment_fallbacks(self):
        update = 'https://updates.example.com'
        feedback = 'https://feedback.example.com'
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, clear=True):
            directory = Path(temp)
            (directory / 'service-url.txt').write_text(update, encoding='utf-8')
            self.assertEqual(feedback_service_url(directory), update)
            (directory / 'feedback-url.txt').write_text(feedback, encoding='utf-8')
            self.assertEqual(service_url(directory), update)
            self.assertEqual(feedback_service_url(directory), feedback)
            os.environ['MULTIEXTRACT_SERVICE_URL'] = 'http://127.0.0.1:8789'
            self.assertEqual(feedback_service_url(directory), 'http://127.0.0.1:8789')
            os.environ['MULTIEXTRACT_FEEDBACK_URL'] = 'http://127.0.0.1:8790'
            self.assertEqual(feedback_service_url(directory), 'http://127.0.0.1:8790')
            os.environ['MULTIEXTRACT_FEEDBACK_URL'] = 'http://feedback.example.com'
            self.assertEqual(feedback_service_url(directory), '')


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
        item = {'id': str(uuid4()), 'version': '3.5.18', 'description': '测试复现步骤', 'error': 'ERR_FILE_LOCKED',
                'log': '本次任务日志'}
        number = send_feedback(self.url, item)
        self.assertRegex(number, r'^ME(?:-[0-9A-F]{6}){4}$')
        self.assertEqual(send_feedback(self.url, item), number)
        with self.assertRaises(HTTPError) as exc:
            send_feedback(self.url, dict(item, log='different'))
        self.assertEqual(exc.exception.code, 409)
        with closing(self.server.connect()) as db:
            rows = db.execute('SELECT description, error FROM feedback').fetchall()
            attachments = db.execute('SELECT feedback_id, content FROM feedback_logs').fetchall()
        self.assertEqual(rows, [(item['description'], item['error'])])
        self.assertEqual(attachments, [(item['id'], item['log'])])

    def test_both_ticket_sites_get_the_same_number_attachments_and_staff_edits(self):
        token = 'ab' * 32
        self.server.ticket_sync_verifier = sha256(token.encode()).hexdigest()
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / 'ticket-primary.json').write_text(json.dumps({'url': self.url, 'token': token}),
                                                       encoding='utf-8')
        secondary = self.enterContext(Service(('127.0.0.1', 0), directory))
        thread = Thread(target=secondary.serve_forever, kwargs={'poll_interval': .01})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(secondary.shutdown)
        secondary_url = f'http://127.0.0.1:{secondary.server_port}'

        first = {'id': str(uuid4()), 'version': '3.6.8', 'description': 'primary', 'error': None}
        second = dict(first, id=str(uuid4()), description='secondary', log='private attachment')
        first_code = send_feedback(self.url, first)
        second_code = send_feedback(secondary_url, second)
        self.assertEqual(send_feedback(self.url, second), second_code)
        self.assertEqual(secondary.tickets.lookup(first_code)['description'], 'primary')
        self.assertEqual(self.server.tickets.lookup(second_code)['description'], 'secondary')
        self.assertEqual(secondary.tickets.get_log(second['id']), 'private attachment')
        self.assertFalse((directory / 'feedback.sqlite3').exists())

        number = self.server.tickets.lookup(second_code)['number']
        self.assertTrue(secondary.tickets.update(number, 'in_progress', 'from secondary', '', '', False))
        self.assertEqual(self.server.tickets.get(number)['reply'], 'from secondary')
        self.assertTrue(self.server.tickets.update(number, 'closed', 'from primary', '', '', False))
        self.assertEqual(secondary.tickets.get(number)['reply'], 'from primary')
        with self.assertRaises(ValueError):
            secondary.tickets.update(number, 'invalid', '', '', '', False)
        request = Request(self.url + ticket_sync.PATH, data=b'{}',
                          headers={'Content-Type': 'application/json'})
        with self.assertRaises(HTTPError) as denied:
            urlopen(request, timeout=3)
        self.assertEqual(denied.exception.code, 404)

    def test_feedback_log_limits_utf8_size_and_retains_the_end(self):
        log = feedback_log_text('×日志\n' * 30000 + 'ERR_EXTRACT_FAILED')
        self.assertIn('日志过长', log)
        self.assertTrue(log.endswith('ERR_EXTRACT_FAILED'))
        self.assertLessEqual(len(log.encode('utf-8')), MAX_FEEDBACK_LOG_BYTES)
        item = {'id': str(uuid4()), 'version': '3.6.5', 'description': '包含较长日志'}
        send_feedback(self.url, dict(item, log=log))
        self.assertEqual(self.server.tickets.get_log(item['id']), log)
        oversized = dict(item, id=str(uuid4()), log='x' * (MAX_FEEDBACK_LOG_BYTES + 1))
        with self.assertRaises(HTTPError) as denied:
            send_feedback(self.url, oversized)
        self.assertEqual(denied.exception.code, 400)
        self.assertIsNone(self.server.tickets.lookup(oversized['id']))

    def test_existing_feedback_keeps_original_lookup_code(self):
        report_id = str(uuid4())
        with closing(self.server.connect()) as db, db:
            db.execute('INSERT INTO feedback VALUES (?, ?, ?, ?, ?)',
                       (report_id, '2026-12-09T12:00:00+00:00', '3.5.18', '旧版反馈', None))
        self.server.tickets.migrate()
        record = self.server.tickets.lookup(report_id)
        self.assertEqual(record['description'], '旧版反馈')
        self.assertFalse(record['published'])
        self.assertIsNone(self.server.tickets.get_log(report_id))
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
        item = {'id': str(uuid4()), 'version': '3.5.18', 'description': raw, 'error': 'ERR_FILE_LOCKED',
                'log': '私有任务日志 <script>附件</script>'}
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
        self.assertNotIn('私有任务日志', get(detail))
        self.assertNotIn('私有任务日志', private)
        with self.assertRaises(HTTPError) as denied:
            post(detail, {'state': 'closed', 'csrf': '错误'}, cookie)
        self.assertEqual(denied.exception.code, 403)
        page = get(detail, cookie)
        self.assertIn('私有任务日志 &lt;script&gt;附件&lt;/script&gt;', page)
        self.assertNotIn('<script>', page)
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
        for text in ('原始描述', '仅给提交者', code, item['id'], 'ERR_FILE_LOCKED', '私有任务日志'):
            self.assertNotIn(text, public)
        lookup = post('/tickets/lookup', {'number': code})
        self.assertIn('仅给提交者的处理回复', lookup)
        self.assertNotIn('私有任务日志', lookup)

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
