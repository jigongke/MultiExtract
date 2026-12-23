"""Tests for MultiPack post-pack cloud delivery (Folder drop, OpenList, WebDAV, and GUI retry)."""

from base64 import b64encode
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
from threading import Event, Thread
import tkinter as tk
import unittest
from unittest.mock import Mock, patch
from urllib.parse import unquote

from multipack import MultiPack
from multipack_core import Cancelled
from multipack_upload import (
    UploadConfig, UploadError, load_upload_config, normalize_remote_dir, parse_server_url,
    save_upload_config, split_archive_name, test_upload_connection, upload_package,
    validate_upload_ready,
)


class _MockCloudHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _json(self, status, payload):
        raw = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == '/api/me':
            if self.headers.get('Authorization') != self.server.expected_token:
                self._json(200, {'code': 401, 'message': 'token invalid'})
            else:
                self._json(200, {'code': 200, 'data': {'username': 'admin'}})
            return
        self._json(404, {'code': 404, 'message': 'not found'})

    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        data = json.loads(self.rfile.read(length).decode('utf-8')) if length else {}
        if self.path == '/api/auth/login':
            if data == {'username': 'admin', 'password': 'secret-password'}:
                self._json(200, {'code': 200, 'data': {'token': self.server.expected_token}})
            else:
                self._json(200, {'code': 400, 'message': 'password is incorrect'})
            return
        if self.headers.get('Authorization') != self.server.expected_token:
            self._json(200, {'code': 401, 'message': 'unauthorized'})
            return
        if self.path == '/api/fs/get':
            if data.get('path') in self.server.valid_dirs:
                self._json(200, {'code': 200, 'data': {'is_dir': True}})
            else:
                self._json(200, {'code': 500, 'message': 'object not found'})
            return
        if self.path == '/api/fs/mkdir':
            self.server.mkdirs.append(data.get('path'))
            self._json(200, {'code': 200, 'message': 'success'})
            return
        self._json(404, {'code': 404, 'message': 'not found'})

    def do_PROPFIND(self):
        if self.headers.get('Authorization') != self.server.basic_auth:
            self.send_response(401)
            self.end_headers()
            return
        decoded = unquote(self.path).rstrip('/')
        if decoded in self.server.valid_dirs:
            self.send_response(207)
        else:
            self.send_response(404)
        self.end_headers()

    def do_MKCOL(self):
        if self.headers.get('Authorization') != self.server.basic_auth:
            self.send_response(401)
            self.end_headers()
            return
        self.server.mkdirs.append(unquote(self.path).rstrip('/'))
        self.send_response(201)
        self.end_headers()

    def do_PUT(self):
        length = int(self.headers.get('Content-Length', '0'))
        body = self.rfile.read(length)
        if self.path == '/api/fs/put':
            if self.headers.get('Authorization') != self.server.expected_token:
                self._json(200, {'code': 401, 'message': 'unauthorized'})
                return
            file_path = unquote(self.headers.get('File-Path', ''))
            if file_path in self.server.fail_paths:
                self._json(200, {'code': 500, 'message': 'driver token expired'})
                return
            self.server.uploads[file_path] = (body, self.headers.get('As-Task'))
            self._json(200, {'code': 200, 'message': 'success'})
            return
        if self.headers.get('Authorization') != self.server.basic_auth:
            self.send_response(401)
            self.end_headers()
            return
        decoded = unquote(self.path)
        self.server.uploads[decoded] = (body, None)
        self.send_response(201)
        self.end_headers()


class UploadConfigAndFolderTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stop = Event()
        self.dpapi = self.enterContext(patch('multipack_upload._dpapi', side_effect=lambda b, **_: b[::-1]))

    def test_config_round_trip_encrypts_secrets_with_dpapi(self):
        cfg_file = self.root / 'upload-config.dpapi'
        cfg = UploadConfig(
            method='openlist',
            auto_upload=True,
            baidu_enabled=True,
            mobile_enabled=True,
            baidu_folder=self.root / 'baidu',
            mobile_folder=self.root / 'mobile',
            server_url='http://127.0.0.1:5244/',
            username='admin',
            secret='super-secret-token',
            baidu_remote='/百度网盘/发布/',
            mobile_remote='/移动云盘/发布',
            as_task=True,
        )
        save_upload_config(cfg, cfg_file)
        self.assertNotIn(b'super-secret-token', cfg_file.read_bytes())
        loaded = load_upload_config(cfg_file)
        self.assertTrue(loaded.auto_upload)
        self.assertEqual(loaded.active_targets(), ('baidu', 'mobile'))
        self.assertEqual(replace(loaded, auto_upload=False).active_targets(), ())
        self.assertEqual(loaded.server_url, 'http://127.0.0.1:5244')
        self.assertEqual(loaded.baidu_remote, '/百度网盘/发布')
        self.assertEqual(loaded.mobile_remote, '/移动云盘/发布')
        self.assertEqual(loaded.secret, 'super-secret-token')
        self.assertTrue(loaded.as_task)

    def test_validation_blocks_saving_package_directly_inside_backup_folder(self):
        baidu = self.root / 'BaiduSync'
        baidu.mkdir()
        cfg = UploadConfig(method='folder', auto_upload=True, baidu_enabled=True, mobile_enabled=False, baidu_folder=baidu)
        with self.assertRaisesRegex(ValueError, '不能直接设在百度网盘自动备份目录内'):
            validate_upload_ready(cfg, baidu / 'sub' / '567.mp4.enc')
        validate_upload_ready(cfg, self.root / 'out' / '567.mp4.enc')

        for bad_url in ('', 'ftp://127.0.0.1', 'http://user:pw@127.0.0.1:5244', 'http://127.0.0.1:5244?a=1'):
            with self.subTest(bad_url=bad_url), self.assertRaises(ValueError):
                parse_server_url(bad_url)
        with self.assertRaises(ValueError):
            normalize_remote_dir('/百度网盘/../etc')

    def test_folder_delivery_uses_hardlink_and_handles_name_collisions(self):
        package = self.root / '12-19-5407.mp4.enc'
        payload = b'encrypted-archive-payload' * 1024
        package.write_bytes(payload)
        baidu = self.root / 'baidu_backup'
        mobile = self.root / 'mobile_backup'
        baidu.mkdir()
        mobile.mkdir()

        cfg = UploadConfig(
            method='folder',
            auto_upload=True,
            baidu_enabled=True,
            mobile_enabled=True,
            baidu_folder=baidu,
            mobile_folder=mobile,
        )
        self.assertIn('百度网盘', test_upload_connection(cfg))
        done = upload_package(package, cfg, self.stop, Mock())
        self.assertEqual(done, ('baidu', 'mobile'))
        b_file = baidu / package.name
        m_file = mobile / package.name
        self.assertEqual(b_file.read_bytes(), payload)
        self.assertEqual(m_file.read_bytes(), payload)
        self.assertTrue(os.path.samefile(package, b_file))
        self.assertTrue(os.path.samefile(package, m_file))

        # Different file with same name does not overwrite existing backup; preserves .mp4.enc suffix.
        other_dir = self.root / 'second_build'
        other_dir.mkdir()
        second_pkg = other_dir / '12-19-5407.mp4.enc'
        second_pkg.write_bytes(b'new-version')
        upload_package(second_pkg, replace(cfg, mobile_enabled=False), self.stop, Mock())
        collided = baidu / '12-19-5407 (1).mp4.enc'
        self.assertTrue(collided.is_file())
        self.assertEqual(collided.read_bytes(), b'new-version')
        self.assertEqual(b_file.read_bytes(), payload)
        self.assertEqual(split_archive_name('a.b.mp4.enc'), ('a.b', '.mp4.enc'))

    def test_cross_volume_fallback_stages_atomically_and_cleans_up_on_cancel(self):
        package = self.root / 'cross.mp4.enc'
        payload = os.urandom(3 * 1024 * 1024)
        package.write_bytes(payload)
        baidu = self.root / 'xvol_baidu'
        baidu.mkdir()
        stage = self.root / 'staging'
        cfg = UploadConfig(method='folder', auto_upload=True, baidu_enabled=True, mobile_enabled=False, baidu_folder=baidu)

        exdev = OSError(18, 'Cross-device link')
        exdev.winerror = 17
        with patch('multipack_upload.os.link', side_effect=exdev), \
             patch('multipack_upload.upload_staging_dir', return_value=stage):
            upload_package(package, cfg, self.stop, Mock())
            self.assertEqual((baidu / 'cross.mp4.enc').read_bytes(), payload)
            self.assertEqual(list(baidu.glob('*.part')), [])
            self.assertEqual(list(stage.glob('*.part')), [])

            # Cancel mid-copy cleans up temporary .part file.
            second = self.root / 'cancel.mp4.enc'
            second.write_bytes(payload)
            cancel_stop = Event()
            with self.assertRaises(Cancelled):
                upload_package(second, cfg, cancel_stop, lambda *_a: cancel_stop.set())
            self.assertFalse((baidu / 'cancel.mp4.enc').exists())
            self.assertEqual(list(baidu.glob('*.part')), [])
            self.assertEqual(list(stage.glob('*.part')), [])


class OpenListAndWebDavTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stop = Event()
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), _MockCloudHandler)
        self.server.expected_token = 'jwt-openlist-token'
        self.server.basic_auth = 'Basic ' + b64encode(b'davuser:davpass').decode('ascii')
        self.server.valid_dirs = {'/百度网盘', '/移动云盘', '/dav/百度网盘', '/dav/移动云盘'}
        self.server.uploads = {}
        self.server.mkdirs = []
        self.server.fail_paths = set()
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base_url = f'http://127.0.0.1:{self.server.server_port}'
        self.package = self.root / '测试包-567.mp4.enc'
        self.payload = os.urandom(600 * 1024)
        self.package.write_bytes(self.payload)

    def test_openlist_login_probe_upload_and_partial_retry(self):
        cfg = UploadConfig(
            method='openlist',
            auto_upload=True,
            baidu_enabled=True,
            mobile_enabled=True,
            server_url=self.base_url,
            username='admin',
            secret='secret-password',
            baidu_remote='/百度网盘',
            mobile_remote='/移动云盘',
            as_task=True,
        )
        self.assertIn('OpenList 连接正常', test_upload_connection(cfg))

        # Fail Mobile Cloud on first attempt; Baidu succeeds and is recorded in exc.completed.
        self.server.fail_paths.add(f'/移动云盘/{self.package.name}')
        with self.assertRaises(UploadError) as ctx:
            upload_package(self.package, cfg, self.stop, Mock())
        self.assertEqual(ctx.exception.completed, ('baidu',))
        self.assertEqual(self.server.uploads[f'/百度网盘/{self.package.name}'], (self.payload, 'true'))

        # Retry only remaining target ('mobile') once transient failure clears.
        self.server.fail_paths.clear()
        remaining = tuple(t for t in cfg.active_targets() if t not in ctx.exception.completed)
        self.assertEqual(remaining, ('mobile',))
        done = upload_package(self.package, cfg, self.stop, Mock(), targets=remaining)
        self.assertEqual(done, ('mobile',))
        self.assertEqual(self.server.uploads[f'/移动云盘/{self.package.name}'], (self.payload, 'true'))

    def test_webdav_probe_mkcol_and_put(self):
        cfg = UploadConfig(
            method='webdav',
            auto_upload=True,
            baidu_enabled=True,
            mobile_enabled=True,
            server_url=f'{self.base_url}/dav',
            username='davuser',
            secret='davpass',
            baidu_remote='/百度网盘',
            mobile_remote='/移动云盘',
        )
        self.assertIn('WebDAV 连接正常', test_upload_connection(cfg))
        done = upload_package(self.package, cfg, self.stop, Mock())
        self.assertEqual(done, ('baidu', 'mobile'))
        self.assertEqual(self.server.uploads[f'/dav/百度网盘/{self.package.name}'][0], self.payload)
        self.assertEqual(self.server.uploads[f'/dav/移动云盘/{self.package.name}'][0], self.payload)


class MultiPackGuiRetryStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {'LOCALAPPDATA': str(self.temp)}))
        self.enterContext(patch('multipack_state._dpapi', side_effect=lambda b, **_: b))
        self.enterContext(patch('multipack_upload._dpapi', side_effect=lambda b, **_: b))

    def test_gui_preserves_packed_result_and_retries_only_failed_target(self):
        tk_root = tk.Tk()
        tk_root.withdraw()
        self.addCleanup(tk_root.destroy)
        app = MultiPack(tk_root)

        packed = self.temp / '567.mp4.enc'
        packed.write_bytes(b'finished-package')
        baidu_dir = self.temp / 'baidu'
        mobile_dir = self.temp / 'mobile'
        baidu_dir.mkdir()
        mobile_dir.mkdir()

        # Out-of-the-box: auto_upload is False; checking auto_upload defaults both cloud targets to True.
        self.assertFalse(app.upload_config.auto_upload)
        self.assertEqual(app.upload_config.active_targets(), ())
        self.assertEqual(str(app.baidu_box.cget('state')), 'disabled')
        app.auto_upload.set(True)
        app.toggle_auto_upload()
        self.assertTrue(app.upload_config.auto_upload)
        self.assertEqual(app.upload_config.active_targets(), ('baidu', 'mobile'))
        self.assertEqual(str(app.baidu_box.cget('state')), 'normal')
        self.assertEqual(str(app.mobile_box.cget('state')), 'normal')

        # Unchecking both sub-targets auto-disables auto_upload; re-checking auto_upload re-enables both by default.
        app.upload_baidu.set(False)
        app.upload_mobile.set(False)
        app.toggle_upload_targets()
        self.assertFalse(app.upload_config.auto_upload)
        app.auto_upload.set(True)
        app.toggle_auto_upload()
        self.assertEqual(app.upload_config.active_targets(), ('baidu', 'mobile'))

        app.upload_config = replace(app.upload_config, baidu_folder=baidu_dir, mobile_folder=mobile_dir)
        app.sync_upload_widgets()

        # Simulate packing finished + partial upload failure (baidu ok, mobile failed).
        with patch('multipack.messagebox.showerror') as err_box:
            app.events.put(('packed', (packed, 1.25, True)))
            app.events.put(('upload_error', ('移动云盘网络超时', ('baidu',))))
            app.poll()
            err_box.assert_called_once()

        self.assertEqual(app.result, packed)
        self.assertEqual(str(app.open_button.cget('state')), 'normal')
        self.assertEqual(app.uploaded_targets, {'baidu'})
        self.assertEqual(app.pending_upload_targets(), ('mobile',))
        self.assertEqual(str(app.retry_button.cget('state')), 'normal')
        self.assertEqual(app.retry_button.cget('text'), '重试上传')

        # Now run retry_upload synchronously via run_upload_only and verify only 'mobile' runs.
        app.stop = Event()
        app.run_upload_only(packed, app.upload_config, app.pending_upload_targets(), app.stop)
        app.poll()
        self.assertEqual(app.uploaded_targets, {'baidu', 'mobile'})
        self.assertEqual(str(app.retry_button.cget('state')), 'disabled')
        self.assertTrue((mobile_dir / '567.mp4.enc').is_file())
        self.assertIn('百度网盘、移动云盘', app.status.get())


if __name__ == '__main__':
    unittest.main()
