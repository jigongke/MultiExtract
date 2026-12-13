import concurrent.futures
from contextlib import closing, nullcontext
import errno
import importlib.util
import io
import os
from pathlib import Path
import sys
import sqlite3
import tempfile
import threading
import time
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
import warnings
import zipfile

import modern_ui
import multiextract as mx
import window_chrome
import encrypted_archives
from encrypted_archives import DecryptionError
from password_vault import MAX_ENTRIES, PasswordKeeper
from task_history import TaskHistory


ROOT = Path(__file__).resolve().parents[1]


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT)))

    def file(self, name, data=b'test'):
        path = self.directory / name
        path.write_bytes(data)
        return path

    def extraction(self, source='sample.zip'):
        task = mx.ExtractionTask(str(source), str(self.directory), 1, {}, {},
                                 engine=Mock(), passwords=Mock(), ratio_hint=3.0, keep_final=False,
                                 organize=True, final_outdir='', delete_final_jpg=False, auto_open=False)
        task._log = Mock()
        return task


class ArchiveDetectionTests(WorkspaceTest):
    def test_sniff_header(self):
        for header, fmt in mx.SIGS + [(b'SSEFE', 'enc'), (b'\xea\x01' + bytes(10) + b'POD\0', 'pea'),
                                      (b'plain text', None)]:
            with self.subTest(fmt=fmt, header=header):
                self.assertEqual(mx.sniff_header(self.file('sample.bin', header)), fmt)
        self.assertIsNone(mx.sniff_header(self.directory / 'missing'))

    def test_volume_names(self):
        first = {'a.7Z.001': '7z', 'a.zip.001': 'zip', 'a.RAR.001': 'rar',
                 'a.part1.rar': 'rar', 'a.PART01.RAR': 'rar', 'a.part001.rar': 'rar'}
        continued = ('a.7z.002', 'a.zip.1000', 'a.rar.010', 'a.part02.rar', 'a.part12.rar',
                     'a.r00', 'a.R99', 'a.z01', 'a.Z99', 'a.c00', 'a.c99')
        normal = ('a.zip', 'a.rar', 'a.001', 'a.z00', 'a.rar.001.bak')
        for name in (*first, *continued, *normal):
            with self.subTest(name=name):
                self.assertEqual(mx.is_multipart_first_volume(name), first.get(name))
                self.assertEqual(mx.is_multipart_continuation(name), name in continued)

    def test_next_layer_ignores_continuation_even_if_it_has_an_archive_header(self):
        app = self.extraction()
        continuations = [self.file(name, b'PK\x03\x04') for name in (
            'a.part2.rar', 'a.zip.002', 'a.r00', 'a.z01', 'a.c00')]
        self.assertIsNone(app._find_next_layer(continuations))
        for name in ('a.zip.001', 'a.7z.001', 'a.part1.rar', 'a.rar'):
            archive = self.file(name, b'Rar!\x1a\x07\x00' if name == 'a.rar' else b'test')
            self.assertEqual(app._find_next_layer([*continuations, archive]), archive)

    def test_finished_documents_and_program_resources_are_not_next_layers(self):
        app = self.extraction()
        finished = []
        for name in ('guide.DOCX', '表格.xlsx', '演示.pptx', 'help.epub'):
            doc = self.directory / name
            with zipfile.ZipFile(doc, 'w') as package:
                package.writestr('[Content_Types].xml', '<Types/>')
            self.assertEqual(mx.sniff_header(doc), 'zip')
            finished.append(doc)
        binary = self.file('game.exe', b'MZ' + bytes(1024 * 1024))
        with zipfile.ZipFile(binary, 'a') as package:
            package.writestr('resource.txt', 'resource')
        finished.append(binary)
        finished.append(self.file('wrong-extension.zip', b'not a zip'))
        self.assertIsNone(app._find_next_layer(finished))
        actual = self.directory / 'real.zip'
        with zipfile.ZipFile(actual, 'w') as package:
            package.writestr('content.txt', 'next layer')
        self.assertEqual(app._find_next_layer([*finished, actual]), actual)
        prefixed = self.file('prefixed.zip', b'carrier prefix' + actual.read_bytes())
        self.assertEqual(app._find_next_layer([*finished, prefixed]), prefixed)

    def test_first_volume_reaches_engine_at_original_path(self):
        app = self.extraction()
        for name, fmt in (('a.7z.001', '7z'), ('a.zip.001', 'zip'), ('a.part01.rar', 'rar')):
            first = self.file(name)
            second = self.file(name.replace('001', '002').replace('01.rar', '02.rar'))
            for step, mode in enumerate(('auto', 'force'), 1):
                def extract(archive, outdir, password, *, fmt, step):
                    self.assertEqual(Path(archive), first)
                    self.assertTrue(second.is_file())
                    self.assertEqual(fmt, mx.is_multipart_first_volume(first))
                    return ['sample']

                app._try_passwords = extract
                files, _ = app._run_one_step(first, self.directory, mode, fmt, None, step, None)
                self.assertEqual(files, ['sample'])

    def test_incompatible_forced_format_uses_temporary_copy(self):
        app = self.extraction()
        source = self.file('a.7z.001')
        seen = []

        def extract(archive, outdir, password, *, fmt, step):
            path = Path(archive)
            seen.append(path)
            self.assertEqual(fmt, 'zip')
            self.assertEqual(path.suffix, '.zip')
            self.assertNotEqual(path.parent, source.parent)
            self.assertEqual(path.read_bytes(), source.read_bytes())
            raise mx.AppError(mx.ErrorCode.EXTRACT_FAILED)

        app._try_passwords = extract
        with patch.object(mx.os, 'link', side_effect=PermissionError), self.assertRaises(mx.AppError):
            app._run_one_step(source, self.directory, 'force', 'zip', None, 1, '7z')
        self.assertTrue(source.is_file())
        self.assertFalse(seen[0].parent.exists())

    def test_deep_scan_crosses_block_boundary_and_rejects_invalid_zip_signatures(self):
        noise = b'PK\x05\x06PK\x07\x08PK\x03\x04\x00\x00PK\x03\x04\x40\x00'
        offset = 4 * 1024 * 1024 - 5
        zip_header = b'PK\x03\x04\x3f\x00'
        rar_header = b'Rar!\x1a\x07\x01\x00'
        archive = self.file('stream.bin', noise.ljust(offset, b'_') + zip_header + rar_header)
        expected = [('zip', offset), ('rar', offset + len(zip_header))]
        self.assertEqual(mx.deep_scan(archive), expected)
        with patch.object(mx, 'open', side_effect=AssertionError('cached scan reread file'), create=True):
            self.assertEqual(mx.deep_scan(str(archive)), expected)
        self.assertEqual(mx.deep_scan(archive, max_scan_mb=4), [])
        archive.write_bytes(b'xyz7z\xbc\xaf\x27\x1c')
        self.assertEqual(mx.deep_scan(archive), [('7z', 3)])
        cancelled = threading.Event()
        cancelled.set()
        self.assertEqual(mx.deep_scan(archive, cancel_event=cancelled), [])

    def test_next_layer_scan_is_reused_when_trying_three_offsets(self):
        app = self.extraction()
        header = b'PK\x03\x04\x14\x00'
        source = self.file('stream.bin', bytes(1024 * 1024) + b''.join(
            header + bytes([marker]) for marker in range(4)))
        self.assertIsNone(app._find_next_layer([source]))
        with zipfile.ZipFile(source, 'a') as archive:
            archive.writestr('content.txt', 'verified carrier')
        self.assertEqual(app._find_next_layer([source]), source)
        cuts = []

        def extract(archive, outdir, password, **kwargs):
            if Path(archive).parent.name.startswith('.切包-'):
                cuts.append(Path(archive).read_bytes()[len(header)])
            if len(cuts) == 3:
                return ['valid output']
            raise mx.AppError(mx.ErrorCode.EXTRACT_FAILED)

        app._try_passwords = extract
        files, _ = app._run_one_step(source, self.directory, 'auto', 'zip', None, 1, None)
        self.assertEqual(files, ['valid output'])
        self.assertEqual(cuts, [0, 1, 2])
        self.assertFalse(list(self.directory.glob('.切包-*')))

    def test_split_file_removes_partial_output_on_cancel(self):
        source = self.file('source', bytes(5 * 1024 * 1024))
        target = self.directory / 'split'
        cancel = Mock()
        cancel.is_set.side_effect = [False, True]
        with self.assertRaises(mx.AppError) as error:
            mx.split_file(source, target, 1, cancel_event=cancel)
        self.assertEqual(error.exception.code, mx.ErrorCode.CANCELLED)
        self.assertFalse(target.exists())

    def test_split_file_reports_bytes_from_the_zip_offset(self):
        source = self.file('source', b'carrier' + b'x' * (5 * 1024 * 1024))
        target = self.directory / 'zip-data'
        report = Mock()
        with patch.object(mx.time, 'monotonic', side_effect=[0, 1, 2, 3]):
            mx.split_file(source, target, len(b'carrier'), progress_cb=report)
        total = 5 * 1024 * 1024
        self.assertEqual(report.call_args_list, [call(0, total, 0), call(4 * 1024 * 1024, total, 1), call(total, total, 3)])
        self.assertEqual(target.read_bytes(), source.read_bytes()[len(b'carrier'):])

    def test_embedded_zip_can_fall_back_in_the_same_layer_directory(self):
        head = b'\x00\x00\x00\x08ftyp'
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w') as package:
            package.writestr('content.txt', 'payload')
        video = self.file('video.mp4', head + data.getvalue())
        task = self.extraction(video)
        task.engine.pref = 'auto'
        task.engine.found = {'7zip': str(self.file('7z.exe'))}
        calls = []

        def extract(archive, outdir, password, *, fmt, step, zip_offset=None, progress_start=0):
            calls.append((Path(archive), outdir, zip_offset))
            if zip_offset is not None:
                raise mx.AppError(mx.ErrorCode.EXTRACT_FAILED)
            self.assertEqual(progress_start, 25)
            self.assertEqual(Path(archive).read_bytes(), data.getvalue())
            return ['content.txt']

        task._try_passwords = extract
        files, directory = task._run_one_step(video, self.directory, 'auto', 'zip', None, 1, None)
        self.assertEqual(files, ['content.txt'])
        self.assertEqual(calls[0], (video, directory, len(head)))
        self.assertEqual(calls[1][1:], (directory, None))
        self.assertFalse(calls[1][0].exists())

    def test_sharing_violation_is_reported_as_file_locked(self):
        source = self.file('locked.bin')
        error = PermissionError('sharing violation')
        error.winerror = 32
        with patch.object(mx.os, 'rename', side_effect=error), self.assertRaises(mx.AppError) as rename:
            mx.only_change_ext(source, 'zip')
        self.assertEqual(rename.exception.code, mx.ErrorCode.FILE_LOCKED)
        with patch.object(mx, 'open', side_effect=error, create=True), self.assertRaises(mx.AppError) as split:
            mx.split_file(source, self.directory / 'split', 0)
        self.assertEqual(split.exception.code, mx.ErrorCode.FILE_LOCKED)
        with (patch.object(mx.os, 'link', side_effect=error),
              patch.object(mx, 'open', side_effect=error, create=True),
              self.assertRaises(mx.AppError) as stage):
            with self.extraction()._prepare_archive(source, 'zip', self.directory, 'locked'):
                self.fail('staging should fail')
        self.assertEqual(stage.exception.code, mx.ErrorCode.FILE_LOCKED)
        self.assertFalse(list(self.directory.glob('.识别-*')))


class EngineTests(WorkspaceTest):
    def setUp(self):
        super().setUp()
        self.engine = mx.EngineManager.__new__(mx.EngineManager)
        self.engine.pref = 'winrar'
        self.engine.found = {key: str(self.file(name)) for key, name in (
            ('unrar', 'UnRAR.exe'), ('winrar', 'WinRAR.exe'), ('7zip', '7z.exe'), ('bandizip', 'bz.exe'))}
        self.output = self.directory / 'output'
        self.output.mkdir()
        self.archive = str(self.file('archive.rar'))

    def test_engine_order_filters_rar_only_engine(self):
        self.assertEqual(self.engine.engine_order('rar'), ['unrar', 'winrar', '7zip', 'bandizip'])
        self.assertEqual(self.engine.engine_order('zip'), ['winrar', '7zip', 'bandizip'])
        self.engine.pref = '7zip'
        self.assertEqual(self.engine.engine_order('7z'), ['7zip', 'winrar', 'bandizip'])

    def test_wrong_password_stops_engine_fallback(self):
        self.engine._run_unrar = Mock(side_effect=mx.AppError(mx.ErrorCode.PASSWORD_WRONG))
        self.engine._run_winrar = Mock()
        with self.assertRaises(mx.AppError) as error:
            self.engine.extract(self.archive, self.output, fmt='rar', password='candidate')
        self.assertEqual(error.exception.code, mx.ErrorCode.PASSWORD_WRONG)
        self.engine._run_winrar.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_fallback_resets_progress_and_publishes_only_successful_output(self):
        monitor = Mock()

        def failed(exe, archive, outdir, *args):
            (Path(outdir) / 'partial.txt').touch()
            raise mx.AppError(mx.ErrorCode.EXTRACT_FAILED)

        def succeeded(exe, archive, outdir, *args):
            monitor.reset_engine_percent.assert_called_once()
            (Path(outdir) / 'result.txt').touch()

        self.engine._run_unrar = failed
        self.engine._run_winrar = succeeded
        self.assertEqual(self.engine.extract(self.archive, self.output, fmt='rar', progress_monitor=monitor),
                         [str(self.output / 'result.txt')])
        self.assertEqual([path.name for path in self.output.iterdir()], ['result.txt'])

    def test_retries_cleanup_when_a_file_arrives_after_scanning_the_staging_directory(self):
        attempts = []
        removals = []
        rmdir = os.rmdir

        def run(exe, archive, outdir, *args):
            attempts.append(Path(outdir))
            (attempts[-1] / 'result.txt').write_bytes(b'complete')

        def remove(path, *args, **kwargs):
            if attempts and Path(path) == attempts[0]:
                if not removals:
                    (attempts[0] / 'late.txt').touch()
                removals.append(path)
            return rmdir(path, *args, **kwargs)

        self.engine._run_winrar = run
        with patch.object(mx.os, 'rmdir', side_effect=remove), patch.object(mx.time, 'sleep'):
            files = self.engine.extract(self.archive, self.output, fmt='7z', staging_parent=self.directory)
        self.assertEqual(files, [str(self.output / 'result.txt')])
        self.assertEqual((self.output / 'result.txt').read_bytes(), b'complete')
        self.assertEqual(len(removals), 2)
        self.assertFalse(attempts[0].exists())

    def test_persistent_cleanup_failure_preserves_password_error_and_verified_output(self):
        attempts = []
        log = []
        rmdir = os.rmdir

        def run(exe, archive, outdir, password, *args):
            attempts.append(Path(outdir))
            if password == 'wrong':
                (attempts[-1] / 'partial.txt').touch()
                raise mx.AppError(mx.ErrorCode.PASSWORD_WRONG)
            (attempts[-1] / 'result.txt').write_bytes(b'complete')

        def busy(path, *args, **kwargs):
            if Path(path) in attempts:
                error = OSError(errno.ENOTEMPTY, 'staging directory remains busy')
                error.winerror = 145
                raise error
            return rmdir(path, *args, **kwargs)

        self.engine._run_winrar = run
        with patch.object(mx.os, 'rmdir', side_effect=busy), patch.object(mx.time, 'sleep'):
            with self.assertRaises(mx.AppError) as error:
                self.engine.extract(self.archive, self.output, password='wrong', fmt='7z',
                                    line_cb=log.append, staging_parent=self.directory)
            files = self.engine.extract(self.archive, self.output, password='correct', fmt='7z',
                                        line_cb=log.append, staging_parent=self.directory)
        self.assertEqual(error.exception.code, mx.ErrorCode.PASSWORD_WRONG)
        self.assertEqual(files, [str(self.output / 'result.txt')])
        self.assertEqual(list(self.output.iterdir()), [self.output / 'result.txt'])
        self.assertTrue(all(path.parent == self.directory and path.exists() for path in attempts))
        self.assertEqual(sum('临时解压目录未能清理' in line for line in log), 2)

    def test_output_tree_rejects_symlink_and_does_not_publish_other_files(self):
        target = self.file('target.txt')
        had_symlink = False

        def runner(exe, archive, outdir, *args):
            nonlocal had_symlink
            directory = Path(outdir) / 'nested'
            directory.mkdir()
            (directory / 'normal.txt').touch()
            try:
                (directory / 'linked.txt').symlink_to(target)
                had_symlink = True
            except OSError:
                (directory / 'linked.txt').touch()

        self.engine._run_unrar = runner
        self.engine._run_winrar = Mock()
        is_symlink = Path.is_symlink

        def symlink(path):
            return is_symlink(path) if had_symlink else path.name == 'linked.txt'

        with patch.object(Path, 'is_symlink', symlink), self.assertRaises(mx.AppError) as error:
            self.engine.extract(self.archive, self.output, fmt='rar')
        self.assertEqual(error.exception.code, mx.ErrorCode.EXTRACT_FAILED)
        self.assertIn('不安全链接或越界路径', str(error.exception))
        self.engine._run_winrar.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(target.read_bytes(), b'test')

    def test_output_tree_rejects_junctions_and_resolved_paths_outside_staging(self):
        resolved_outside = self.file('outside.txt')
        nested = self.output / 'nested'
        nested.mkdir()
        file = nested / 'content.txt'
        file.touch()
        with patch.object(Path, 'is_junction', lambda path: path == nested, create=True):
            with self.assertRaises(mx.AppError) as junction:
                self.engine._output_files(self.output, 'engine')
        self.assertEqual(junction.exception.code, mx.ErrorCode.EXTRACT_FAILED)

        original_resolve = Path.resolve

        def resolve(path, **kwargs):
            return resolved_outside if path == file else original_resolve(path, **kwargs)

        with patch.object(Path, 'resolve', resolve), self.assertRaises(mx.AppError) as boundary:
            self.engine._output_files(self.output, 'engine')
        self.assertEqual(boundary.exception.code, mx.ErrorCode.EXTRACT_FAILED)

    def test_console_commands_stop_parsing_switches_before_archive_name(self):
        self.engine._run_console_engine = Mock()
        self.engine._run_gui_engine = Mock()
        destination = str(self.output)
        for method, executor in ((self.engine._run_7z, self.engine._run_console_engine),
                                 (self.engine._run_unrar, self.engine._run_console_engine),
                                 (self.engine._run_winrar, self.engine._run_gui_engine)):
            with self.subTest(engine=method.__name__):
                method('engine.exe', '-name.rar', destination, None, None, 1, None)
                command = executor.call_args.args[2]
                self.assertEqual(command[command.index('-name.rar') - 1], '--')
                self.assertIn('-sccUTF-8' if method == self.engine._run_7z else '-p-', command)

    def test_console_output_decodes_gb18030_and_keeps_progress_out_of_log(self):
        diagnostic = '归档密码错误'.encode('gb18030')
        stdout = Mock()
        stdout.__enter__ = Mock(return_value=stdout)
        stdout.__exit__ = Mock(return_value=False)
        stdout.read1.side_effect = [b'27%\r', b'33%\b', '正常输出'.encode() + b'\r',
                                    b'\n' + diagnostic[:1], diagnostic[1:] + b'\n', b'']
        proc = Mock(stdout=stdout)
        proc.wait.return_value = proc.poll.return_value = 2
        progress = Mock()
        lines = []
        with patch.object(mx.subprocess, 'Popen', return_value=proc), self.assertRaises(mx.AppError) as error:
            self.engine._run_console_engine('unrar', 'engine', ['engine'], self.archive, self.output,
                                            None, 1, progress, lines.append)
        self.assertEqual(error.exception.code, mx.ErrorCode.PASSWORD_WRONG)
        self.assertEqual(lines, ['正常输出', '归档密码错误'])
        progress.update_engine_percent.assert_any_call(27.0)
        progress.update_engine_percent.assert_any_call(33.0)

    def test_console_failure_with_only_refresh_output_includes_diagnostic(self):
        proc = Mock(stdout=io.BytesIO(b'10%\rarchive error\r'))
        proc.wait.return_value = proc.poll.return_value = 2
        log = Mock()
        with patch.object(mx.subprocess, 'Popen', return_value=proc), self.assertRaises(mx.AppError) as error:
            self.engine._run_console_engine('7zip', 'engine', ['engine'], self.archive, self.output,
                                            None, 1, line_cb=log)
        self.assertIn('archive error', str(error.exception))
        log.assert_not_called()

    def test_console_password_diagnostics_and_engine_specific_exit_codes(self):
        wrong = mx.ErrorCode.PASSWORD_WRONG
        required = mx.ErrorCode.PASSWORD_ENCRYPTED
        ambiguous = mx.ErrorCode.PASSWORD_OR_CORRUPT
        failed = mx.ErrorCode.EXTRACT_FAILED
        cases = (
            ('bandizip', 14, b'', wrong),
            ('bandizip', 15, b'', required),
            ('bandizip', 2, b'ERROR: Invalid password', wrong),
            ('bandizip', 2, b'ERROR: Password required', required),
            ('bandizip', 2, b'Error - sample.mp4 (0xA0000021: Invalid Password) ', wrong),
            ('bandizip', 2, b'Error - sample.mp4 (0xa0000020: Password is needed)', required),
            ('bandizip', 2, b'Error - sample.mp4 (0xa0000060: The password is invalid or the file is broken)', ambiguous),
            ('bandizip', 2, b'Error - sample.mp4 (0xa0000018: CRC error)', failed),
            ('bandizip', 2, b'Wrong password\r\nError - Wrong password (0xa0000018: CRC error)', failed),
            ('bandizip', 2, b'Error - sample.mp4 (Access denied)', failed),
            ('7zip', 2, b'ERROR: Wrong password : sample.mp4', wrong),
            ('7zip', 2, b'ERROR: Data Error in encrypted file. Wrong password? : sample.mp4', ambiguous),
            ('7zip', 2, b'ERROR: CRC Failed in encrypted file. Wrong password? : sample.mp4', ambiguous),
            ('7zip', 2, b'Headers Error in encrypted archive. Wrong password?', ambiguous),
            ('7zip', 2, b'Cannot open encrypted archive. Wrong password?', ambiguous),
            ('7zip', 2, b'Error: sample.7z: Can not open encrypted archive. Wrong password?', ambiguous),
            ('7zip', 2, b'ERROR: Data error : Wrong password? : sample.mp4', ambiguous),
            ('7zip', 2, b'ERROR: CRC Failed : Wrong password.txt', failed),
            ('7zip', 2, b'ERROR: Unexpected end of data : sample.mp4', failed),
            ('7zip', 2, b'Unexpected end of archive\r\nERROR: Wrong password : sample.mp4', failed),
            ('7zip', 14, b'', failed),
            ('unrar', 11, b'', wrong),
            ('unrar', 3, b'Checksum error in sample.txt', failed),
        )
        for key, code, line, expected in cases:
            with self.subTest(engine=key, code=code, line=line):
                stdout = io.BytesIO(b'Archive: sample.zip\r\n' + line + b'\r\n')
                proc = Mock(stdout=stdout)
                proc.wait.return_value = proc.poll.return_value = code
                with patch.object(mx.subprocess, 'Popen', return_value=proc), self.assertRaises(mx.AppError) as error:
                    self.engine._run_console_engine(key, 'engine.exe', ['engine'], self.archive, self.output, None, 1)
                self.assertEqual(error.exception.code, expected)

    def test_bandizip_reports_missing_password_with_explicit_empty_argument(self):
        with patch.object(self.engine, '_run_console_engine') as run:
            self.engine._run_bandizip('bz.exe', self.archive, str(self.output), None, None, 1, None)
        self.assertIn('-p:', run.call_args.args[2])

    def test_direct_zip_requires_the_offset_from_the_central_directory(self):
        for reported in ('Offset = 17', None, 'Offset = 42'):
            with self.subTest(reported=reported):
                def console(*args):
                    self.assertIn('-tzip', args[2])
                    if reported:
                        args[-1](reported)

                with patch.object(self.engine, '_run_console_engine', side_effect=console):
                    if reported == 'Offset = 42':
                        self.engine._run_7z('7z.exe', self.archive, str(self.output), None, None, 1, None, zip_offset=42)
                    else:
                        with self.assertRaises(mx.AppError) as error:
                            self.engine._run_7z('7z.exe', self.archive, str(self.output), None, None, 1, None, zip_offset=42)
                        self.assertEqual(error.exception.code, mx.ErrorCode.EXTRACT_FAILED)

    def test_gui_bandizip_checks_before_running_without_password(self):
        self.engine._run_gui_engine = Mock()
        with self.assertRaises(mx.AppError) as error:
            self.engine._run_bandizip('Bandizip.exe', self.archive, str(self.output), None, None, 1, None)
        self.assertEqual(error.exception.code, mx.ErrorCode.PASSWORD_ENCRYPTED)
        self.engine._run_gui_engine.assert_not_called()
        plain = self.directory / 'plain.zip'
        with zipfile.ZipFile(plain, 'w') as archive:
            archive.writestr('document.txt', 'plain ZIP')
        self.engine._run_bandizip('Bandizip.exe', str(plain), str(self.output), None, None, 1, None)
        self.engine._run_gui_engine.assert_called_once()

    def test_progress_monitor_stop_wakes_waiting_thread(self):
        monitor = mx.ExtractProgressMonitor(0, self.output)
        with patch.object(monitor._stop_event, 'wait', wraps=monitor._stop_event.wait) as wait:
            monitor.start()
            try:
                deadline = time.monotonic() + 1
                while not wait.called and time.monotonic() < deadline:
                    time.sleep(.001)
                self.assertTrue(wait.called)
                start = time.monotonic()
                monitor.stop()
                self.assertLess(time.monotonic() - start, .5)
                self.assertFalse(monitor._thread.is_alive())
            finally:
                monitor.stop()


    def test_progress_monitor_backs_off_after_slow_scans_and_recovers(self):
        progress = Mock()
        monitor = mx.ExtractProgressMonitor(10, self.output, progress_cb=progress)
        monitor._running = True
        with (patch.object(monitor._stop_event, 'wait', side_effect=[False, False, False, True]) as wait,
              patch.object(mx, 'get_dir_size', side_effect=[3, 6, 9]) as size,
              patch.object(mx.time, 'monotonic', side_effect=[0, .75, 4, 6, 11, 11.1])):
            monitor._monitor_loop()
        self.assertEqual(wait.call_args_list, [call(1), call(3), call(5), call(1)])
        self.assertEqual(size.call_args_list, [call(self.output, monitor._stop_event)] * 3)
        self.assertEqual([args[0] for args, _ in progress.call_args_list], [10, 20, 30])


class SseTests(WorkspaceTest):
    @unittest.skipUnless(os.name == 'nt', 'bundled S.S.E. backend is Windows-specific')
    def test_bundled_v4_decryptor_does_not_look_up_java(self):
        assets = self.directory / 'sse'
        helper = assets / 'native' / 'SseDecrypt.exe'
        helper.parent.mkdir(parents=True)
        helper.touch()
        source = self.file('video.mp4', b'SSEFE\x04\x00\x11')
        destination = self.directory / 'result'
        stage_input = Mock()

        def run(args, fmt, cwd, env, stop_event, timeout, *, progress_cb):
            self.assertEqual(args[:2], [str(helper), str(source)])
            self.assertNotIn('fixture-password', args)
            self.assertEqual(env[encrypted_archives.SSE_PASSWORD_ENV], 'fixture-password')
            progress_cb(0, '', 'ENC 密钥派生中…')
            with zipfile.ZipFile(args[2], 'w') as payload:
                payload.writestr('folder/content.txt', 'verified contents')
            return 0

        progress = Mock()
        with (patch.object(encrypted_archives, 'SSE_ASSETS', assets),
              patch.object(encrypted_archives, '_java_executable') as java,
              patch.object(encrypted_archives, '_run_decryptor', side_effect=run)):
            files = encrypted_archives.decrypt_container('enc', source, destination, 'fixture-password',
                                                         threading.Event(), stage_input, progress_cb=progress)
            java.assert_not_called()
        stage_input.assert_not_called()
        self.assertEqual(files, [str(destination / 'folder' / 'content.txt')])
        self.assertEqual(Path(files[0]).read_text(), 'verified contents')
        self.assertEqual(progress.call_args_list, [call(0, '', 'ENC 密钥派生中…'),
                                                   call(88, '', '完整性已验证，正在提取文件…')])

    @unittest.skipUnless(os.name == 'nt', 'bundled S.S.E. backend is Windows-specific')
    def test_bundled_v4_decryptor_reports_unsupported_variant(self):
        assets = self.directory / 'sse'
        helper = assets / 'native' / 'SseDecrypt.exe'
        helper.parent.mkdir(parents=True)
        helper.touch()
        source = self.file('older.enc', b'SSEFE\x02\x06\x11')
        with (patch.object(encrypted_archives, 'SSE_ASSETS', assets),
              patch.object(encrypted_archives, '_java_executable') as java,
              self.assertRaises(DecryptionError) as error):
            encrypted_archives._sse_command(source)
        self.assertEqual(error.exception.kind, 'unsupported')
        self.assertIn('v2，Blowfish-448（算法 0x06）', str(error.exception))
        java.assert_not_called()

    def test_sse_bad_directory_offset_still_checks_crc(self):
        payload = self.directory / 'payload.zip'
        with zipfile.ZipFile(payload, 'w') as archive:
            archive.writestr('data.mp4', b'content')
        data = bytearray(payload.read_bytes())
        data[-4:] = bytes.fromhex('1afedd48')
        payload.write_bytes(data)
        output = self.directory / 'result'
        encrypted_archives._extract_sse_zip(payload, output, threading.Event())
        self.assertEqual((output / 'data.mp4').read_bytes(), b'content')
        data[data.index(b'content')] ^= 1
        payload.write_bytes(data)
        with self.assertRaises(DecryptionError) as error:
            encrypted_archives._extract_sse_zip(payload, self.directory / 'bad', threading.Event())
        self.assertIsInstance(error.exception.__cause__, zipfile.BadZipFile)

    def test_authenticated_zip_supports_windows_safe_paths_only(self):
        output = self.directory / 'result'
        output.mkdir()
        payload = self.directory / 'payload.zip'
        with zipfile.ZipFile(payload, 'w') as archive:
            archive.writestr('folder/CON.txt', 'reserved device')
        with self.assertRaises(DecryptionError):
            encrypted_archives._extract_sse_zip(payload, output, threading.Event())
        self.assertEqual(list(output.rglob('*')), [])

    @unittest.skipUnless(hasattr(zipfile, 'ZIP_ZSTANDARD'), 'requires ZIP Zstandard support')
    def test_authenticated_zip_supports_zstandard_members(self):
        output = self.directory / 'result'
        output.mkdir()
        payload = self.directory / 'payload.zip'
        contents = b'sse fixture' * 128
        with zipfile.ZipFile(payload, 'w', compression=zipfile.ZIP_ZSTANDARD) as archive:
            archive.writestr('nested/content.bin', contents)
        encrypted_archives._extract_sse_zip(payload, output, threading.Event())
        self.assertEqual((output / 'nested' / 'content.bin').read_bytes(), contents)


class PasswordAndHistoryTests(WorkspaceTest):
    def test_vault_reloads_history_and_preserves_presets_and_legacy_defaults(self):
        with patch.dict(os.environ, APPDATA=str(self.directory)):
            legacy = self.directory / 'MultiExtract' / 'passwords.json'
            legacy.parent.mkdir()
            legacy.write_text('{"1": ["legacy-default"]}', encoding='utf-8')
            keeper = PasswordKeeper(5)
            keeper.record_success('old-unreferenced')
            self.assertTrue(keeper.save_layer_profile(1, [('预设密码', 'force', '7z')]))
            for i in range(MAX_ENTRIES + 2):
                keeper.record_success(f'generated-{i}')
            choices = keeper.choices()
            self.assertEqual(len(choices), MAX_ENTRIES)
            self.assertEqual(choices[0], f'generated-{MAX_ENTRIES + 1}')
            self.assertNotIn('old-unreferenced', choices)
            self.assertIn('legacy-default', choices)
            self.assertIn('预设密码', choices)
            self.assertEqual(keeper.default_for(1), 'legacy-default')
            self.assertEqual(keeper.candidates_for('typed')[:2], ['typed', choices[0]])
            reloaded = PasswordKeeper(5)
            if os.name == 'nt':
                self.assertEqual(reloaded.choices(), choices)
                self.assertNotIn('预设密码', keeper.file.read_text(encoding='utf-8'))
            saved_password = '预设密码' if os.name == 'nt' else ''
            self.assertEqual(reloaded.layer_profile(1), [(saved_password, 'force', '7z')])

    def test_clear_password_history_keeps_preset_formats_and_prevents_legacy_reimport(self):
        with patch.dict(os.environ, APPDATA=str(self.directory)):
            keeper = PasswordKeeper(5)
            legacy = keeper.dir / 'passwords.json'
            legacy.write_text('{"1": ["legacy"]}', encoding='utf-8')
            keeper = PasswordKeeper(5)
            keeper.record_success('recent')
            keeper.save_layer_profile(1, [('first', 'force', '7z')])
            keeper.save_layer_profile(2, [('second', 'auto', 'rar'), ('first', 'force', 'zip')])
            self.assertEqual(keeper.entry_count(), 4)
            self.assertEqual(keeper.default_for(1), 'legacy')
            legacy.write_text('{"2": ["from-another-instance"]}', encoding='utf-8')
            self.assertTrue(keeper.clear_history())
            self.assertFalse(legacy.exists())
            for vault in (keeper, PasswordKeeper(5)):
                self.assertEqual(vault.entry_count(), 0)
                self.assertEqual(vault.choices(), [])
                self.assertEqual(vault.default_for(1), '')
                self.assertEqual(vault.default_for(2), '')
                self.assertTrue(vault.has_saved_preset(1))
                self.assertEqual(vault.layer_profile(1), [('', 'force', '7z')])
                self.assertEqual(vault.layer_profile(2), [('', 'auto', 'rar'), ('', 'force', 'zip')])
                self.assertIsNone(vault._state['presets']['1'][0][0])
            self.assertTrue(keeper.clear_history())

    def test_task_history_enables_wal_and_normal_sync(self):
        db_path = self.directory / 'history.sqlite3'
        history = TaskHistory(db_path)
        self.assertFalse(history.storage_error)
        with closing(history._connect()) as db:
            self.assertEqual(db.execute('PRAGMA journal_mode').fetchone(), ('wal',))
            self.assertEqual(db.execute('PRAGMA synchronous').fetchone(), (1,))

    def test_task_history_works_when_pragma_is_unsupported(self):
        class ConnectionWithoutPragmas(sqlite3.Connection):
            def execute(self, sql, *args):
                if sql.startswith('PRAGMA'):
                    raise sqlite3.OperationalError('pragma unavailable')
                return super().execute(sql, *args)

        db_path = self.directory / 'history.sqlite3'
        archive = str(self.file('source.zip'))
        connect = sqlite3.connect
        with patch.object(sqlite3, 'connect',
                          side_effect=lambda *args, **kw: connect(*args, factory=ConnectionWithoutPragmas, **kw)):
            history = TaskHistory(db_path)
            history.remember(archive)
            self.assertFalse(history.storage_error)
            self.assertIn(archive, TaskHistory(db_path))

    def test_task_history_remove_and_clear_persist_and_ignore_late_results(self):
        db_path = self.directory / 'history.sqlite3'
        history = TaskHistory(db_path)
        first, second = (str(self.file(name)) for name in ('source.zip', 'second.rar'))
        history.begin(first)
        history.remember(second)
        self.assertTrue(history.remove(first))
        history.finish(first, {'ok': 1, 'total': 1})
        self.assertNotIn(first, history)
        self.assertTrue(history.remove(first))
        reloaded = TaskHistory(db_path)
        self.assertNotIn(first, reloaded)
        self.assertIn(second, reloaded)
        self.assertTrue(history.clear())
        self.assertEqual(history.ordered(), [])
        self.assertEqual(TaskHistory(db_path).ordered(), [])

    def test_archive_password_retry_preserves_ambiguous_error_if_candidates_are_exhausted(self):
        app = self.extraction()
        app.cancel_event = threading.Event()
        app.ratio_hint = 3.
        app._update_file_progress = Mock()
        app.passwords.candidates_for.return_value = ['typed', 'saved']
        source = self.file('sample.7z')
        app.engine.extract.side_effect = [
            mx.AppError(mx.ErrorCode.PASSWORD_OR_CORRUPT, 'encrypted data error'),
            mx.AppError(mx.ErrorCode.PASSWORD_WRONG),
        ]
        with self.assertRaises(mx.AppError) as error:
            app._try_passwords(source, self.directory, 'typed', '7z', 1)
        self.assertEqual(error.exception.code, mx.ErrorCode.PASSWORD_OR_CORRUPT)
        self.assertIn('encrypted data error', str(error.exception))
        self.assertEqual([call.kwargs['password'] for call in app.engine.extract.call_args_list], ['typed', 'saved'])
        app.passwords.record_success.assert_not_called()

    def test_encrypted_containers_try_typed_then_history_and_record_used_password(self):
        for fmt, failure in (('enc', 'password_wrong'), ('pea', 'failed')):
            with self.subTest(fmt=fmt):
                app = self.extraction()
                app.passwords = PasswordKeeper.__new__(PasswordKeeper)
                app.passwords.choices = Mock(return_value=['recent', 'typed', 'history', 'unused'])
                app.passwords.record_success = Mock()
                app._update_file_progress = Mock()
                source = self.file(f'sample.{fmt}')
                with patch.object(mx, 'decrypt_container', side_effect=[
                    DecryptionError(failure, 'rejected'), DecryptionError(failure, 'rejected'), ['output.txt'],
                ]) as decrypt:
                    files, destination = app._decrypt_layer(source, self.directory, 'typed', 1, fmt)
                self.assertEqual([call.args[3] for call in decrypt.call_args_list], ['typed', 'recent', 'history'])
                self.assertEqual(files, ['output.txt'])
                self.assertEqual(Path(destination).parent, self.directory)
                app.passwords.record_success.assert_called_once_with('history')
                self.assertEqual(sum('按顺序尝试密码库' in args[0] for args, _ in app._log.call_args_list), 1)

    def test_missing_peazip_is_reported_even_without_password(self):
        source = self.file('sample.pea', b'\xea\x01' + b'\0' * 10 + b'POD\0')
        app = self.extraction(source)
        app.passwords.candidates_for.return_value = [None]
        with patch('encrypted_archives._pea_executable', return_value=None):
            app._work()
        self.assertEqual(app.result['error_code'], mx.ErrorCode.PEA_NOT_FOUND)
        self.assertNotIn('password_layer', app.result)

    def test_peazip_download_prompt_opens_official_page_only_on_confirmation(self):
        app = mx.MainApp.__new__(mx.MainApp)
        app.root = Mock()
        with (patch.object(mx.messagebox, 'askyesno', side_effect=[False, True]) as prompt,
              patch.object(mx.webbrowser, 'open', return_value=True) as browser):
            app._prompt_peazip_download()
            browser.assert_not_called()
            app._prompt_peazip_download()
            browser.assert_called_once_with(mx.PEAZIP_DOWNLOAD_URL)
        self.assertIn(mx.PEAZIP_DOWNLOAD_URL, prompt.call_args.args[1])
        self.assertEqual(prompt.call_args.kwargs['parent'], app.root)

    def test_encrypted_container_requires_nonempty_candidate(self):
        app = self.extraction()
        app.passwords = Mock()
        app.passwords.candidates_for.return_value = [None, '']
        with patch.object(mx, 'decrypt_container') as decrypt, self.assertRaises(mx.AppError) as error:
            app._decrypt_layer(self.file('sample.enc'), self.directory, None, 1, 'enc')
        self.assertEqual(error.exception.code, mx.ErrorCode.PASSWORD_ENCRYPTED)
        decrypt.assert_not_called()

    @unittest.skipUnless(os.name == 'nt', 'Pea dialog uses the Windows desktop API')
    def test_pea_password_error_dialog_reads_only_static_labels(self):
        import ctypes
        from pea_desktop import PeaDesktop, WM_GETTEXT

        desktop = PeaDesktop.__new__(PeaDesktop)
        desktop.enum_controls = Mock()
        desktop._windows = Mock(return_value=[10, 11])
        desktop._class = Mock(side_effect=['Edit', 'Static'])

        def send(control, message, size, address, *args):
            self.assertEqual((control, message), (11, WM_GETTEXT))
            label = ctypes.create_unicode_buffer('Wrong password or keyfile')
            ctypes.memmove(address, label, ctypes.sizeof(label))
            return True

        desktop.send = Mock(side_effect=send)
        self.assertEqual(desktop._dialog_error(1).kind, 'password_wrong')
        desktop.send.assert_called_once()

    def test_task_history_creates_parent_and_persists_concurrent_updates(self):
        database = self.directory / 'nested' / 'history' / 'tasks.sqlite3'
        history = TaskHistory(database)
        self.assertTrue(database.is_file())
        sources = [str(self.directory / f'archive-{i}.zip') for i in range(8)]
        result = {'ok': 1, 'total': 1, 'open_dir': str(self.directory)}

        def save(source):
            history.remember(source)
            history.begin(source)
            history.finish(source, result)
            self.assertIn(source, history)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            list(executor.map(save, sources))
        restored = TaskHistory(database)
        self.assertFalse(history.storage_error or restored.storage_error)
        self.assertEqual({source for source, _ in restored.ordered()}, set(sources))
        self.assertEqual(restored.result(sources[0])['open_dir'], result['open_dir'])
        self.assertEqual(restored.result(sources[0])['ok'], 1)


class FinalOutputTests(WorkspaceTest):
    def setUp(self):
        super().setUp()
        self.src = self.directory / 'archive_解压1'
        self.src.mkdir()
        self.application = self.extraction()

    def test_moves_subdirs_and_other_top_level_files_and_deletes_jpgs(self):
        media = self.src / 'media'
        media.mkdir()
        (media / 'nested.jpg').touch()
        for name in ('video.mp4', 'chart.png', 'file.pdf', 'file.txt', 'README', 'cover.JPG', 'back.jpeg'):
            (self.src / name).write_text(name, encoding='utf-8')
        self.file('file.txt', b'old content')
        destination = self.application._organize_final_output(self.src, self.directory, delete_jpg=True)
        self.assertEqual(Path(destination), self.directory)
        self.assertFalse(self.src.exists())
        for name in ('video.mp4', 'chart.png', 'file.pdf', 'file(1).txt', 'README', 'media/nested.jpg'):
            self.assertTrue((self.directory / name).is_file(), name)
        self.assertFalse((self.directory / 'cover.JPG').exists())
        self.assertFalse((self.directory / 'back.jpeg').exists())
        self.assertEqual((self.directory / 'file.txt').read_bytes(), b'old content')

    def test_explicit_target_moves_files_without_subdirectories(self):
        custom = self.directory / 'custom'
        (self.src / 'cover.jpeg').touch()
        (self.src / 'readme.txt').touch()
        self.assertEqual(Path(self.application._organize_final_output(self.src, self.directory, target=custom)), custom)
        self.assertEqual(sorted(file.name for file in custom.iterdir()), ['cover.jpeg', 'readme.txt'])

    def test_output_stays_in_place_unless_default_target_receives_a_subdirectory(self):
        cover = self.src / 'cover.jpeg'
        cover.touch()
        other = self.src / 'readme.txt'
        other.touch()
        destination = self.application._organize_final_output(self.src, self.directory, delete_jpg=True)
        self.assertEqual(Path(destination), self.src)
        self.assertTrue(other.is_file())
        self.assertFalse(cover.exists())

    def test_does_not_move_a_junction_or_organize_into_a_child_of_source(self):
        linked = self.src / 'linked'
        linked.mkdir()
        custom = self.directory / 'custom'
        with patch.object(Path, 'is_junction', lambda path: path == linked, create=True):
            self.application._organize_final_output(self.src, self.directory, target=custom)
        self.assertTrue(linked.is_dir())
        self.assertFalse((custom / 'linked').exists())
        self.assertEqual(self.application._organize_final_output(
            self.src, self.directory, target=self.src / 'child'), self.src)
        self.assertFalse((self.src / 'child').exists())


    def test_explicit_final_output_moves_top_level_folder_directly_even_on_same_root(self):
        target = self.directory / 'hhh'
        target.mkdir()
        outdir = target / 'session'
        outdir.mkdir()
        intermediate = outdir / 'layer-1'
        intermediate.mkdir()
        archive = intermediate / 'inner.zip'
        archive.write_bytes(b'PK\x03\x04')
        final = outdir / 'layer-2'
        folder = final / 'FS-DS'
        folder.mkdir(parents=True)
        file = folder / 'video.mp4'
        file.write_bytes(b'payload')
        host = self.extraction(self.file('source.zip'))
        host.keep_final = True
        host.verify_final = True
        host.layers = 2
        host.outdir = host.final_outdir = str(target)

        with (patch.object(host, '_create_output', return_value=str(outdir)) as create,
              patch.object(host, '_run_one_step', side_effect=[([str(archive)], str(intermediate)),
                                                              ([str(file)], str(final))])):
            host._work()

        create.assert_called_once_with(str(target))
        self.assertEqual(host.result['open_dir'], str(target / 'FS-DS'))
        self.assertEqual(host.result['verified_files'], 1)
        self.assertEqual((target / 'FS-DS' / 'video.mp4').read_bytes(), b'payload')
        self.assertFalse(outdir.exists())

    def test_optional_task_folder_keeps_the_original_final_output_layout(self):
        source = self.file('source.zip')
        target = self.directory / 'hhh'
        subfolder = self.src / 'FS-DS'
        subfolder.mkdir()
        data = subfolder / 'payload.bin'
        data.write_bytes(b'payload')
        task = self.extraction(source)
        self.assertFalse(task.group_final_output)
        task.group_final_output = True
        task.verify_final = True
        task.final_outdir = str(target)
        with (patch.object(task, '_create_output', side_effect=[str(self.directory / 'session'),
                                                               str(target / 'source_解压_123')]),
              patch.object(task, '_run_one_step', return_value=([str(data)], str(self.src)))):
            task._work()
        result = Path(task.result['open_dir'])
        self.assertEqual(result, target / 'source_解压_123')
        self.assertEqual((result / 'FS-DS' / 'payload.bin').read_bytes(), b'payload')
        self.assertEqual(task.result['verified_files'], 1)

    def test_unavailable_final_output_is_reported_and_extracted_files_are_kept(self):
        source = self.file('sample.zip')
        target = self.file('not-a-directory')
        data = self.src / 'payload.bin'
        data.write_bytes(b'extracted')
        host = self.extraction(source)
        host.final_outdir = str(target)
        with (patch.object(host, '_create_output', return_value=str(self.directory)),
              patch.object(host, '_run_one_step', return_value=([str(data)], str(self.src)))):
            host._work()
        self.assertEqual(host.result['error_code'], mx.ErrorCode.OUTPUT_MOVE_FAILED)
        self.assertEqual(data.read_bytes(), b'extracted')
        self.assertEqual(target.read_bytes(), b'test')

    def test_final_verification_follows_renamed_folders_and_skips_removed_cover(self):
        source = self.file('sample.zip')
        task = self.extraction(source)
        task.verify_final = True
        task.delete_final_jpg = True
        outdir = self.directory / 'sample_result'
        outdir.mkdir()
        self.src.rename(outdir / self.src.name)
        layer = outdir / self.src.name
        (outdir / 'media').mkdir()
        (layer / 'media').mkdir()
        video = layer / 'media' / 'file.bin'
        video.write_bytes(b'payload')
        cover = layer / 'cover.jpg'
        cover.write_bytes(b'cover')
        with (patch.object(task, '_create_output', return_value=str(outdir)),
              patch.object(task, '_run_one_step', return_value=([str(video), str(cover)], str(layer)))):
            task._work()
        self.assertIsNone(task.result['error'])
        self.assertEqual(task.result['verified_files'], 1)
        self.assertEqual((outdir / 'media(1)' / 'file.bin').read_bytes(), b'payload')
        self.assertFalse(cover.exists())

    def test_final_verification_reports_a_modified_file_and_keeps_intermediate_layer(self):
        source = self.file('sample.zip')
        task = self.extraction(source)
        task.verify_final = True
        task.keep_final = True
        task.layers = 2
        middle = self.src / 'inner.zip'
        middle.write_bytes(b'PK\x03\x04')
        final = self.directory / 'final-layer'
        final.mkdir()
        target = final / 'payload.bin'
        target.write_bytes(b'before')

        def damage_during_organization(*args, **kwargs):
            target.write_bytes(b'damage')
            return str(final)

        with (patch.object(task, '_create_output', return_value=str(self.directory)),
              patch.object(task, '_run_one_step', side_effect=[([str(middle)], str(self.src)),
                                                              ([str(target)], str(final))]),
              patch.object(task, '_organize_final_output', side_effect=damage_during_organization)):
            task._work()
        self.assertEqual(task.result['error_code'], mx.ErrorCode.OUTPUT_VERIFY_FAILED)
        self.assertNotIn('verified_files', task.result)
        self.assertTrue(middle.is_file())
        self.assertTrue(target.is_file())


class InterfaceAndPackagingTests(WorkspaceTest):
    @unittest.skipUnless(os.name == 'nt', 'Windows instance locking')
    def test_second_launch_forwards_and_a_departed_owner_can_be_replaced(self):
        from launch_inbox import LaunchInbox

        source = str(self.file('测试包.zip'))
        with LaunchInbox(self.directory) as primary, LaunchInbox(self.directory) as second:
            self.assertTrue(primary.try_primary())
            self.assertFalse(second.try_primary())
            received = []
            def take_request():
                deadline = time.monotonic() + 2
                while not received and time.monotonic() < deadline:
                    received.extend(primary.receive())
                    time.sleep(.01)

            receiver = threading.Thread(target=take_request)
            receiver.start()
            try:
                self.assertFalse(second.forward([source], True))
            finally:
                receiver.join(3)
            self.assertEqual(received, [(True, [source])])
            self.assertEqual(primary.receive(), [])

        with LaunchInbox(self.directory) as departed, LaunchInbox(self.directory) as replacement:
            self.assertTrue(departed.try_primary())
            self.assertFalse(replacement.try_primary())
            departed.lock.close()
            self.assertTrue(replacement.forward([source], True))
            self.assertEqual(replacement.receive(), [(True, [source])])

    def test_forwarded_quick_launches_share_the_queue_and_preserve_selection(self):
        app = self.workbench()
        pending, active, forwarded = [str(self.file(f'{name}.zip'))
                                      for name in ('pending', 'active', 'forwarded')]
        app._select_paths([pending])
        existing = self.extraction(active)
        app._tasks[app._source_key(active)] = existing
        inbox = Mock()
        inbox.receive.return_value = [(True, [active, forwarded]), (True, [forwarded])]
        with (patch.object(app, '_dispatch_tasks'), patch.object(app.root, 'deiconify') as restore,
              patch.object(app.root, 'after') as after):
            app._poll_launch_inbox(inbox)
        restore.assert_called_once()
        after.assert_called_once_with(150, app._poll_launch_inbox, inbox)
        self.assertEqual(app._draft_sources, (pending,))
        self.assertIs(app.task_for(active), existing)
        self.assertIsNotNone(app.task_for(forwarded))
        self.assertEqual(len(app._tasks), 2)

    def test_explorer_launch_schedules_extraction_only_for_the_quick_command(self):
        source = str(self.file('测试文件 with spaces.zip'))
        cases = (([mx.QUICK_EXTRACT_FLAG, source], True, [source]),
                 ([source], False, [source]),
                 ([mx.QUICK_EXTRACT_FLAG, source + '.missing'], False, []))
        for args, starts, selection in cases:
            with (self.subTest(args=args), patch.object(mx.sys, 'argv', ['MultiExtract.exe', *args]),
                  patch.object(mx, 'MainApp') as app):
                self.assertEqual(mx.main(), 0)
                app.assert_called_once_with(initial=selection)
                if starts:
                    app.return_value.root.after_idle.assert_called_once_with(app.return_value._start)
                else:
                    app.return_value.root.after_idle.assert_not_called()

    def test_explorer_menu_defaults_on_and_main_page_remembers_opt_out(self):
        def find_button(container):
            for child in container.winfo_children():
                if isinstance(child, ttk.Checkbutton) and child.cget('text') == 'Windows 右键快速解压':
                    return child
                button = find_button(child)
                if button is not None:
                    return button
            return None

        with (patch.object(mx, 'supports_explorer_menu', return_value=True),
              patch.object(mx, 'set_explorer_menu') as register):
            app = self.workbench()
            self.assertTrue(app.explorer_menu_var.get())
            app.root.update_idletasks()
            register.assert_called_once_with(mx.sys.executable, True)

            button = find_button(app.workspace.footer)
            self.assertIsNotNone(button)
            button.invoke()
            register.assert_called_with(mx.sys.executable, False)
            self.assertFalse(mx.Settings(app.settings.path).get('explorer_menu'))

            register.reset_mock()
            app._sync_explorer_menu()
            register.assert_not_called()
            app.toggle_layout_mode()
            button = find_button(app.root)
            self.assertIsNotNone(button)
            self.assertFalse(app.explorer_menu_var.get())
            button.invoke()
            register.assert_called_once_with(mx.sys.executable, True)
            self.assertTrue(mx.Settings(app.settings.path).get('explorer_menu'))

    def test_four_available_cpus_queue_jobs_one_at_a_time(self):
        app = mx.MainApp.__new__(mx.MainApp)
        app._closing = False
        first = SimpleNamespace(thread=None, result=None, start=Mock())
        second = SimpleNamespace(thread=None, result=None, start=Mock())
        app._tasks = {'first': first, 'second': second}
        with patch.object(mx.os, 'process_cpu_count', return_value=4, create=True):
            app._dispatch_tasks()
            first.start.assert_called_once()
            second.start.assert_not_called()
            first.thread, first.result = object(), {'ok': 1}
            app._dispatch_tasks()
            second.start.assert_called_once()

    def tk_root(self):
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f'Tk display unavailable: {exc}')
        self.addCleanup(root.destroy)
        root.withdraw()
        return root

    def workbench(self):
        root = self.tk_root()
        self.enterContext(patch.dict(os.environ, APPDATA=str(self.directory)))
        with (patch.dict(sys.modules, {'tkinterdnd2': None}),
              patch.object(tk, 'Tk', return_value=root), patch.object(mx.EngineManager, 'auto_detect')):
            app = mx.MainApp()

        def cancel_callbacks():
            for job in (app._pump_job, app._resize_job, app._system_theme_job):
                if job is not None:
                    root.after_cancel(job)
            if app.settings_window is not None:
                window = app.settings_window
                for job in (window._live_job, window._save_job):
                    if job is not None:
                        window.win.after_cancel(job)

        self.addCleanup(cancel_callbacks)
        return app

    def test_feedback_checks_only_the_selected_task_log_by_default_and_allows_opt_out(self):
        app = self.workbench()
        app.service.url = 'http://127.0.0.1:8'
        app.service.feedback_url = 'http://127.0.0.1:9'
        with patch('service_ui.webbrowser.open', return_value=True) as open_url:
            app.service.open_tickets()
        open_url.assert_called_once_with('http://127.0.0.1:9/tickets')
        source = str(self.file('chosen.7z'))
        other = str(self.file('other.7z'))
        app.file_var.set(source)
        app._completed_logs[app._source_key(source)] = ('chosen task', 'the error')
        app._completed_logs[app._source_key(other)] = ('other task',)
        app.service.open_feedback()
        form = app.service.feedback
        self.assertTrue(form.include_log.get())
        form.text.insert('1.0', 'feedback test')
        with patch('service_ui.Thread') as worker:
            form.send_button.invoke()
            self.assertEqual(form.payload['log'], 'chosen task\nthe error')
            self.assertEqual(worker.call_args.kwargs['args'][3], 'http://127.0.0.1:9')
            original_id = form.payload['id']
            form.finish(None, 'forced test failure')
            form.log_option.invoke()
            form.send_button.invoke()
        self.assertNotIn('log', form.payload)
        self.assertNotEqual(form.payload['id'], original_id)

    def test_dwm_applies_colors_and_corners_with_legacy_dark_mode_fallback(self):
        window = Mock()
        window.winfo_id.return_value = 12
        get_ancestor = Mock(return_value=34)
        attributes = []

        def set_attribute(hwnd, attribute, value, size):
            attributes.append((hwnd, attribute, value._obj.value, size))
            return -1 if attribute == 20 else 0

        api = SimpleNamespace(user32=SimpleNamespace(GetAncestor=get_ancestor),
                              dwmapi=SimpleNamespace(DwmSetWindowAttribute=Mock(side_effect=set_attribute)))
        with patch.object(window_chrome.ctypes, 'windll', api, create=True):
            window_chrome.apply_dwm_chrome(window, dark=True, border_color='#123456')
            self.assertEqual([row[:3] for row in attributes],
                             [(34, 20, 1), (34, 19, 1), (34, 33, 2), (34, 34, 0x563412)])
            get_ancestor.assert_called_once_with(12, 2)
            attributes.clear()
            window_chrome.apply_dwm_chrome(window, rounded=False, border_color='#??????')
            self.assertEqual([row[1:3] for row in attributes], [(20, 0), (19, 0)])
        with patch.object(window_chrome.ctypes, 'windll', object(), create=True):
            window_chrome.apply_dwm_chrome(window, dark=True)

    def test_windows_taskbar_registration_shows_window_and_applies_chrome(self):
        root = self.tk_root()
        get_ancestor = Mock(return_value=34)
        user32 = SimpleNamespace(GetAncestor=get_ancestor, GetWindowLongW=Mock(return_value=0x80),
                                 SetWindowLongW=Mock(), ShowWindow=Mock(), ReleaseCapture=Mock(),
                                 PostMessageW=Mock(), GetWindowRect=Mock(), MonitorFromWindow=Mock(),
                                 GetMonitorInfoW=Mock())
        app = SimpleNamespace(root=root, appearance=Mock(), _apply_window_chrome=Mock(),
                              set_window_icon=Mock(), _on_close=Mock())
        shell = ttk.Frame(root)
        header = ttk.Frame(shell)
        title = ttk.Label(header)
        with patch.object(window_chrome.ctypes, 'windll', SimpleNamespace(user32=user32), create=True):
            window_chrome.install_window_chrome(app, shell, header, title, modern_ui.action)
            root.update_idletasks()
        self.assertEqual(user32.ShowWindow.call_args_list, [call(34, 0), call(34, 5)])
        user32.SetWindowLongW.assert_called_once_with(34, -20, 0x40000)
        app._apply_window_chrome.assert_called_once_with(root, app.appearance.palette.return_value)
        close = next(child for child in header.winfo_children() if child.cget('text') == '×')
        self.assertEqual(close.cget('style'), 'WorkspaceCaptionClose.TButton')

    def test_system_theme_reads_windows_preference_and_falls_back_to_light(self):
        registry = SimpleNamespace(HKEY_CURRENT_USER=object(), OpenKey=Mock(return_value=nullcontext('key')),
                                   QueryValueEx=Mock(side_effect=[(0, 4), (1, 4), OSError()]))
        with patch.dict(sys.modules, winreg=registry), patch.object(mx.os, 'name', 'nt'):
            self.assertTrue(mx.system_uses_dark_theme())
            self.assertFalse(mx.system_uses_dark_theme())
            self.assertFalse(mx.system_uses_dark_theme())
        registry.OpenKey.assert_called_with(registry.HKEY_CURRENT_USER,
                                           r'Software\Microsoft\Windows\CurrentVersion\Themes\Personalize')
        registry.QueryValueEx.assert_called_with('key', 'AppsUseLightTheme')
        with patch.object(mx.os, 'name', 'posix'):
            self.assertFalse(mx.system_uses_dark_theme())

    def test_system_theme_follows_changes_and_quick_toggle_saves_with_settings_open(self):
        app = self.workbench()
        app.open_settings('theme')
        window = app.settings_window
        with patch.object(mx, 'system_uses_dark_theme', return_value=True) as prefers_dark:
            window.theme_var.set('system')
            window._live()
            self.assertEqual(mx.THEMES['system']['name'], '跟随系统')
            self.assertIn('system', mx.THEME_ORDER)
            self.assertEqual(app.appearance.palette(), app.appearance.palette('dark'))
            self.assertEqual(app.workspace.theme_button.cget('text'), '☀ 浅色')
            prefers_dark.return_value = False
            if os.name == 'nt':
                self.assertIsNotNone(app._system_theme_job)
                app.root.after_cancel(app._system_theme_job)
            app._check_system_theme()
            self.assertEqual(app.appearance.palette(), app.appearance.palette('light'))
            self.assertEqual(app.workspace.theme_button.cget('text'), '☾ 深色')
            app.workspace.theme_button.invoke()
            self.assertEqual(window.theme_var.get(), 'dark')
            self.assertIsNone(app._system_theme_job)
            self.assertEqual(mx.Settings(app.settings.path).get('theme'), 'dark')
            window._cancel()
            self.assertEqual(mx.Settings(app.settings.path).get('theme'), 'dark')
            app.workspace.theme_button.invoke()
            self.assertEqual(mx.Settings(app.settings.path).get('theme'), 'light')

    def test_live_theme_and_fonts_update_settings_engine_and_existing_faq(self):
        app = self.workbench()
        app.open_settings('font')
        app.open_engine_picker()
        app._show_error_help()
        window = app.settings_window
        picker = app.engine_picker
        dialog, faq = next(iter(app._error_faqs.items()))
        with patch.object(mx, 'apply_dwm_chrome') as chrome:
            window.theme_var.set('dark')
            window.font_ui_size_var.set(17)
            window.font_log_size_var.set(14)
            pal = app.appearance.palette()
            chrome.assert_has_calls([call(win, dark=True, border_color=pal['border'])
                                     for win in (app.root, window.win, picker.win, dialog)])
        for win in (window.win, picker.win, dialog):
            self.assertEqual(win.cget('bg'), pal['base'])
        for tab in window.TAB_KEYS:
            self.assertEqual(window.tab_frame(tab).canvas.cget('bg'), pal['base'])
        for widget in (window.engine_text, window.about_text, picker.info, faq, app.txt):
            self.assertEqual(widget.cget('bg'), pal['log_bg'])
            self.assertEqual(widget.cget('fg'), pal['log_fg'])
        self.assertEqual(window.preview.cget('bg'), pal['panel'])
        self.assertEqual(window.font_preview.cget('bg'), pal['panel'])
        self.assertEqual(window.font_preview_log.cget('bg'), pal['log_bg'])
        for widget, font in ((window.about_text, app.appearance.ui_font()),
                             (picker.info, app.appearance.ui_font()),
                             (faq, app.appearance.ui_font(-1)),
                             (window.font_preview, app.appearance.ui_font()),
                             (window.font_preview_log, app.appearance.log_font())):
            self.assertEqual(tuple(map(str, app.root.tk.splitlist(widget.cget('font')))), tuple(map(str, font)))
        dialog.destroy()
        self.assertEqual(app._error_faqs, {})

    def test_style_application_short_circuits_and_keys_on_palette_font_dpi_and_theme(self):
        root = self.tk_root()
        settings = mx.Settings(self.directory / 'config.json')
        appearance = mx.Appearance(root, settings)
        app = SimpleNamespace(root=root, appearance=appearance, _dpi_factor=Mock(return_value=1))
        palette = appearance.apply_theme()
        with (patch.object(modern_ui, 'install_button_background', wraps=modern_ui.install_button_background) as buttons,
              patch.object(modern_ui, 'install_field_styles', wraps=modern_ui.install_field_styles) as fields,
              patch.object(modern_ui, '_apply_combobox_popup', wraps=modern_ui._apply_combobox_popup) as popups):
            modern_ui.apply_style(app, palette)
            modern_ui.apply_style(app, dict(palette))
            self.assertEqual((buttons.call_count, fields.call_count, popups.call_count), (1, 1, 1))
            modern_ui.apply_style(app, palette, force=True)
            settings.set('font_ui_size', 17)
            modern_ui.apply_style(app, palette)
            app._dpi_factor.return_value = 1.5
            modern_ui.apply_style(app, palette)
            palette = dict(palette, border='#123456')
            modern_ui.apply_style(app, palette)
            ttk.Style(root).theme_use('default')
            modern_ui.apply_style(app, palette)
            self.assertEqual((buttons.call_count, fields.call_count, popups.call_count), (6, 6, 6))
            self.assertEqual(ttk.Style(root).configure('WorkspaceHistory.Treeview')['rowheight'], 36)

    def test_button_styles_use_accent_hover_danger_close_and_entry_surfaces(self):
        root = self.tk_root()
        appearance = mx.Appearance(root, mx.Settings(self.directory / 'config.json'))
        app = SimpleNamespace(root=root, appearance=appearance, _dpi_factor=lambda: 1)
        style = ttk.Style(root)
        for mode, hover in (('light', '#1f4da6'), ('dark', '#68abff')):
            with self.subTest(mode=mode):
                palette = appearance.apply_theme(appearance.palette(mode))
                modern_ui.apply_style(app, palette)
                for name in ('WorkspacePrimary.TButton', 'WorkspaceCardPrimary.TButton'):
                    self.assertEqual(style.lookup(name, 'background', ('active',)), hover)
                    self.assertEqual(style.lookup(name, 'foreground', ('active',)), palette['accent_fg'])
                for name in ('WorkspaceAction.TButton', 'WorkspaceCardAction.TButton'):
                    self.assertEqual(style.lookup(name, 'background'), palette['entry_bg'])
                    self.assertEqual(style.lookup(name, 'bordercolor'), palette['border'])
                self.assertEqual(style.lookup('WorkspaceCardDanger.TButton', 'background', ('active',)),
                                 '#b91c1c')
                self.assertEqual(style.lookup('WorkspaceCaptionClose.TButton', 'background', ('active',)),
                                 '#dc2626')
                self.assertEqual(style.lookup('WorkspaceCaptionClose.TButton', 'foreground', ('active',)),
                                 '#ffffff')

    def test_round_skin_draws_at_twice_size_and_resamples_with_lanczos(self):
        if modern_ui.Image is None:
            self.skipTest('Pillow unavailable')
        root = self.tk_root()
        appearance = mx.Appearance(root, mx.Settings(self.directory / 'config.json'))
        app = SimpleNamespace(root=root, appearance=appearance, _dpi_factor=lambda: 1)
        palette = appearance.apply_theme()
        image = modern_ui.Image
        with (patch.object(image, 'new', wraps=image.new) as new,
              patch.object(image.Image, 'resize', autospec=True, side_effect=image.Image.resize) as resize):
            modern_ui.apply_style(app, palette)
        self.assertEqual({args[1] for args, _ in new.call_args_list}, {(60, 60), (28, 28), (32, 32)})
        self.assertEqual({args[1] for args, _ in resize.call_args_list}, {(30, 30), (14, 14), (16, 16)})
        self.assertTrue(all(args[2] == image.Resampling.LANCZOS for args, _ in resize.call_args_list))

    def test_fit_label_caches_measurements_bounds_cache_and_refreshes_after_font_change(self):
        root = self.tk_root()
        content = 'MultiExtract ' * 5
        variable = tk.StringVar(root, value=content)
        label = mx.FitLabel(root, var=variable, font=('Arial', 8), chars=10)
        with (patch.object(label, 'winfo_width', return_value=80) as width,
              patch.object(label, '_measure', wraps=label._measure) as measure):
            label._render()
            shown = label.cget('text')
            old_font = label._font
            measure.reset_mock()
            label._on_cfg()
            variable.set(content)
            measure.assert_not_called()
            for pixels in range(10, 80):
                width.return_value = pixels
                label._render()
            self.assertEqual(len(label._render_cache), 64)
            width.return_value = 80
            label.configure(font=('Arial', 24))
            label.invalidate_font()
            self.assertIsNot(label._font, old_font)
            self.assertEqual(len(label._render_cache), 1)
            self.assertLess(len(label.cget('text')), len(shown))
        label.destroy()
        self.assertFalse(variable.trace_info())

    def test_history_menu_statuses_delete_and_confirmed_clear(self):
        app = self.workbench()
        workspace = app.workspace
        history = app.task_history
        paths = {name: str(self.file(f'{name}.zip')) for name in ('done', 'failed', 'partial', 'cancelled', 'new')}
        result_dir = self.directory / 'results'
        result_dir.mkdir()
        outcomes = {
            'done': {'ok': 1, 'total': 1, 'open_dir': str(result_dir)},
            'failed': {'ok': 0, 'total': 1, 'error': True},
            'partial': {'ok': 1, 'total': 2},
            'cancelled': {'ok': 0, 'total': 1, 'cancelled': True},
        }
        for name, source in paths.items():
            history.remember(source)
            if name in outcomes:
                history.finish(source, outcomes[name])
        workspace.update_history()
        tree = workspace.history
        rows = {Path(tree.item(row, 'text').split()[-1]).stem: row for row in tree.get_children()}
        self.assertEqual({name: tree.item(row, 'text') for name, row in rows.items()},
                         {'done': '✓ done.zip', 'failed': '✕ failed.zip', 'partial': '✕ partial.zip',
                          'cancelled': '◌ cancelled.zip', 'new': 'new.zip'})
        menu = workspace.history_menu
        event = SimpleNamespace(y=0, x_root=10, y_root=20)
        with (patch.object(tree, 'identify_row', return_value=rows['done']) as identify,
              patch.object(menu, 'tk_popup') as popup, patch.object(workspace, 'open_folder') as open_folder):
            self.assertEqual(workspace.popup_history_menu(event), 'break')
            popup.assert_called_once_with(10, 20)
            self.assertEqual(menu.entrycget(0, 'label'), '打开结果文件夹')
            self.assertEqual(menu.entrycget(1, 'label'), '打开源文件位置')
            menu.invoke(0)
            menu.invoke(1)
            self.assertEqual(open_folder.call_args_list, [call(str(result_dir)), call(str(self.directory))])
            identify.return_value = rows['failed']
            app._tasks[app._source_key(paths['failed'])] = self.extraction(paths['failed'])
            workspace.popup_history_menu(event)
            self.assertEqual(menu.entrycget(0, 'state'), 'disabled')
            self.assertEqual(menu.entrycget(1, 'state'), 'normal')
            self.assertEqual(menu.entrycget(3, 'state'), 'disabled')
            self.assertEqual(menu.entrycget(4, 'state'), 'disabled')
            app._tasks.clear()

        self.assertTrue(tree.bind('<Button-3>'))
        self.assertTrue(tree.bind('<Delete>'))
        app.file_var.set(paths['new'])
        self.assertEqual(workspace.delete_selected_history(None), 'break')
        self.assertNotIn(paths['new'], history)
        self.assertEqual(app.file_var.get(), paths['new'])
        with patch.object(mx.messagebox, 'askyesno', side_effect=[False, True]) as confirm:
            workspace.clear_history()
            self.assertTrue(tree.get_children())
            workspace.clear_history()
            self.assertFalse(tree.get_children())
            self.assertEqual(confirm.call_count, 2)
        self.assertEqual(TaskHistory(history.path).ordered(), [])

    def test_password_visibility_is_per_layer_masks_candidates_and_survives_layout_rebuild(self):
        app = self.workbench()
        app.workspace.select_layer_count(2)
        app.rows[0]['pw'].set('typed')
        app.rows[1]['pw'].set('other')
        first, second = app.workspace.layer_passwords
        toggle = next(w for w in first.master.winfo_children()
                      if isinstance(w, ttk.Button) and w.cget('text') == '隐藏')
        self.assertEqual(first.cget('show'), '')
        toggle.invoke()
        self.assertEqual(toggle.cget('text'), '显示')
        self.assertEqual(first.cget('show'), '•')
        self.assertEqual(first.get(), 'typed')
        self.assertFalse(first.cget('values'))
        self.assertEqual(second.cget('show'), '')
        app.toggle_layout_mode()
        self.assertEqual(app._password_fields[0].cget('show'), '•')
        app.toggle_layout_mode()
        first = app.workspace.layer_passwords[0]
        toggle = next(w for w in first.master.winfo_children()
                      if isinstance(w, ttk.Button) and w.cget('text') == '显示')
        toggle.invoke()
        self.assertEqual(toggle.cget('text'), '隐藏')
        self.assertEqual(first.cget('show'), '')
        self.assertEqual(first.cget('values'), ('typed', 'other'))

    def test_settings_clear_passwords_confirms_and_refreshes_fields_and_saved_profiles(self):
        app = self.workbench()
        app.rows[0]['pw'].set('saved')
        app.rows[0]['mode'].set('force')
        app.rows[0]['ext'].set('7z')
        self.assertTrue(app._save_active_layer_profile(force=True))
        app.workspace.select_layer_count(2)
        app.rows[0]['pw'].set('unsaved')
        app.open_settings('engine')
        window = app.settings_window
        button = window.clear_passwords_button
        self.assertEqual(button.cget('text'), '清空记忆密码（1）')
        self.assertIn('saved', app.workspace.layer_passwords[0].cget('values'))
        with patch.object(mx.messagebox, 'askyesno', side_effect=[False, True]) as confirm:
            button.invoke()
            self.assertEqual(app.passwords.choices(), ['saved'])
            button.invoke()
            self.assertEqual(confirm.call_count, 2)
        self.assertEqual(button.cget('text'), '清空记忆密码（0）')
        self.assertEqual(str(button.cget('state')), 'disabled')
        self.assertEqual(app.workspace.layer_passwords[0].cget('values'), ('unsaved',))
        app.workspace.select_layer_count(1)
        self.assertEqual(app.rows[0]['pw'].get(), '')
        self.assertEqual(app.rows[0]['mode'].get(), 'force')
        self.assertEqual(app.rows[0]['ext'].get(), '7z')
        self.assertNotIn('saved', PasswordKeeper(5).choices())

    def test_auto_open_option_persists_in_both_layouts_and_opens_only_full_success(self):
        app = self.workbench()
        result = {'ok': 2, 'total': 2, 'open_dir': str(self.directory), 'error': None}

        def auto_open_check(container):
            return next(w for w in container.winfo_children()
                        if isinstance(w, ttk.Checkbutton) and w.cget('text') == '完成后自动打开结果目录')

        source = str(self.file('archive.zip'))

        def finish(outcome):
            app.task_history.begin(source)
            task = self.extraction(source)
            task.auto_open = app.auto_open_result_var.get()
            task.result = outcome
            app._tasks[app._source_key(source)] = task
            app._collect_finished_tasks()
            self.assertFalse(app.busy)

        self.assertFalse(mx.Settings(app.settings.path).get('auto_open_result'))
        with (patch.object(mx, 'open_folder') as open_folder,
              patch.object(mx.messagebox, 'showinfo')):
            finish(result)
            open_folder.assert_not_called()
            app.open_settings()
            auto_open_check(app.workspace.options).invoke()
            app.settings_window._auto_save()
            self.assertTrue(mx.Settings(app.settings.path).get('auto_open_result'))
            for outcome in (dict(result, ok=1), dict(result, error='failure'), dict(result, cancelled=True),
                            dict(result, open_dir=str(self.directory / 'missing')), dict(result, open_dir=None)):
                finish(outcome)
            open_folder.assert_not_called()
            finish(result)
            open_folder.assert_called_once_with(str(self.directory))
            open_folder.reset_mock()
            app.toggle_layout_mode()
            self.assertTrue(app.auto_open_result_var.get())
            finish(result)
            open_folder.assert_called_once_with(str(self.directory))
            auto_open_check(app._drawer_pw).invoke()
            self.assertFalse(mx.Settings(app.settings.path).get('auto_open_result'))
            open_folder.reset_mock()
            finish(result)
            open_folder.assert_not_called()

    def test_drop_combines_files_and_folder_deduplicates_and_skips_continuations(self):
        app = self.workbench()
        first = self.file('压 缩 包.zip')
        second = self.file('second.7z')
        disguised = self.file('disguised.bin', b'Rar!\x1a\x07\x00')
        volume = self.file('multipart.7z.001')
        continuation = self.file('multipart.7z.002')
        self.file('video.mp4')
        self.file('readme.txt')
        (self.directory / 'subfolder').mkdir()
        (self.directory / 'subfolder/nested.zip').touch()
        paths = (first, self.directory / 'missing', self.directory, second, continuation)
        data = ' '.join('{' + p.as_posix() + '}' for p in paths)
        app._on_drop(SimpleNamespace(data=data))
        self.assertEqual(app.file_var.get(), str(first))
        self.assertEqual(set(app._draft_sources), {str(p) for p in (first, second, disguised, volume)})
        self.assertEqual(app.go_btn.cget('text'), '解压已选 4 个文件')
        with patch.object(mx.filedialog, 'askdirectory', return_value=str(self.directory)):
            app._browse_source_dir()
        self.assertEqual(set(app._draft_sources), {str(p) for p in (first, second, disguised, volume)})

    def test_pending_files_can_be_unselected_before_start_in_both_layouts(self):
        app = self.workbench()
        first, second, last = [str(self.file(f'{name}.zip')) for name in ('first', 'second', 'last')]
        app._on_drop(SimpleNamespace(data=' '.join('{' + path + '}' for path in (first, second, last))))
        workspace = app.workspace
        tree = workspace.history
        self.assertEqual([(tree.item(row, 'text'), tree.set(row, 'time')) for row in tree.get_children()],
                         [('first.zip', '待开始'), ('second.zip', '待开始'), ('last.zip', '待开始')])
        self.assertEqual(app.cancel_btn.cget('text'), '取消选择')
        self.assertTrue(app.cancel_btn.winfo_manager())

        with (patch.object(tree, 'identify_row', return_value='1'),
              patch.object(workspace.history_menu, 'tk_popup')):
            workspace.popup_history_menu(SimpleNamespace(y=0, x_root=10, y_root=20))
            self.assertEqual(workspace.history_menu.entrycget(3, 'label'), '取消选择')
            workspace.history_menu.invoke(3)
        self.assertEqual(app._draft_sources, (first, last))
        self.assertEqual(app.file_var.get(), first)
        self.assertEqual(app.go_btn.cget('text'), '解压已选 2 个文件')

        app.toggle_layout_mode()
        self.assertEqual(app._compact_sources, [first, last])
        app._compact_tasks.current(1)
        app._select_compact_task(None)
        app.cancel_btn.invoke()
        self.assertEqual(app._draft_sources, (first,))
        self.assertEqual(app.file_var.get(), first)
        app.cancel_btn.invoke()
        self.assertEqual(app._draft_sources, ())
        self.assertEqual(app.file_var.get(), '')
        self.assertEqual(str(app.go_btn.cget('state')), 'disabled')
        self.assertEqual(app.task_history.ordered(), [])
        self.assertTrue(all(Path(path).is_file() for path in (first, second, last)))

        app._select_paths((first, second))
        app._cancel()
        self.assertEqual(app.file_var.get(), second)
        with patch.object(app, '_dispatch_tasks'):
            app.go_btn.invoke()
        self.assertIsNone(app.task_for(first))
        self.assertIsNotNone(app.task_for(second))
        self.assertEqual(app.cancel_btn.cget('text'), '取消解压')

    def test_unselecting_a_pending_rerun_preserves_its_previous_history(self):
        app = self.workbench()
        source = str(self.file('old.zip'))
        app.task_history.begin(source)
        app.task_history.finish(source, {'ok': 1, 'total': 1})
        original = app.task_history.result(source)
        app._select_paths([source])
        self.assertEqual(len(app.workspace.history.get_children()), 1)
        app.workspace.delete_selected_history(None)
        self.assertEqual(app.file_var.get(), '')
        self.assertEqual(app.task_history.result(source), original)
        self.assertEqual(len(app.workspace.history.get_children()), 1)
        self.assertTrue(Path(source).is_file())

    def test_parallel_tasks_can_move_first_result_and_cancel_second_independently(self):
        app = self.workbench()
        sources = []
        for name in ('first', 'second', 'third', 'appended'):
            folder = self.directory / name
            folder.mkdir()
            archive = folder / 'same.zip'
            with zipfile.ZipFile(archive, 'w') as package:
                package.writestr('FS-DS/result.txt', name)
            sources.append(str(archive))
        output = self.directory / 'output'
        app.outdir_var.set(str(output))
        final_output = self.directory / 'final'
        app.final_out_var.set(str(final_output))
        app.engine.found = {'7zip': 'test'}
        started = {source: threading.Event() for source in sources}
        finish = {source: threading.Event() for source in sources}

        def extract(engine, source, directory, *, cancel_event, line_cb, **_options):
            started[source].set()
            line_cb(Path(source).parent.name)
            deadline = time.monotonic() + 5
            while not finish[source].wait(.01):
                if cancel_event.is_set():
                    raise mx.AppError(mx.ErrorCode.CANCELLED)
                if time.monotonic() > deadline:
                    raise AssertionError('worker was not released')
            with zipfile.ZipFile(source) as package:
                package.extractall(directory)
            return [str(Path(directory) / 'FS-DS' / 'result.txt')]

        with patch.object(mx.EngineManager, 'extract', extract):
            app._select_paths(sources[:3])
            app.go_btn.invoke()
            first, second, third = [app.task_for(source) for source in sources[:3]]
            self.assertTrue(started[sources[0]].wait(2))
            self.assertTrue(started[sources[1]].wait(2))
            self.assertIsNone(third.thread)
            self.assertIsNot(first.cancel_event, second.cancel_event)
            self.assertIsNot(first.engine, second.engine)

            app._select_paths(sources[3:])
            self.assertEqual(str(app.go_btn.cget('state')), 'normal')
            self.assertEqual(str(app.workspace.source_picker.cget('state')), 'normal')
            app.go_btn.invoke()
            appended = app.task_for(sources[3])
            self.assertIsNone(appended.thread)

            finish[sources[0]].set()
            first.thread.join(2)
            app._collect_finished_tasks()
            self.assertTrue(started[sources[2]].wait(2))
            self.assertTrue(second.thread.is_alive())
            first_result = app.task_history.result(sources[0])
            first_output = Path(first_result['open_dir'])
            self.assertEqual(first_output.parent, final_output)
            self.assertEqual((first_output / 'result.txt').read_text(), 'first')
            moved = first_output.rename(self.directory / 'moved')
            app._load_file(sources[0], from_history=True)
            self.assertEqual(app.progress_label.get(), '完成 1/1 层')
            self.assertIn('    first', app.txt.get('1.0', 'end'))
            self.assertNotIn('    second', app.txt.get('1.0', 'end'))
            self.assertIsNone(app._selected_output())
            self.assertTrue(app.workspace.can_remove_history(sources[0]))

            app._load_file(sources[1], from_history=True)
            self.assertEqual(str(app.cancel_btn.cget('state')), 'normal')
            app.toggle_layout_mode()
            self.assertEqual(app.layout_mode, 'compact')
            self.assertIn('same.zip', app._compact_tasks.get())
            app.cancel_btn.invoke()
            second.thread.join(2)
            app._collect_finished_tasks()
            self.assertTrue(started[sources[3]].wait(2))
            self.assertTrue(app.task_history.result(sources[1])['cancelled'])
            self.assertFalse(third.cancel_event.is_set())
            self.assertFalse(appended.cancel_event.is_set())
            for source, task in ((sources[2], third), (sources[3], appended)):
                finish[source].set()
                task.thread.join(2)
            app._collect_finished_tasks()
        self.assertFalse(app.busy)
        results = [app.task_history.result(source) for source in sources]
        remaining = [Path(results[index]['open_dir']) for index in (2, 3)]
        self.assertEqual({path.name for path in remaining}, {'FS-DS', 'FS-DS(1)'})
        self.assertTrue(all(path.parent == final_output for path in remaining))
        for path, name in zip(remaining, ('third', 'appended')):
            self.assertEqual((path / 'result.txt').read_text(), name)
        self.assertTrue(all('log_path' not in result for result in results))
        self.assertFalse((app.passwords.dir / 'logs').exists())
        app._load_file(sources[0], from_history=True)
        exported = self.directory / 'manual.log'
        with patch.object(mx.filedialog, 'asksaveasfilename', side_effect=['', str(exported)]):
            app._export_log()
            self.assertFalse(exported.exists())
            app._export_log()
        report = exported.read_text(encoding='utf-8')
        self.assertIn('    first', report)
        self.assertNotIn('    second', report)
        self.assertEqual((moved / 'result.txt').read_text(), 'first')
        for result, content in zip(results[2:], ('third', 'appended')):
            result_dir = Path(result['open_dir'])
            self.assertEqual(result_dir.parent, final_output)
            self.assertEqual((result_dir / 'result.txt').read_text(), content)
        self.assertNotEqual(results[2]['open_dir'], results[3]['open_dir'])
        self.assertIsNone(app._selected_output())
        reloaded = TaskHistory(app.task_history.path).result(sources[0])
        self.assertIsNone(app._result_output(reloaded))

    def test_cancel_queued_task_on_close_without_starting_it(self):
        app = self.workbench()
        source = str(self.file('queued.zip'))
        app.task_history.begin(source)
        task = self.extraction(source)
        app._tasks[app._source_key(source)] = task
        app._on_close()
        app.root.after_cancel(app._pump_job)
        with patch.object(app, '_close_window') as close:
            app._pump()
        close.assert_called_once_with()
        self.assertTrue(app.task_history.result(source)['cancelled'])
        self.assertIsNone(task.thread)

    def test_delete_saved_logs_leaves_running_task_and_other_files_intact(self):
        app = self.workbench()
        directory = app.passwords.dir / 'logs'
        directory.mkdir()
        old = directory / '20261209_010101.log'
        recent = directory / '20261209_020202_a6cpj_r2.log'
        pending = directory / '20261209_030303_iss2c0d0.tmp'
        unrelated = directory / 'notes.log'
        for file in (old, recent, pending, unrelated):
            file.touch()
        source = str(self.file('one.zip'))
        app.task_history.begin(source)
        active = self.extraction(source)
        app._tasks[app._source_key(source)] = active
        with (patch.object(mx.messagebox, 'askyesno', side_effect=[False, True]),
              patch.object(mx.messagebox, 'showinfo')):
            app._delete_saved_logs()
            self.assertTrue(old.exists())
            app._delete_saved_logs()
        self.assertEqual(sorted(directory.iterdir()), [pending, unrelated])
        self.assertFalse(active.cancel_event.is_set())
        self.assertIn(source, app.task_history)

    def test_missing_peazip_result_prompts_in_both_layouts(self):
        app = self.workbench()
        source = str(self.file('missing.pea'))
        for layout in ('workbench', 'compact'):
            with self.subTest(layout=layout):
                self.assertEqual(app.layout_mode, layout)
                app._load_file(source)
                app.task_history.begin(source)
                task = self.extraction(source)
                task.result = {'ok': 0, 'total': 1, 'error': 'missing', 'error_code': mx.ErrorCode.PEA_NOT_FOUND}
                app._tasks[app._source_key(source)] = task
                with (patch.object(app, '_prompt_peazip_download') as prompt,
                      patch.object(mx.messagebox, 'showerror') as show_error):
                    app._collect_finished_tasks()
                    app.root.update_idletasks()
                self.assertEqual(app.progress_label.get(), '需要安装 PeaZip')
                show_error.assert_not_called()
                prompt.assert_called_once_with()
                if layout == 'workbench':
                    app.toggle_layout_mode()

    def test_appearance_updates_existing_popdown_and_reuses_evicted_element(self):
        root = self.tk_root()
        settings = mx.Settings(self.directory / 'config.json')
        appearance = mx.Appearance(root, settings)
        app = SimpleNamespace(root=root, appearance=appearance, _dpi_factor=lambda: 1)
        style = ttk.Style(root)
        pal = appearance.apply_theme()
        modern_ui.apply_style(app, pal)
        original_layout = style.layout('WorkspaceAction.TButton')
        ttk.Button(root, style='WorkspaceAction.TButton', text='Test').pack()
        combo = ttk.Combobox(root, style='Workspace.TCombobox', values=('test',))
        combo.pack()
        popdown = root.tk.call('ttk::combobox::PopdownWindow', combo)
        listbox = f'{popdown}.f.l'
        self.assertEqual(root.tk.call(listbox, 'cget', '-selectbackground'), pal['select_bg'])
        for value in range(12):
            current = dict(pal, entry_bg=f'#{value:02x}3030', select_bg=f'#{value:02x}5060')
            modern_ui.apply_style(app, current)
        self.assertEqual(root.tk.call(listbox, 'cget', '-background'), current['entry_bg'])
        self.assertEqual(root.tk.call(listbox, 'cget', '-selectbackground'), current['select_bg'])
        self.assertEqual(style.lookup('Workspace.TCombobox', 'fieldbackground'), current['entry_bg'])
        if modern_ui.Image is not None:
            self.assertEqual(len(app._workspace_images), 8)
            self.assertNotEqual(style.layout('WorkspaceAction.TButton'), original_layout)
            modern_ui.apply_style(app, pal)
            self.assertEqual(style.layout('WorkspaceAction.TButton'), original_layout)
            root.update_idletasks()
            image = f'mx_{style.theme_use()}_{original_layout[0][0]}_0'
            self.assertEqual(root.tk.call('image', 'width', image), 30)

    def test_settings_thumbnail_cache_reuses_image_and_refreshes_on_file_change(self):
        root = self.tk_root()
        source = self.directory / 'background.png'
        original = tk.PhotoImage(master=root, width=600, height=400)
        original.put('#123456', to=(0, 0, 600, 400))
        original.write(str(source), format='png')
        window = mx.SettingsWindow.__new__(mx.SettingsWindow)
        window.win = root
        window.draft = {'custom_image': str(source)}
        window._thumb_key = window._thumb = window._thumb_error = None
        window.app = SimpleNamespace(appearance=mx.Appearance(root, mx.Settings(self.directory / 'config.json')))
        window.preview, window.font_preview, window.font_preview_log, window.image_info_var = (Mock() for _ in range(4))
        with patch.object(mx, 'HAS_PIL', False):
            window._refresh_preview()
            first = window._thumb
            self.assertLessEqual(first.width(), 300)
            self.assertLessEqual(first.height(), 150)
            window.draft.update(image_dim=50, image_blend=30)
            window._refresh_preview()
            self.assertIs(window._thumb, first)
            stat = source.stat()
            os.utime(source, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000_000))
            window._refresh_preview()
            self.assertIsNot(window._thumb, first)

    def test_settings_slider_reschedules_preview_after_25ms(self):
        window = mx.SettingsWindow.__new__(mx.SettingsWindow)
        window._live_job = None
        window.win = Mock()
        window.win.after.side_effect = ['first', 'second']
        window._live = Mock()
        window._schedule_live('20')
        window._schedule_live('21')
        window.win.after_cancel.assert_called_once_with('first')
        self.assertEqual(window._live_job, 'second')
        window.win.after.assert_called_with(25, window._live)
        window._live.assert_not_called()

    def test_startup_preserves_saved_appearance_and_both_layouts_work_without_pillow(self):
        root = self.tk_root()
        settings_path = self.directory / 'MultiExtract' / 'config.json'
        settings_path.parent.mkdir()
        settings = mx.Settings(settings_path)
        expected = {'theme': 'dark', 'image_blend': 43, 'font_ui': 'Arial', 'font_ui_size': 12, 'font_ui_bold': True}
        settings.update(expected)
        settings.save()
        with (patch.dict(os.environ, APPDATA=str(self.directory)),
              patch.dict(sys.modules, {'tkinterdnd2': None}), patch.object(tk, 'Tk', return_value=root),
              patch.object(mx.EngineManager, 'auto_detect'), patch.object(modern_ui, 'Image', None),
              patch.object(mx, 'HAS_PIL', False)):
            app = mx.MainApp()
            self.assertEqual({key: app.settings.get(key) for key in expected}, expected)
            self.assertEqual(app.layout_mode, 'workbench')
            self.assertEqual(ttk.Style(root).lookup('WorkspaceAction.TButton', 'font'),
                             'Arial 12 bold')
            app.rows[0]['pw'].set('temporary')
            for mode in ('compact', 'workbench'):
                app.toggle_layout_mode()
                self.assertEqual(app.layout_mode, mode)
                self.assertEqual(app.rows[0]['pw'].get(), 'temporary')
            for shortcut in ('<Control-o>', '<Control-q>', '<Control-comma>', '<F1>', '<Control-Return>'):
                self.assertTrue(root.bind(shortcut))
            app.file_var.set(str(self.file('archive.enc', b'SSEFE')))
            app._log('previous task')
            with patch.object(mx.ExtractionTask, '_work') as work:
                app._start()
                task = app.task_for(app.file_var.get())
                task.thread.join(timeout=1)
            work.assert_called_once()
            self.assertNotIn('previous task', task.log_since(0)[0])
            app._clear_log()
            self.assertEqual(app.txt.get('1.0', 'end-1c'), '')
            root.after_cancel(app._pump_job)
            if app._resize_job is not None:
                root.after_cancel(app._resize_job)

    def test_diagnoses_both_legacy_and_pyinstaller_6_tcl_layouts(self):
        layouts = (('tcl/tcl8.6', 'tcl/tk8.6'), ('_tcl_data', '_tk_data'))
        for index, (tcl_dir, tk_dir) in enumerate(layouts):
            with self.subTest(tcl_dir=tcl_dir):
                bundle = self.directory / f'bundle-{index}'
                for rel, name in ((tcl_dir, 'init.tcl'), (tk_dir, 'tk.tcl')):
                    directory = bundle / rel
                    directory.mkdir(parents=True)
                    (directory / name).touch()
                with (patch.object(sys, 'frozen', True, create=True),
                      patch.object(sys, '_MEIPASS', str(bundle), create=True), patch.object(tk, 'Tk')):
                    self.assertEqual(mx.diagnose_environment(), [])

    def test_compatibility_entry_exports_main_and_core_symbols(self):
        spec = importlib.util.spec_from_file_location('legacy_entry', ROOT / '多层解压工具v3.5.13.py')
        legacy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(legacy)
        self.assertIs(legacy.main, mx.main)
        self.assertIs(legacy.MainApp, mx.MainApp)

    def test_all_python_sources_compile_without_syntax_warnings(self):
        with warnings.catch_warnings():
            warnings.simplefilter('error', SyntaxWarning)
            for path in sorted((*ROOT.glob('*.py'), *(ROOT / 'tests').glob('*.py'))):
                with self.subTest(path=path.name):
                    compile(path.read_bytes(), str(path), 'exec')


if __name__ == '__main__':
    unittest.main()
