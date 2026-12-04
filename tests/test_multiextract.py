import concurrent.futures
import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import warnings
import zipfile

import modern_ui
import multiextract as mx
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

    def app(self):
        app = mx.MainApp.__new__(mx.MainApp)
        app.cancel_event = threading.Event()
        app._log = Mock()
        return app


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
        app = self.app()
        continuations = [self.file(name, b'PK\x03\x04') for name in (
            'a.part2.rar', 'a.zip.002', 'a.r00', 'a.z01', 'a.c00')]
        self.assertIsNone(app._find_next_layer(continuations))
        for name in ('a.zip.001', 'a.7z.001', 'a.part1.rar', 'a.rar'):
            archive = self.file(name)
            self.assertEqual(app._find_next_layer([*continuations, archive]), archive)

    def test_first_volume_reaches_engine_at_original_path(self):
        app = self.app()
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
        app = self.app()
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
        app = self.app()
        header = b'PK\x03\x04\x14\x00'
        source = self.file('stream.bin', bytes(1024 * 1024) + b''.join(
            header + bytes([marker]) for marker in range(4)))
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
            with self.app()._prepare_archive(source, 'zip', self.directory, 'locked'):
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

    def test_encrypted_containers_try_typed_then_history_and_record_used_password(self):
        for fmt, failure in (('enc', 'password_wrong'), ('pea', 'failed')):
            with self.subTest(fmt=fmt):
                app = self.app()
                app.passwords = Mock()
                app.passwords.candidates_for.return_value = ['typed', None, 'history']
                app._update_file_progress = Mock()
                source = self.file(f'sample.{fmt}')
                with patch.object(mx, 'decrypt_container', side_effect=[
                    DecryptionError(failure, 'rejected'), ['output.txt'],
                ]) as decrypt:
                    files, destination = app._decrypt_layer(source, self.directory, 'typed', 1, fmt)
                self.assertEqual([call.args[3] for call in decrypt.call_args_list], ['typed', 'history'])
                self.assertEqual(files, ['output.txt'])
                self.assertEqual(Path(destination).parent, self.directory)
                app.passwords.record_success.assert_called_once_with('history')

    def test_encrypted_container_requires_nonempty_candidate(self):
        app = self.app()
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
        self.application = self.app()
        self.application.organize_var = Mock()
        self.application.organize_var.get.return_value = True
        self.application.final_out_var = Mock()
        self.application.final_out_var.get.return_value = ''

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
        self.application.final_out_var.get.return_value = str(custom)
        (self.src / 'cover.jpeg').touch()
        (self.src / 'readme.txt').touch()
        self.assertEqual(Path(self.application._organize_final_output(self.src, self.directory)), custom)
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
        self.application.final_out_var.get.return_value = str(custom)
        with patch.object(Path, 'is_junction', lambda path: path == linked, create=True):
            self.application._organize_final_output(self.src, self.directory)
        self.assertTrue(linked.is_dir())
        self.assertFalse((custom / 'linked').exists())
        self.application.final_out_var.get.return_value = str(self.src / 'child')
        self.assertEqual(self.application._organize_final_output(self.src, self.directory), self.src)
        self.assertFalse((self.src / 'child').exists())


class InterfaceAndPackagingTests(WorkspaceTest):
    def tk_root(self):
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f'Tk display unavailable: {exc}')
        self.addCleanup(root.destroy)
        root.withdraw()
        return root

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
            with patch.object(app, '_work') as work:
                app._start()
                app._worker.join(timeout=1)
            work.assert_called_once()
            self.assertNotIn('previous task', app._disk_lines)
            app._log('old log')
            app._clear_log()
            self.assertFalse(app._disk_lines)
            self.assertTrue(app.logq.empty())
            root.after_cancel(app._pump_job)
            if app._resize_job is not None:
                root.after_cancel(app._resize_job)

    def test_ui_callback_handles_tcl_teardown_and_pump_handles_missing_worker(self):
        app = self.app()
        app.root = Mock()
        app.root.after.side_effect = tk.TclError('closed')
        app._closing = False
        app._ui_call(Mock())
        app.root.after.assert_called_once()
        app._closing = True
        app._ui_call(Mock())
        app.root.after.assert_called_once()
        app._worker = None
        app._close_window = Mock()
        app._pump()
        app._close_window.assert_called_once()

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
