import struct
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch
import zipfile

from multipack_core import Cancelled, Layer, PackError, _has_video_track, _wrap_mp4, create_package, package_destination
from multipack_state import DEFAULT_LAYERS, PackState, load_state, save_state


def box(kind, data):
    return struct.pack('>I4s', len(data) + 8, kind) + data


def carrier(handler):
    track = box(b'trak', box(b'mdia', box(b'hdlr', b'\x00' * 8 + handler)))
    return box(b'ftyp', b'isom' + b'\x00' * 4) + box(b'moov', track) + box(b'mdat', b'sample')


class MultiPackTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.stop = Event()
        self.video = self.root / 'video.mp4'
        self.video.write_bytes(carrier(b'vide'))

    def test_wrapping_preserves_video_and_embeds_a_valid_zip(self):
        source = self.root / 'data.zip'
        with zipfile.ZipFile(source, 'w') as package:
            package.writestr('data.txt', 'wrapped content')
        result = self.root / 'wrapped.mp4'
        _wrap_mp4(self.video, source, result, self.stop, Mock())
        self.assertTrue(result.read_bytes().startswith(self.video.read_bytes()))
        self.assertEqual(result.read_bytes()[self.video.stat().st_size + 4:self.video.stat().st_size + 8], b'free')
        self.assertTrue(_has_video_track(result, self.stop))
        with zipfile.ZipFile(result) as package:
            self.assertEqual(package.read('data.txt'), b'wrapped content')

    def test_output_names_strip_stacked_layer_suffixes(self):
        for suffix in ('.7z', '.zip', '.mp4', '.mp4.enc'):
            with self.subTest(suffix=suffix):
                selected = self.root / '12-10-5150.enc.MP4.ENC'
                expected = self.root / f'12-10-5150{suffix}'
                self.assertEqual(package_destination(selected, suffix), expected)
                self.assertEqual(package_destination(expected, suffix), expected)
        dotted = self.root / '12-10-5150.v2.zip.enc'
        self.assertEqual(package_destination(dotted, '.mp4.enc').name, '12-10-5150.v2.mp4.enc')

    def test_mp4_layer_rejects_missing_and_audio_only_carriers(self):
        audio = self.root / 'audio.mp4'
        audio.write_bytes(carrier(b'soun'))
        payload = self.root / 'data.txt'
        payload.write_text('payload', encoding='utf-8')
        target = self.root / 'output.mp4'
        for input_video in (None, audio):
            with self.subTest(input_video=input_video), self.assertRaisesRegex(PackError, '视频'):
                create_package([payload], [Layer('mp4', carrier=input_video)], target, self.stop, Mock())
        self.assertFalse(target.exists())

    def test_cancelled_task_and_existing_output_do_not_publish(self):
        payload = self.root / 'data.txt'
        payload.write_bytes(b'payload')
        target = self.root / 'output.zip'
        self.stop.set()
        with self.assertRaises(Cancelled):
            create_package([payload], [Layer('zip')], target, self.stop, Mock())
        self.assertFalse(target.exists())
        self.stop.clear()
        target.write_bytes(b'keep me')
        with self.assertRaises(PackError):
            create_package([payload], [Layer('zip')], target, self.stop, Mock())
        self.assertEqual(target.read_bytes(), b'keep me')

    def test_consecutive_mp4_layers_share_the_full_output_stem(self):
        source = self.root / 'data.txt'
        source.write_bytes(b'payload')
        stem = '连续视频.' + '样' * 82
        target = self.root / (stem + '.mp4')
        layer = Layer('mp4', carrier=self.video)

        def compress(engine, inputs, destination, layer, stop, progress, *, wrapping):
            with zipfile.ZipFile(destination, 'x') as archive:
                archive.write(inputs[0], inputs[0].name)

        with patch('multipack_core._compress', side_effect=compress):
            create_package([source], [layer, layer], target, self.stop, Mock(), engine=self.video)

        with zipfile.ZipFile(target) as outer:
            self.assertEqual(outer.namelist(), [target.name])
            inner = self.root / 'checked-inner.mp4'
            inner.write_bytes(outer.read(target.name))
        with zipfile.ZipFile(inner) as archive:
            self.assertEqual(archive.read(source.name), b'payload')
        self.assertFalse(list(self.root.glob('.multipack-*')))


class MultiPackStateTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.archive = self.root / '常用配置.multipack'
        layers = tuple(Layer(kind, f'独立密码 {i}', self.root / f'video-{i}.mp4' if kind == 'mp4' else None)
                       for i, kind in enumerate(DEFAULT_LAYERS))
        self.state = PackState(4, layers, (self.root / '111',), self.root / '567.mp4.enc', True)
        self.dpapi = self.enterContext(patch('multipack_state._dpapi', side_effect=lambda data, **_: data[::-1]))

    def test_archives_restore_paths_and_only_include_opted_in_passwords(self):
        save_state(self.archive, self.state)
        self.assertEqual(load_state(self.archive), self.state)
        self.assertTrue(self.dpapi.call_args_list[0].kwargs['protect'])
        self.assertFalse(self.dpapi.call_args_list[1].kwargs['protect'])

        without_passwords = replace(self.state, remember_passwords=False)
        save_state(self.archive, without_passwords)
        self.assertNotIn(b'"password"', self.dpapi.call_args.args[0])
        self.assertEqual(load_state(self.archive),
                         replace(without_passwords,
                                 layers=tuple(replace(layer, password='') for layer in self.state.layers)))

    def test_failed_encryption_leaves_the_saved_state_in_place(self):
        save_state(self.archive, self.state)
        original = self.archive.read_bytes()
        self.dpapi.side_effect = OSError('Encryption failed')
        with self.assertRaises(OSError):
            save_state(self.archive, replace(self.state, count=1))
        self.assertEqual(self.archive.read_bytes(), original)
