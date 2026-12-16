"""Policy, archive boundaries, and backward-compatible speed settings."""
import io
import json
import random
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch

from multipack_core import Cancelled, Layer, _store_first, _zip_parts, create_package, find_7zip
from multipack_state import PackState, load_state, save_state


class SpeedTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / '输入.bin'
        self.stop = Event()

    def test_sampling_uses_contents_and_respects_overrides(self):
        self.path.write_bytes(random.Random(1).randbytes(8 << 20))
        self.assertTrue(_store_first([self.path], 'auto', self.stop))
        self.assertFalse(_store_first([self.path], 'standard', self.stop))
        self.path.write_bytes(b'a' * (8 << 20))
        self.assertFalse(_store_first([self.path], 'auto', self.stop))
        self.assertTrue(_store_first([self.path], 'fast', self.stop))
        self.stop.set()
        with self.assertRaises(Cancelled):
            _store_first([self.path], 'auto', self.stop)

    def test_zip_frame(self):
        for n in [0, 1, 15, 16, 17, (1 << 20) + 1]:
            with self.subTest(size=n):
                data = random.Random(n).randbytes(n)
                self.path.write_bytes(data)
                head, end = _zip_parts(self.path, n, zlib.crc32(data))
                with zipfile.ZipFile(io.BytesIO(head + data + end)) as z:
                    self.assertEqual(z.read(self.path.name), data)

    def test_zip64_offsets_can_overflow_before_file_size(self):
        self.path.touch()
        for size in [0xffffffff - 5, 0xffffffff, 5 << 30]:
            head, end = _zip_parts(self.path, size, 123)
            self.assertEqual(end[-98:-94], b'PK\x06\x06')
            self.assertEqual(struct.unpack_from('<Q', end, -50)[0], size + len(head))
            self.assertEqual(struct.unpack_from('<I', end, -6)[0], 0xffffffff)
            if size >= 0xffffffff:
                self.assertEqual(struct.unpack_from('<HHQQ', head, len(head) - 20), (1, 16, size, size))

    def test_mode_round_trip_and_legacy(self):
        with patch('multipack_state._dpapi', side_effect=lambda b, **kw: b):
            p = self.root / 'profile.multipack'
            state = PackState(1, (Layer('zip'),) * 5, (), None, mode='fast')
            save_state(p, state)
            self.assertEqual(load_state(p), state)
            fields = json.loads(p.read_bytes())
            del fields['mode']
            p.write_text(json.dumps(fields), 'utf8')
            self.assertEqual(load_state(p).mode, 'auto')
            fields['mode'] = 'invalid'
            p.write_text(json.dumps(fields), 'utf8')
            with self.assertRaises(ValueError):
                load_state(p)

    @unittest.skipUnless(find_7zip(), 'requires 7-Zip')
    def test_data_size_and_cancel(self):
        data = b'ABCD' * (2 << 20)
        self.path.write_bytes(data)
        for mode in ['auto', 'standard', 'fast']:
            out = self.root / (mode + '.zip')
            create_package([self.path], [Layer('zip')], out, self.stop, Mock(), mode=mode)
            with zipfile.ZipFile(out) as z:
                self.assertEqual(z.read(self.path.name), data)
                self.assertEqual(z.getinfo(self.path.name).compress_type == zipfile.ZIP_STORED, mode == 'fast')
        target = self.root / 'cancelled.zip'
        with self.assertRaises(Cancelled):
            create_package([self.path], [Layer('zip')], target, self.stop, lambda *args: self.stop.set())
        self.assertFalse(target.exists())
        self.assertFalse(list(self.root.glob('.multipack-*')))

