"""Deterministic segment-migration read budgets and synthetic gap-conflict frames."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import sorted_set_delta_wire as codec
from sorted_set_delta_wire import ApplySession, Limits, WireError
from sorted_set_delta_wire.files import run_file
from reference import fixture, interpret, manifest

CLI = [sys.executable or os.readlink('/proc/self/exe'), '-B', '-m', 'sorted_set_delta_wire']

SEGMENTS = 128
KEYS_PER_SEGMENT = 2048
STRIDE = 4096
TOTAL_KEYS = SEGMENTS * KEYS_PER_SEGMENT
MANIFEST_BYTES = TOTAL_KEYS * 8
BLOCK = 4093
ENCODE_BASE_READ_BUDGET = 4198400
RECEIVE_BASE_READ_BUDGET = 2101248
# Delta published by the frozen encoder for the deterministic scenario below.
FROZEN_FRAME_SHA256 = 'dffe8ea2303c69d21b54271b6480533772d433ab240a5ce6e5cb80f4374a9c33'


def leb(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def segment_manifest(origin):
    keys = []
    for segment in range(SEGMENTS):
        start = origin + STRIDE * segment
        keys.extend(range(start, start + KEYS_PER_SEGMENT))
    return manifest(keys)


def expected_frame(base_bytes, target_bytes):
    """Independent oracle for the deterministic segment-migration delta."""
    instructions = ([(1, STRIDE * segment, KEYS_PER_SEGMENT) for segment in range(64)]
                    + [(0, 262144 + STRIDE * segment, KEYS_PER_SEGMENT) for segment in range(64)]
                    + [(2, 524288 + STRIDE * segment, KEYS_PER_SEGMENT) for segment in range(64)])
    stream = []
    previous = -1
    for code, start, length in instructions:
        stream.append(bytes((code,)) + leb(start - previous - 1) + leb(length))
        previous = start + length - 1
    bodies = []
    for index in range(0, len(stream), 128):
        group = stream[index:index + 128]
        bodies.append((len(group), b''.join(group)))
    return fixture(base_bytes, bodies, target_bytes)


# Legal base that simply lacks key 2; both synthetic frames bind this exact base and
# carry consistent group CRCs and wire digests.
GAP_BASE = manifest([0, 1, 3])
# DROP [0,2] then KEEP [3,3]: would apply cleanly to base [0,1,2,3] (target [3]).
GAP_DROP_FRAME = fixture(GAP_BASE, [(2, b'\x01' + leb(0) + leb(3) + b'\x00' + leb(0) + leb(1))],
                         manifest([3]))
# KEEP [0,2]: would apply cleanly to base [0,1,2] (target [0,1,2]).
GAP_KEEP_FRAME = fixture(GAP_BASE, [(1, b'\x00' + leb(0) + leb(3))], manifest([0, 1, 2]))
GAP_OP_OFFSET = 51  # 42-byte frame header + 9-byte group header


def chunks_of(frame, size):
    return [frame[index:index + size] for index in range(0, len(frame), size)]


class BaseReadMeter:
    """Counts base-manifest bytes returned to the codec through production read paths.

    Streaming reads of the original base input and of the private snapshot are
    observed where the codec pulls blocks; sparse snapshot key lookups are
    observed at os.pread. Repeated reads count every time they return bytes.
    """

    def __init__(self):
        self.streamed = 0
        self.sparse = 0

    @property
    def total(self):
        return self.streamed + self.sparse

    def __enter__(self):
        real_chunks = codec.chunks
        real_pread = os.pread
        self._restore = [(codec, 'chunks', real_chunks), (os, 'pread', real_pread)]
        meter = self

        def chunks(source, op, role):
            for block in real_chunks(source, op, role):
                if role == 'base':
                    meter.streamed += len(block)
                yield block

        def pread(fd, size, offset):
            data = real_pread(fd, size, offset)
            meter.sparse += len(data)
            return data

        codec.chunks = chunks
        os.pread = pread
        return self

    def __exit__(self, *exc):
        for owner, name, original in self._restore:
            setattr(owner, name, original)
        return False


class SegmentReadBudgetTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.base_bytes = segment_manifest(0)
        self.target_bytes = segment_manifest(262144)
        assert len(self.base_bytes) == len(self.target_bytes) == MANIFEST_BYTES
        (self.root / 'base').write_bytes(self.base_bytes)
        (self.root / 'target').write_bytes(self.target_bytes)
        self.limits = Limits(block=BLOCK)

    def encode(self):
        return run_file('encode', self.root / 'base', self.root / 'target',
                        self.root / 'delta', limits=self.limits)

    def run_metered(self, mode, source, output=None):
        with BaseReadMeter() as meter:
            result = run_file(mode, self.root / 'base', self.root / source, output, limits=self.limits)
        return result, meter

    def test_encode_base_reads(self):
        result, meter = self.run_metered('encode', 'target', self.root / 'delta')
        self.assertLessEqual(meter.total, ENCODE_BASE_READ_BUDGET)
        self.assertEqual((meter.streamed, meter.sparse), (2 * MANIFEST_BYTES, 2048))
        frame = (self.root / 'delta').read_bytes()
        self.assertEqual(hashlib.sha256(frame).hexdigest(), FROZEN_FRAME_SHA256)
        self.assertEqual(frame, expected_frame(self.base_bytes, self.target_bytes))
        keys = [int.from_bytes(self.base_bytes[i:i + 8], 'little')
                for i in range(0, len(self.base_bytes), 8)]
        self.assertEqual(interpret(frame, keys), self.target_bytes)
        self.assertEqual((result['base_count'], result['target_count']), (TOTAL_KEYS, TOTAL_KEYS))
        self.assertEqual((result['groups'], result['instructions']), (2, 192))
        self.assertEqual((result['operations']['keep'], result['operations']['drop'],
                          result['operations']['add']), (64, 64, 64))

    def test_verify_base_reads(self):
        encoded = self.encode()
        result, meter = self.run_metered('verify', 'delta')
        self.assertLessEqual(meter.total, RECEIVE_BASE_READ_BUDGET)
        self.assertEqual((meter.streamed, meter.sparse), (MANIFEST_BYTES, 2048))
        self.assertEqual(result, encoded)

    def test_apply_base_reads(self):
        encoded = self.encode()
        result, meter = self.run_metered('apply', 'delta', self.root / 'output')
        self.assertLessEqual(meter.total, RECEIVE_BASE_READ_BUDGET)
        self.assertEqual((meter.streamed, meter.sparse), (MANIFEST_BYTES, 2048))
        self.assertEqual(result, encoded)
        self.assertEqual((self.root / 'output').read_bytes(), self.target_bytes)


class SyntheticGapConflictTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / 'base').write_bytes(GAP_BASE)

    def check_session(self, frame):
        for size in (len(frame), 1, 2, 5, 64):
            for verify in (False, True):
                with self.subTest(size=size, verify=verify):
                    session = ApplySession([GAP_BASE], verify=verify)
                    try:
                        with self.assertRaises(WireError) as ctx:
                            for part in chunks_of(frame, size):
                                session.feed(part)
                            session.finish()
                    finally:
                        session.close()
                    self.assertEqual((ctx.exception.category, ctx.exception.role,
                                      ctx.exception.offset), ('conflict', 'delta', GAP_OP_OFFSET))

    def check_run_file(self, frame):
        (self.root / 'delta').write_bytes(frame)
        (self.root / 'output').write_bytes(b'previous')
        for mode in ('verify', 'apply'):
            with self.subTest(mode=mode):
                with self.assertRaises(WireError) as ctx:
                    run_file(mode, self.root / 'base', self.root / 'delta',
                             self.root / 'output' if mode == 'apply' else None)
                self.assertEqual((ctx.exception.category, ctx.exception.role, ctx.exception.offset),
                                 ('conflict', 'delta', GAP_OP_OFFSET))
        self.assertEqual((self.root / 'output').read_bytes(), b'previous')

    def check_cli(self, frame):
        (self.root / 'delta').write_bytes(frame)
        (self.root / 'output').write_bytes(b'previous')
        commands = [('verify', [str(self.root / 'delta')]),
                    ('apply', [str(self.root / 'delta'), '--output', str(self.root / 'output')]),
                    ('verify', ['-']), ('apply', ['-', '--output', str(self.root / 'output')])]
        for mode, rest in commands:
            with self.subTest(mode=mode, stdin=rest[0] == '-'):
                source = frame if rest[0] == '-' else None
                result = subprocess.run(CLI + [mode, '--base', str(self.root / 'base')] + rest,
                                        input=source, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr.decode().strip(), f'conflict delta @{GAP_OP_OFFSET}')
                self.assertEqual((self.root / 'output').read_bytes(), b'previous')

    def test_drop_range_with_gap(self):
        self.check_session(GAP_DROP_FRAME)
        self.check_run_file(GAP_DROP_FRAME)
        self.check_cli(GAP_DROP_FRAME)

    def test_keep_range_with_gap(self):
        self.check_session(GAP_KEEP_FRAME)
        self.check_run_file(GAP_KEEP_FRAME)
        self.check_cli(GAP_KEEP_FRAME)

    def test_truncated_gap_frame(self):
        for cut in (42, 50, 55, 60):
            with self.subTest(cut=cut):
                session = ApplySession([GAP_BASE])
                try:
                    with self.assertRaises(WireError) as ctx:
                        session.feed(GAP_DROP_FRAME[:cut])
                        session.finish()
                finally:
                    session.close()
                self.assertEqual((ctx.exception.category, ctx.exception.role, ctx.exception.offset),
                                 ('truncated', 'delta', cut))


class PublishChainTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.target_bytes = manifest([1, 3, 7])
        self.next_bytes = manifest([3, 7, 9])
        (self.root / 'base').write_bytes(GAP_BASE)
        (self.root / 'target').write_bytes(self.target_bytes)
        (self.root / 'next').write_bytes(self.next_bytes)

    def path(self, name):
        return self.root / name

    def test_failed_gap_frames_keep_published_bytes_and_retry_chains(self):
        run_file('encode', self.path('base'), self.path('target'), self.path('delta'))
        run_file('apply', self.path('base'), self.path('delta'), self.path('output'))
        self.assertEqual((self.root / 'output').read_bytes(), self.target_bytes)
        for frame in (GAP_DROP_FRAME, GAP_KEEP_FRAME):
            (self.root / 'bad').write_bytes(frame)
            for mode in ('verify', 'apply'):
                with self.subTest(mode=mode, frame=frame is GAP_DROP_FRAME):
                    with self.assertRaises(WireError) as ctx:
                        run_file(mode, self.path('base'), self.path('bad'),
                                 self.path('output') if mode == 'apply' else None)
                    self.assertEqual((ctx.exception.category, ctx.exception.role,
                                      ctx.exception.offset), ('conflict', 'delta', GAP_OP_OFFSET))
            self.assertEqual((self.root / 'output').read_bytes(), self.target_bytes)
        run_file('apply', self.path('base'), self.path('delta'), self.path('output'))
        self.assertEqual((self.root / 'output').read_bytes(), self.target_bytes)
        # The published manifest serves directly as the base of the next update.
        run_file('encode', self.path('output'), self.path('next'), self.path('delta2'))
        run_file('apply', self.path('output'), self.path('delta2'), self.path('output2'))
        self.assertEqual((self.root / 'output2').read_bytes(), self.next_bytes)


if __name__ == '__main__':
    unittest.main()
