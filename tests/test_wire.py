import hashlib
import io
import os
from pathlib import Path
import random
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from sorted_set_delta_wire import ApplySession, Limits, WireError, encode
from sorted_set_delta_wire.files import run_file
from reference import fixture, interpret, manifest

CLI = [sys.executable or os.readlink('/proc/self/exe'), '-B', '-m', 'sorted_set_delta_wire']
TOP = 2**64 - 1


def generate(base, target, *, limits=Limits()):
    output = bytearray()

    def write(data):
        size = min(5, len(data))
        output.extend(data[:size])
        return size

    encode(base, target, write, limits=limits)
    return bytes(output)


def apply(base, parts, *, limits=Limits()):
    session = ApplySession(base, limits=limits)
    try:
        for part in parts:
            session.feed(part)
        _, handle = session.finish()
        with handle:
            return handle.read()
    finally:
        session.close()


class CodecTests(unittest.TestCase):
    def test_hand_vectors(self):
        cross_base = list(range(0, 256, 2))
        cross_target = [TOP]
        examples = [
            ([], [], []),
            ([0, 1, 3, TOP], [0, 2, 3, TOP], [(5, bytes.fromhex(
                '00 00 01 01 00 01 02 00 01 00 00 01 00 fb ff ff ff ff ff ff ff ff 01 01'))]),
            (cross_base, cross_target, [(128, b'\x01\x00\x01' + b'\x01\x01\x01'*127),
                                        (1, bytes.fromhex('02 80 fe ff ff ff ff ff ff ff 01 01'))]),
        ]
        fingerprints = (
            'bd637111bf1b1ddd657e5830e0431f60906a78e95bf5b62213cc0a4b5ae71b20',
            '0a0fd6efa3ea8604e09cabe97051b3f9afafb208ece2ff7b90b46764fac334ff',
            '2c7fcd022c34098ef674c42d779b8be6e0114070e7d9e147369853b3491a6dec',
        )
        for (base, target, bodies), fingerprint in zip(examples, fingerprints):
            with self.subTest(keys=len(base)):
                a, b = manifest(base), manifest(target)
                golden = fixture(a, bodies, b)
                self.assertEqual(hashlib.sha256(golden).hexdigest(), fingerprint)
                self.assertEqual(generate([a], [b]), golden)
                self.assertEqual(interpret(golden, base), b)
                self.assertEqual(apply([a], [golden]), b)

    def test_set_oracle_and_chunking(self):
        rng = random.Random(73421)
        cases = [(range(1000), range(1000)), (range(1000), []), ([], range(1000)),
                 ([1, 100, TOP], [0, 1000, TOP]), (range(900), range(300, 1200))]
        cases.extend((sorted(rng.sample(range(500), 200)), sorted(rng.sample(range(500), 200)))
                     for _ in range(8))
        for base, target in cases:
            a, b = manifest(base), manifest(target)
            frame = generate([a], [b])
            self.assertEqual(interpret(frame, base), b)
            self.assertEqual(generate([a[i:i+3] for i in range(0, len(a), 3)],
                                      io.BytesIO(b), limits=Limits(block=17)), frame)
            self.assertEqual(apply([a], [frame], limits=Limits(block=7)), b)

    def test_all_splits_and_truncation(self):
        a, b = manifest([0, 2, TOP]), manifest([1, 2, TOP])
        frame = generate([a], [b])
        self.assertEqual(apply([a], map(bytes, ([x] for x in frame))), b)
        for index in range(len(frame) + 1):
            self.assertEqual(apply([a], [frame[:index], frame[index:]]), b)
            if index < len(frame):
                self.reject(a, frame[:index], 'truncated', index)

    def reject(self, base, frame, category, offset, limits=Limits()):
        for chunks in ([frame], (frame[i:i+1] for i in range(len(frame)))):
            with self.assertRaises(WireError) as ctx:
                apply([base], chunks, limits=limits)
            self.assertEqual((ctx.exception.category, ctx.exception.offset), (category, offset))

    def test_adversarial(self):
        empty = fixture()
        add = fixture(b'', [(1, b'\x02\x00\x01')], manifest([0]))
        self.reject(b'', b'X' + empty[1:], 'magic', 0)
        self.reject(b'', empty[:4] + b'\x02' + empty[5:], 'version', 4)
        self.reject(b'', empty[:5] + b'\x01' + empty[6:], 'reserved', 5)
        self.reject(b'', add[:54] + bytes([add[54] ^ 1]) + add[55:], 'crc', 54)
        self.reject(b'', empty[:-1] + bytes([empty[-1] ^ 1]), 'sha', 87)
        self.reject(b'', empty + b'X', 'trailing', len(empty))
        self.reject(manifest([0]), empty, 'base', 6)
        self.reject(b'', fixture(b'', [(1, b'\x02\x80\x00\x01')]), 'noncanonical', 53)
        self.reject(b'', fixture(b'', [(1, b'\x02' + b'\xff'*10 + b'\x01')]), 'overflow', 61)
        self.reject(b'', fixture(b'', [(2, b'\x02' + b'\xff'*9 + b'\x01\x01\x02\x00\x01')]), 'overflow', 63)
        self.reject(b'', fixture(b'', [(1, b'\x01\x00\x01')]), 'conflict', 51)
        base = manifest([0, 2])
        self.reject(base, fixture(base, [(1, b'\x02\x00\x01')]), 'conflict', 51)
        self.reject(base, fixture(base, [(1, b'\x01\x02\x01')]), 'conflict', 51)
        self.reject(base, fixture(base, [(1, b'\x01\x00\x02')]), 'conflict', 51)
        self.reject(b'', fixture(b'', [(2, b'\x02\x00\x01\x02\x00\x01')]), 'noncanonical', 54)
        short = fixture(b'', [(1, b'\x02\x00\x01'), (1, b'\x02\x01\x01')])
        self.reject(b'', short, 'noncanonical', 58)
        across = fixture(b'', [(128, b'\x02\x00\x01' + b'\x02\x01\x01' * 127),
                               (1, b'\x02\x00\x01')])
        self.reject(b'', across, 'noncanonical', 448)
        self.reject(b'', fixture(b'', [(1, b'\x02\x00\x01')], manifest([1])), 'sha', 71)
        self.reject(manifest([0]), fixture(manifest([1])), 'base', 10)
        self.reject(b'', fixture(counts=(1, 0, 0)), 'count', 43)
        self.reject(b'', fixture(b'', [(1, b'\xff\x00\x01')]), 'structure', 51)
        self.reject(b'', fixture(b'', [(1, b'\x02\x00\x01\x01\x00\x00')]), 'structure', 54)
        self.reject(b'', fixture(b'', [(1, b'\x02\x00\x81')]), 'structure', 54)
        self.reject(b'', fixture(b'', [(1, b'\x02\x00\x80\x80\x20')]), 'budget', 51)
        self.reject(b'', add, 'budget', 51, Limits(target_bytes=7))
        self.reject(b'', add, 'budget', 0, Limits(disk=7))
        self.reject(b'', add, 'budget', 49, Limits(group_bytes=2))
        self.reject(b'', add, 'budget', 49, Limits(delta_bytes=54))
        # Length deliberately incorporates bytes shaped like another group header.
        nested = fixture(b'', [(1, b'\x02\x00\x01\x01\x01\x00\x00\x00\x01\x00\x03\x00')])
        self.reject(b'', nested, 'structure', 54)

    def test_session_termination_and_recovery(self):
        frame = fixture()
        a, b = ApplySession([b'']), ApplySession([b''], verify=True)
        with self.assertRaisesRegex(WireError, 'truncated'):
            a.feed(frame[:50])
            a.finish()
        with self.assertRaisesRegex(WireError, 'state'):
            a.feed(frame)
        def reenter():
            a.feed(frame)
            yield b''
        with self.assertRaisesRegex(WireError, 'reentrant'):
            a.reset(reenter())
        a.reset([b''])
        for byte in frame:
            a.feed(bytes([byte]))
            b.feed(bytes([byte]))
        _, handle = a.finish()
        a.close()
        with handle:
            self.assertEqual(handle.read(), b'')
        self.assertIsNone(b.finish()[1])
        with self.assertRaisesRegex(WireError, 'io delta @0'):
            encode([b''], [b''], lambda _: 0)
        def failed():
            raise OSError('failed source callback')
            yield b''
        with self.assertRaisesRegex(WireError, 'io target @0'):
            generate([b''], failed())
        for malformed, category in [(b'X', 'truncated'), (manifest([2, 1]), 'order'), (manifest([2, 2]), 'order')]:
            with self.assertRaisesRegex(WireError, category):
                generate([b''], [malformed])
        session = ApplySession([b''], limits=Limits(seconds=0.1))
        time.sleep(0.11)
        with self.assertRaisesRegex(WireError, 'deadline'):
            session.feed(frame)
        with self.assertRaisesRegex(WireError, 'state'):
            session.finish()


class FileTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.base, self.target, self.delta, self.output = (self.root / name for name in 'btdo')
        self.a, self.b = manifest([0, 2, 3]), manifest([0, 1, 3, TOP])
        self.base.write_bytes(self.a)
        self.target.write_bytes(self.b)
        self.frame = generate([self.a], [self.b])
        self.delta.write_bytes(self.frame)

    def command(self, mode, source, output=None):
        args = CLI + [mode, '--base', str(self.base), str(source)]
        return args if output is None else args + ['--output', str(output)]

    def run_cli(self, *args):
        return subprocess.run(self.command(*args), capture_output=True, timeout=10)

    def test_real_pipe_and_eof(self):
        for mode, content, expected in [('encode', self.b, self.frame), ('apply', self.frame, self.b)]:
            with subprocess.Popen(self.command(mode, '-', self.output), stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as process:
                for byte in content:
                    self.assertEqual(process.stdin.write(bytes([byte])), 1)
                    time.sleep(0.0005)
                process.stdin.close()
                process.stdin = None
                stdout, stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 0, (stdout, stderr))
                self.assertEqual(self.output.read_bytes(), expected)
        result = self.run_cli('verify', self.delta)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_complete_frame_without_eof_hits_deadline(self):
        self.output.write_bytes(b'previous')
        program = (
            'import sys; from sorted_set_delta_wire import Limits, WireError; '
            'from sorted_set_delta_wire.files import run_file\n'
            'try: run_file("apply", sys.argv[1], "-", sys.argv[2], limits=Limits(seconds=0.4))\n'
            'except WireError as exc: sys.exit(str(exc))\n'
        )
        with subprocess.Popen(CLI[:2] + ['-c', program, str(self.base), str(self.output)],
                              stdin=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            process.stdin.write(self.frame)
            process.stdin.flush()
            try:
                self.assertEqual(process.wait(timeout=5), 1)
                self.assertIn(f'deadline delta @{len(self.frame)}'.encode(), process.stderr.read())
                self.assertEqual(self.output.read_bytes(), b'previous')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)

    def test_invalid_keeps_old_and_unsafe_targets(self):
        self.output.write_bytes(b'old')
        for bad in [self.frame[:-1], b'X' + self.frame[1:], self.frame + b'X']:
            self.delta.write_bytes(bad)
            self.assertNotEqual(self.run_cli('apply', self.delta, self.output).returncode, 0)
            self.assertEqual(self.output.read_bytes(), b'old')
        self.output.unlink()
        self.output.symlink_to(self.target)
        self.assertIn(b'unsafe-target', self.run_cli('encode', self.target, self.output).stderr)
        self.output.unlink()
        os.link(self.base, self.output)
        self.assertIn(b'unsafe-target', self.run_cli('encode', self.target, self.output).stderr)

    def test_kill_and_retry_with_contention(self):
        for mode, source in [('encode', self.target), ('apply', self.delta)]:
            self.output.write_bytes(b'old output\x00')
            ready, announce = os.pipe()
            release, resume = os.pipe()
            env = dict(os.environ, SSD1_TEST_GATE='1', SSD1_TEST_READY_FD=str(announce),
                       SSD1_TEST_RELEASE_FD=str(release))
            process = subprocess.Popen(self.command(mode, source, self.output), env=env,
                                       pass_fds=(announce, release), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            os.close(announce)
            os.close(release)
            try:
                self.assertTrue(select.select([ready], [], [], 10)[0])
                self.assertEqual(os.read(ready, 1), b'!')
                busy = self.run_cli(mode, source, self.output)
                self.assertNotEqual(busy.returncode, 0)
                self.assertIn(b'busy output', busy.stderr)
                os.kill(process.pid, signal.SIGKILL)
                stdout, stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, -signal.SIGKILL, (stdout, stderr))
                self.assertEqual(self.output.read_bytes(), b'old output\x00')
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=10)
                os.close(ready)
                os.close(resume)
            result = self.run_cli(mode, source, self.output)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(self.root.glob('.ssd1-*/pending')), [])
            published = self.output.read_bytes()
            if mode == 'encode':
                self.assertEqual(interpret(published, [0, 2, 3]), self.b)
            else:
                self.assertEqual(published, self.b)

    def test_uncertain_commit_can_be_verified(self):
        fsync = os.fsync
        calls = []
        def fail_directory(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError('injected directory sync failure')
            fsync(fd)
        with patch('sorted_set_delta_wire.files.os.fsync', side_effect=fail_directory):
            with self.assertRaisesRegex(WireError, 'commit-uncertain'):
                run_file('encode', self.base, self.target, self.output)
        checked = run_file('verify', self.base, self.output)
        self.assertEqual(checked['target_sha256'], hashlib.sha256(self.b).hexdigest())
