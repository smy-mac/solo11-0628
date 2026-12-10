"""Tests for two-hop SSD1 frame folding."""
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
import unittest

from sorted_set_delta_wire import Limits, WireError, encode
from sorted_set_delta_wire.files import run_file, run_fold
from sorted_set_delta_wire.fold import StagingBudget, fold as fold_frames
from reference import fixture, interpret, manifest

CLI = [sys.executable or os.readlink('/proc/self/exe'), '-B', '-m', 'sorted_set_delta_wire']
TOP = 2**64 - 1


def encode_frame(base_keys, target_keys, *, limits=Limits()):
    output = bytearray()

    def write(data):
        size = min(7, len(data))
        output.extend(data[:size])
        return size

    encode(io.BytesIO(manifest(base_keys)), io.BytesIO(manifest(target_keys)),
           write, limits=limits)
    return bytes(output)


def fold_file(root, name_a, name_d1, name_d2, out, *, staging=None, limits=Limits()):
    return run_fold(str(root / name_a), str(root / name_d1), str(root / name_d2),
                    str(root / out), limits=limits,
                    staging_bytes=staging)


class FoldCanonicalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write_manifests(self, a, b, c):
        self.a, self.b, self.c = manifest(a), manifest(b), manifest(c)
        self.root.joinpath('a').write_bytes(self.a)
        self.root.joinpath('b').write_bytes(self.b)
        self.root.joinpath('c').write_bytes(self.c)
        self.d1 = encode_frame(a, b)
        self.d2 = encode_frame(b, c)
        self.root.joinpath('d1').write_bytes(self.d1)
        self.root.joinpath('d2').write_bytes(self.d2)

    def fold_and_check(self, a, b, c):
        self.write_manifests(a, b, c)
        result = fold_file(self.root, 'a', 'd1', 'd2', 'folded')
        product = self.root.joinpath('folded').read_bytes()
        # Canonical: byte-identical to a direct A->C encoding.
        self.assertEqual(product, encode_frame(a, c))
        # The existing apply recovers C from A in one pass.
        self.assertEqual(interpret(product, a), self.c)
        self.assertEqual(result['target_count'], len(c))
        self.assertEqual(result['target_sha256'], hashlib.sha256(self.c).hexdigest())
        self.assertGreater(result['staging_peak_bytes'], 0)
        return product

    def test_spec_example(self):
        self.fold_and_check([0, 2, 7, TOP], [0, 3, 7], [0, 2, 8, TOP])

    def test_empty_manifests(self):
        self.fold_and_check([], [], [])
        self.fold_and_check([], [1, 2], [1, 2, 3])
        self.fold_and_check([1, 2, 3], [1], [])
        self.fold_and_check([5], [], [5])

    def test_changes_cancel_back_to_a(self):
        # Both hops change things, but the final state equals A again.
        a = list(range(0, 2000, 3))
        b = [k + 1 for k in a[:400]] + a[400:]
        c = list(a)
        product = self.fold_and_check(a, b, c)
        # A->A canonical frame keeps every key.
        self.assertEqual(interpret(product, a), manifest(a))

    def test_continuous_changes_across_groups(self):
        # More than 128 intervals so both frames span multiple instruction groups.
        rng = random.Random(99)
        a = sorted(rng.sample(range(20000), 4000))
        b = sorted(set(a[::2]) | {k + 1 for k in a[1::2]})
        c = sorted(set(b) - set(b[:300]) | {90000 + i for i in range(300)})
        self.assertTrue(len(encode_frame(a, b)) > 0)
        product = self.fold_and_check(a, b, c)
        self.assertEqual(interpret(product, a), manifest(c))

    def test_many_random_oracles(self):
        rng = random.Random(73421)
        for _ in range(12):
            universe = 600
            a = sorted(rng.sample(range(universe), rng.randrange(0, 300)))
            b = sorted(rng.sample(range(universe), rng.randrange(0, 300)))
            c = sorted(rng.sample(range(universe), rng.randrange(0, 300)))
            self.fold_and_check(a, b, c)

    def test_block_size_variations(self):
        a, b, c = list(range(0, 300, 2)), list(range(1, 300, 2)), list(range(0, 300, 4))
        self.write_manifests(a, b, c)
        for block in (7, 17, 257, 4096, 65536):
            with self.subTest(block=block):
                out = f'folded-{block}'
                fold_file(self.root, 'a', 'd1', 'd2', out, limits=Limits(block=block))
                self.assertEqual(self.root.joinpath(out).read_bytes(), encode_frame(a, c))


class FoldRejectionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.a, self.b, self.c = [0, 2, 7, TOP], [0, 3, 7], [0, 2, 8, TOP]
        self.root.joinpath('a').write_bytes(manifest(self.a))
        self.root.joinpath('b').write_bytes(manifest(self.b))
        self.d1 = encode_frame(self.a, self.b)
        self.d2 = encode_frame(self.b, self.c)
        self.root.joinpath('d1').write_bytes(self.d1)
        self.root.joinpath('d2').write_bytes(self.d2)

    def reject(self, *, d1=None, d2=None, staging=None, category=None, role=None):
        self.root.joinpath('x1').write_bytes(self.d1 if d1 is None else d1)
        self.root.joinpath('x2').write_bytes(self.d2 if d2 is None else d2)
        with self.assertRaises(WireError) as ctx:
            run_fold(str(self.root / 'a'), str(self.root / 'x1'),
                     str(self.root / 'x2'), str(self.root / 'out'),
                     staging_bytes=staging)
        if category is not None:
            self.assertEqual(ctx.exception.category, category)
        if role is not None:
            self.assertEqual(ctx.exception.role, role)
        self.assertFalse(self.root.joinpath('out').exists())
        return ctx.exception

    def test_truncation_each_hop_with_offset(self):
        exc1 = self.reject(d1=self.d1[:-1], category='truncated', role='delta1')
        self.assertEqual(exc1.offset, len(self.d1) - 1)
        exc2 = self.reject(d2=self.d2[:-1], category='truncated', role='delta2')
        self.assertEqual(exc2.offset, len(self.d2) - 1)

    def test_trailing_bytes_each_hop(self):
        exc1 = self.reject(d1=self.d1 + b'X', category='trailing', role='delta1')
        self.assertEqual(exc1.offset, len(self.d1))
        exc2 = self.reject(d2=self.d2 + b'X', category='trailing', role='delta2')
        self.assertEqual(exc2.offset, len(self.d2))

    def test_bad_crc_reports_hop_and_offset(self):
        damaged = bytearray(self.d1)
        damaged[60] ^= 0xFF
        exc = self.reject(d1=bytes(damaged), role='delta1')
        self.assertIn(exc.category, ('crc', 'structure'))
        self.assertIsNotNone(exc.offset)

    def test_valid_but_inapplicable_instruction(self):
        # Structurally sound frame whose DROP interval does not match its base.
        bad = fixture(manifest(self.a), [(1, b'\x01\x00\x02')], manifest(self.b))
        exc = self.reject(d1=bad, category='conflict', role='delta1')
        self.assertIsNotNone(exc.offset)
        bad2 = fixture(manifest(self.b), [(1, b'\x01\x00\x02')], manifest(self.c))
        self.reject(d2=bad2, category='conflict', role='delta2')

    def test_second_frame_bound_to_different_same_size_manifest(self):
        # B' has the same key count as B but different content/digest.
        b_prime = [0, 4, 7]
        self.assertEqual(len(b_prime), len(self.b))
        d2_prime = encode_frame(b_prime, self.c)
        exc = self.reject(d2=d2_prime, role='delta2')
        self.assertEqual(exc.category, 'base')

    def test_intermediate_change_that_disappears_still_validates(self):
        # A change present in B but reverted in C: both frames must fully pass.
        a = [1, 2, 3, 4]
        b = [1, 3, 4, 9]
        c = [1, 2, 3, 4]
        self.root.joinpath('aa').write_bytes(manifest(a))
        self.root.joinpath('bb').write_bytes(manifest(b))
        self.root.joinpath('i1').write_bytes(encode_frame(a, b))
        self.root.joinpath('i2').write_bytes(encode_frame(b, c))
        run_fold(str(self.root / 'aa'), str(self.root / 'i1'),
                 str(self.root / 'i2'), str(self.root / 'back'))
        self.assertEqual(self.root.joinpath('back').read_bytes(), encode_frame(a, c))

    def test_tail_only_corruption_in_second_hop(self):
        # The second hop parses completely and only fails at its final frame tail.
        damaged = bytearray(self.d2)
        damaged[-1] ^= 0x01  # online SHA mismatch detected at the tail digest
        exc = self.reject(d2=bytes(damaged), category='sha', role='delta2')
        self.assertEqual(exc.offset, len(self.d2) - 77 + 45)


class FoldPublicationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.a, self.b, self.c = [0, 2, 3], [0, 1, 3, TOP], [0, 1, 2, 3, TOP]
        for name, value in (('a', self.a), ('b', self.b), ('c', self.c)):
            self.root.joinpath(name).write_bytes(manifest(value))
        self.d1 = encode_frame(self.a, self.b)
        self.d2 = encode_frame(self.b, self.c)
        self.root.joinpath('d1').write_bytes(self.d1)
        self.root.joinpath('d2').write_bytes(self.d2)
        self.output = self.root / 'product'

    def cli(self, *extra):
        return subprocess.run(CLI + ['fold', '--base', str(self.root / 'a'),
                                     '--delta1', str(self.root / 'd1'),
                                     '--delta2', str(self.root / 'd2'),
                                     '--output', str(self.output), *extra],
                              capture_output=True, timeout=15)

    def test_cli_success_and_independent_roundtrip(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        product = self.output.read_bytes()
        self.assertEqual(product, encode_frame(self.a, self.c))
        # Existing verify and apply against the published product.
        verified = run_file('verify', str(self.root / 'a'), str(self.output))
        self.assertEqual(verified['target_sha256'],
                         hashlib.sha256(manifest(self.c)).hexdigest())
        restored = self.root / 'restored'
        applied = run_file('apply', str(self.root / 'a'), str(self.output), str(restored))
        self.assertEqual(restored.read_bytes(), manifest(self.c))
        self.assertEqual(applied['target_count'], len(self.c))

    def test_bad_second_hop_keeps_previous_product_byte_identical(self):
        good_d2 = self.root / 'd2'
        bad_d2 = self.root / 'd2bad'
        bad_d2.write_bytes(self.d2[:-1])  # fails only at frame tail (truncated)
        first = self.cli()
        self.assertEqual(first.returncode, 0, first.stderr)
        published = self.output.read_bytes()
        # Corrupt the second hop and retry: old product must survive unchanged.
        failed = subprocess.run(CLI + ['fold', '--base', str(self.root / 'a'),
                                       '--delta1', str(self.root / 'd1'),
                                       '--delta2', str(bad_d2),
                                       '--output', str(self.output)],
                                capture_output=True, timeout=15)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn(b'delta2', failed.stderr)
        self.assertEqual(self.output.read_bytes(), published)
        # Retrying with the intact inputs reproduces the identical frame and applies again.
        retry = self.cli()
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(self.output.read_bytes(), published)
        restored = self.root / 'again'
        run_file('apply', str(self.root / 'a'), str(self.output), str(restored))
        self.assertEqual(restored.read_bytes(), manifest(self.c))

    def test_kill_before_replace_preserves_old_product(self):
        self.output.write_bytes(b'old output\x00')
        ready, announce = os.pipe()
        release, resume = os.pipe()
        env = dict(os.environ, SSD1_TEST_GATE='1', SSD1_TEST_READY_FD=str(announce),
                   SSD1_TEST_RELEASE_FD=str(release))
        process = subprocess.Popen(CLI + ['fold', '--base', str(self.root / 'a'),
                                          '--delta1', str(self.root / 'd1'),
                                          '--delta2', str(self.root / 'd2'),
                                          '--output', str(self.output)],
                                   env=env, pass_fds=(announce, release),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        os.close(announce)
        os.close(release)
        try:
            self.assertTrue(select.select([ready], [], [], 10)[0])
            self.assertEqual(os.read(ready, 1), b'!')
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
        # Retry with the intact original inputs succeeds.
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), encode_frame(self.a, self.c))
        self.assertEqual(list(self.root.glob('.ssd1-*/pending')), [])

    def test_staging_budget_enforced_and_old_product_kept(self):
        self.output.write_bytes(b'keep me')
        with self.assertRaises(WireError) as ctx:
            run_fold(str(self.root / 'a'), str(self.root / 'd1'),
                     str(self.root / 'd2'), str(self.output), staging_bytes=8)
        self.assertEqual(ctx.exception.category, 'staging-budget')
        self.assertEqual(self.output.read_bytes(), b'keep me')

    def test_staging_budget_must_be_positive(self):
        with self.assertRaises(ValueError):
            StagingBudget(0)
        with self.assertRaises(ValueError):
            StagingBudget(-1)
        for bad in ('0', '-5'):
            result = subprocess.run(CLI + ['fold', '--base', str(self.root / 'a'),
                                           '--delta1', str(self.root / 'd1'),
                                           '--delta2', str(self.root / 'd2'),
                                           '--output', str(self.root / 'nope'),
                                           '--staging-bytes', bad],
                                    capture_output=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'invalid-argument', result.stderr)
            self.assertFalse(self.root.joinpath('nope').exists())


class FoldStreamingTests(unittest.TestCase):
    def test_peak_accounting_matches_product_length(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            a, b, c = list(range(1000)), list(range(1, 1001)), list(range(0, 1000, 2))
            root.joinpath('a').write_bytes(manifest(a))
            root.joinpath('b').write_bytes(manifest(b))
            root.joinpath('c').write_bytes(manifest(c))
            d1, d2 = encode_frame(a, b), encode_frame(b, c)
            root.joinpath('d1').write_bytes(d1)
            root.joinpath('d2').write_bytes(d2)
            result = run_fold(str(root / 'a'), str(root / 'd1'),
                              str(root / 'd2'), str(root / 'out'), staging_bytes=1 << 20)
            # The product is the only private data file, so the peak equals its length.
            self.assertEqual(result['staging_peak_bytes'],
                             (root / 'out').stat().st_size)

    def test_library_entry_with_partial_writer(self):
        a, b, c = [0, 2, 7], [0, 3, 7], [0, 2, 8]
        import tempfile as tf
        with tf.TemporaryDirectory() as name:
            root = Path(name)
            root.joinpath('a').write_bytes(manifest(a))
            root.joinpath('d1').write_bytes(encode_frame(a, b))
            root.joinpath('d2').write_bytes(encode_frame(b, c))
            with tf.TemporaryFile() as out:
                def writer(data):
                    step = min(3, len(data))
                    out.write(data[:step])
                    return step

                summary, peak = fold_frames(str(root / 'a'), str(root / 'd1'),
                                            str(root / 'd2'), writer, out,
                                            staging_bytes=1 << 16)
                out.seek(0)
                self.assertEqual(out.read(), encode_frame(a, c))
                self.assertEqual(summary['target_count'], len(c))
                self.assertGreater(peak, 0)


if __name__ == '__main__':
    unittest.main()
