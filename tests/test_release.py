"""Regression tests for the two-trip SSD1 release station.

The seed-73421 capacity pairs are exercised through the same per-job acceptance
logic as tools/verify_split_release.py (stock ``release`` CLI plus the stock
``verify``/``apply`` receiver sequence, rejection cases and synthetic frame).
Edge cases cover empty manifests, key 0, UINT64_MAX, caps below the empty frame
length, mandatory-key mismatches, invalid inputs, directory refusal and
chunking/repeat determinism.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tools'))

from reference import manifest  # noqa: E402
import verify_split_release as captool  # noqa: E402
from sorted_set_delta_wire import Limits, encode  # noqa: E402
from sorted_set_delta_wire.release import ReleaseError, plan_release  # noqa: E402

MAX = (1 << 64) - 1
EMPTY_FRAME_SHA = 'bd637111bf1b1ddd657e5830e0431f60906a78e95bf5b62213cc0a4b5ae71b20'
PYTHON = sys.executable or os.readlink('/proc/self/exe')
CLI = [PYTHON, '-B', '-m', 'sorted_set_delta_wire']
CLI_ENV = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get('PYTHONPATH', ''))


def run_cli(*args, timeout=240):
    return subprocess.run(CLI + [str(arg) for arg in args], capture_output=True,
                          timeout=timeout, env=CLI_ENV, cwd=str(ROOT))


def write_manifest(path, keys):
    path = Path(path)
    path.write_bytes(manifest(list(keys)))
    return path


def direct_frame_length(old_keys, new_keys):
    buffer = bytearray()

    def writer(data):
        buffer.extend(data)
        return len(data)

    encode([manifest(old_keys)], [manifest(new_keys)], writer, limits=Limits())
    return len(buffer), bytes(buffer)


class PlannerUnitTests(unittest.TestCase):
    def test_single_plan_is_existing_encode_bytes(self):
        old = [0, 2, 7, MAX]
        new = [0, 3, 7, MAX]
        plan = plan_release(old, new, max_frame_bytes=32768)
        self.assertEqual(plan.mode, 'single')
        self.assertEqual(len(plan.frames), 1)
        _, golden = direct_frame_length(old, new)
        self.assertEqual(plan.frames[0].wire, golden)

    def test_seed_interleaved_split_chain_is_canonical(self):
        # Exact round-1 worker-0 case-4 job from the shared seed derivation.
        with tempfile.TemporaryDirectory(prefix='ssd1-test-seed-') as seed_dir:
            jobs = captool.generate(Path(seed_dir), 1)
            job = jobs[0][4]
            base_path, target_path = job['base'], job['target']
            old = [int.from_bytes(Path(base_path).read_bytes()[i:i + 8], 'little')
                   for i in range(0, 8192 * 8, 8)]
            new = [int.from_bytes(Path(target_path).read_bytes()[i:i + 8], 'little')
                   for i in range(0, 8192 * 8, 8)]
            plan = plan_release(old, new, max_frame_bytes=32768,
                                first_drop=job['first_drop'], first_add=job['first_add'])
            self.assertEqual(plan.mode, 'split')
            self.assertEqual(plan.cardinality, 2048)
            self.assertEqual([len(f.wire) for f in plan.frames], [31884, 31884])
            mid = list(plan.intermediate_keys)
            golden1 = bytearray()
            encode([manifest(old)], [manifest(mid)],
                   lambda d: (golden1.extend(d), len(d))[1], limits=Limits(block=257))
            golden2 = bytearray()
            encode([manifest(mid)], [manifest(new)],
                   lambda d: (golden2.extend(d), len(d))[1], limits=Limits(block=4096))
            self.assertEqual(plan.frames[0].wire, bytes(golden1))
            self.assertEqual(plan.frames[1].wire, bytes(golden2))
            # Mandatory extremes really are first-pass members of M.
            self.assertNotIn(job['first_drop'][0], set(mid))
            self.assertIn(job['first_add'][0], set(mid))

    def test_impossible_split_raises(self):
        # One change on each side: the two-pass contract needs a non-empty
        # second pass, so any cap below the direct frame is undeliverable.
        with self.assertRaises(ReleaseError):
            plan_release([0], [1], max_frame_bytes=100)
        # Unequal counts cannot use the equal-count handoff.
        with self.assertRaises(ReleaseError):
            plan_release([0, 2], [1, 2, 3], max_frame_bytes=1)


class ReleaseCliEdgeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='ssd1-release-test-')
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def release(self, *args, expect_rc=0):
        result = run_cli('release', *args)
        if expect_rc == 0:
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            return json.loads(result.stdout.decode())
        self.assertNotEqual(result.returncode, 0, result.stdout)
        return result

    def test_empty_manifests_and_cap_smaller_than_empty_frame(self):
        old = write_manifest(self.root / 'empty.old', [])
        new = write_manifest(self.root / 'empty.new', [])
        meta = self.release('--base', old, '--target', new, '--dir', self.root / 'rel-default')
        self.assertEqual(meta['mode'], 'single')
        frame = self.root / 'rel-default' / 'frame-01.ssd1'
        data = frame.read_bytes()
        self.assertEqual(len(data), 119)
        self.assertEqual(hashlib.sha256(data).hexdigest(), EMPTY_FRAME_SHA)
        # The empty frame itself fits a cap equal to its logical length.
        meta119 = self.release('--base', old, '--target', new,
                                '--dir', self.root / 'rel-cap119', '--max-frame-bytes', 119)
        self.assertEqual(meta119['frames'][0]['bytes'], 119)
        # Any cap below the minimum frame length must fail cleanly and leave
        # no requested directory behind.
        for cap in (118, 100, 1):
            target = self.root / f'rel-cap-{cap}'
            result = self.release('--base', old, '--target', new, '--dir', target,
                                  '--max-frame-bytes', cap, expect_rc=1)
            self.assertFalse(target.exists())
            self.assertTrue(result.stderr.strip())
        # Invalid cap values are rejected by the CLI parser.
        result = run_cli('release', '--base', old, '--target', new,
                         '--dir', self.root / 'rel-bad-cap', '--max-frame-bytes', 0)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / 'rel-bad-cap').exists())

    def test_key_zero_and_uint64_max(self):
        old = write_manifest(self.root / 'ext-old', [0])
        new = write_manifest(self.root / 'ext-new', [MAX])
        meta = self.release('--base', old, '--target', new, '--dir', self.root / 'ext-rel')
        self.assertEqual(meta['frame_count'], 1)
        frame = self.root / 'ext-rel' / 'frame-01.ssd1'
        output = self.root / 'ext-out.bin'
        result = run_cli('apply', '--base', old, frame, '--output', output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertEqual(output.read_bytes(), manifest([MAX]))

        old2 = write_manifest(self.root / 'ext2-old', [0, MAX])
        new2 = write_manifest(self.root / 'ext2-new', [0, 1, MAX])
        meta2 = self.release('--base', old2, '--target', new2, '--dir', self.root / 'ext2-rel')
        self.assertEqual(meta2['mode'], 'single')
        frame2 = self.root / 'ext2-rel' / 'frame-01.ssd1'
        output2 = self.root / 'ext2-out.bin'
        result = run_cli('apply', '--base', old2, frame2, '--output', output2)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertEqual(output2.read_bytes(), manifest([0, 1, MAX]))

    def test_tight_cap_forces_two_frames_with_extreme_key(self):
        old_keys = [0, 100, MAX]
        new_keys = [1, 101, MAX]
        old = write_manifest(self.root / 'tight-old', old_keys)
        new = write_manifest(self.root / 'tight-new', new_keys)
        direct_len, _ = direct_frame_length(old_keys, new_keys)
        # Find a tightened cap below the direct frame that the planner can split.
        chosen = None
        for cap in range(direct_len - 1, 118, -1):
            try:
                plan = plan_release(old_keys, new_keys, max_frame_bytes=cap,
                                     first_drop=[100], first_add=[101])
            except ReleaseError:
                continue
            if plan.mode == 'split':
                chosen = cap
                break
        self.assertIsNotNone(chosen, 'expected a feasible tightened two-frame cap')
        job = dict(id='tight-extreme', scenario='interleaved', seed=1, block=17,
                   base=str(old), target=str(new), expect_frames=2,
                   first_drop=[100], first_add=[101], cap=chosen)
        record = captool.process_job(self.root, job)
        self.assertTrue(record['ok'], record['checks'])
        self.assertEqual(record['frame_count'], 2)
        self.assertLessEqual(max(record['frame_bytes']), chosen)

    def test_tiny_split_at_exact_boundary(self):
        old = write_manifest(self.root / 'tiny-old', [0, 100])
        new = write_manifest(self.root / 'tiny-new', [1, 101])
        job = dict(id='tiny-boundary', scenario='interleaved', seed=2, block=3,
                   base=str(old), target=str(new), expect_frames=2,
                   first_drop=[100], first_add=[101], cap=141)
        record = captool.process_job(self.root, job)
        self.assertTrue(record['ok'], record['checks'])
        self.assertEqual(record['frame_bytes'], [141, 141])
        # One byte tighter is impossible for this chain and must fail as a whole.
        target = self.root / 'tiny-impossible'
        result = self.release('--base', old, '--target', new, '--dir', target,
                               '--max-frame-bytes', 140, '--first-drop', 100,
                               '--first-add', 101, expect_rc=1)
        self.assertFalse(target.exists())
        self.assertIn(b'no one-or-two-frame partition', result.stderr)

    def test_mandatory_mismatch_invalid_manifests_and_existing_dir(self):
        old = write_manifest(self.root / 'mm-old', [0, 100])
        new = write_manifest(self.root / 'mm-new', [1, 101])
        bad_cases = [
            (['--first-add', '0'], 'new-only'),
            (['--first-drop', '1'], 'old-only'),
            (['--first-add', '999'], 'new-only'),
            (['--first-drop', '999'], 'old-only'),
            (['--first-add', '18446744073709551616'], 'uint64'),
        ]
        for index, (extra, needle) in enumerate(bad_cases):
            target = self.root / f'mm-{index}'
            result = self.release('--base', old, '--target', new, '--dir', target,
                                  *extra, expect_rc=1)
            self.assertFalse(target.exists(), extra)
            self.assertIn(needle.encode(), result.stderr, extra)

        existing = self.root / 'already-here'
        existing.mkdir()
        result = self.release('--base', old, '--target', new, '--dir', existing, expect_rc=1)
        self.assertIn(b'already exists', result.stderr)
        self.assertTrue(existing.is_dir())
        file_target = self.root / 'a-file'
        file_target.write_text('not a directory')
        result = self.release('--base', old, '--target', new, '--dir', file_target, expect_rc=1)
        self.assertIn(b'already exists', result.stderr)
        self.assertEqual(file_target.read_text(), 'not a directory')

        bad_order = write_manifest(self.root / 'bad-order', [2, 1])
        target = self.root / 'bad-order-dir'
        result = self.release('--base', bad_order, '--target', new, '--dir', target, expect_rc=1)
        self.assertIn(b'order', result.stderr)
        self.assertFalse(target.exists())

        truncated = self.root / 'truncated.manifest'
        truncated.write_bytes(b'\x00\x00\x00')
        target = self.root / 'trunc-dir'
        result = self.release('--base', truncated, '--target', new, '--dir', target, expect_rc=1)
        self.assertIn(b'truncated', result.stderr)
        self.assertFalse(target.exists())

    def test_determinism_across_runs_and_read_chunking(self):
        gen = self.root / 'gen'
        gen.mkdir()
        jobs = captool.generate(gen, 1)
        job = jobs[0][4]  # seed 74425 dense interleaved, mandatory extreme pair
        base, target = job['base'], job['target']
        mandatory = ['--first-drop', job['first_drop'][0], '--first-add', job['first_add'][0]]
        hashes = {}
        for label, block in (('block1', 1), ('block4096', 4096), ('block65536', 65536),
                             ('repeat-block1', 1)):
            directory = self.root / f'det-{label}'
            meta = self.release('--base', base, '--target', target, '--dir', directory,
                                '--block', block, *mandatory)
            self.assertEqual(meta['frame_count'], 2)
            files = sorted(directory.glob('frame-*.ssd1'))
            hashes[label] = [hashlib.sha256(f.read_bytes()).hexdigest() for f in files]
            self.assertEqual([f.stat().st_size for f in files], [31884, 31884])
            published_meta = json.loads((directory / 'release.json').read_text())
            self.assertEqual([f['sha256'] for f in published_meta['frames']], hashes[label])
        self.assertEqual(hashes['block1'], hashes['block4096'])
        self.assertEqual(hashes['block1'], hashes['block65536'])
        self.assertEqual(hashes['block1'], hashes['repeat-block1'])


class SeedCapacityRegressionTests(unittest.TestCase):
    """All twelve seed-73421 pairs of measured round 1 through the shared logic."""

    def test_twelve_pairs_round_one(self):
        tmp = tempfile.TemporaryDirectory(prefix='ssd1-seed-capacity-')
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name) / 'round-1'
        directory.mkdir()
        jobs = captool.generate(directory, 1)
        records = []
        for worker_jobs in jobs:
            for job in worker_jobs:
                records.append(captool.process_job(directory, job))
        self.assertEqual(len(records), 12)
        by_id = {rec['id']: rec for rec in records}
        for rec in records:
            self.assertTrue(rec['ok'], f"{rec['id']}: "
                            + ','.join(name for name, ok in rec['checks'].items() if not ok))
        for prefix in ('0-0', '0-1', '1-0', '1-1'):
            self.assertEqual(by_id[prefix]['frame_count'], 1)
            self.assertEqual(by_id[prefix]['frame_bytes'], [25617])
        for prefix in ('0-2', '0-3', '1-2', '1-3'):
            self.assertEqual(by_id[prefix]['frame_count'], 1)
            self.assertEqual(by_id[prefix]['frame_bytes'], [154])
        for prefix in ('0-4', '0-5', '1-4', '1-5'):
            self.assertEqual(by_id[prefix]['frame_count'], 2)
            self.assertTrue(all(length <= 32768 for length in by_id[prefix]['frame_bytes']))
        self.assertEqual(by_id['0-4']['frame_bytes'], [31884, 31884])
        self.assertLessEqual(max(length for rec in records for length in rec['frame_bytes']), 32768)


if __name__ == '__main__':
    unittest.main(verbosity=2)
