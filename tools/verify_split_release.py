#!/usr/bin/env python3
"""Capacity and handoff regression for the SSD1 two-trip release station.

Uses the same seed-73421 workload derivation, 8192-key manifests and read block
settings as tools/verify_baseline.py.  Each round uses a fresh directory and two
independent forked worker processes, each handling six manifest pairs.  One
warmup round is followed by three measured rounds.  Every published frame
file's complete length is measured; the maximum over measured rounds decides
the 32 KiB medium limit.  Every pair is checked through the stock
``sorted_set_delta_wire verify`` and ``apply`` entries, including the
first-pass business result, the three rejected second-trip inputs, failure
preservation of the effective intermediate manifest, the resend completion and
a locally synthesized frame with valid checksums but illegal member ops.

The per-job logic lives in :func:`process_job` so tests/test_release.py can run
the identical checks inside ``unittest discover``.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import signal
import statistics
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT))

from reference import fixture, manifest  # noqa: E402

SEED = 73421
KEYS = 8192
WORKERS = 2
CASES_PER_WORKER = 6
CLASSES = ('sparse', 'segments', 'interleaved')
BLOCKS = (257, 4093, 8191, 1021, 16381, 4096)
FRAME_CAP = 32768
WARMUP_ROUNDS = 1
MEASURED_ROUNDS = 3
PYTHON = sys.executable or os.readlink('/proc/self/exe')
MODULE = ['-B', '-m', 'sorted_set_delta_wire']
ENV = dict(os.environ, PYTHONPATH=str(ROOT) + os.pathsep + os.environ.get('PYTHONPATH', ''))

RESOURCE_SPEC = {'cpu_quota_cpus': 2, 'memory_max_bytes': 2 * 1024 ** 3, 'pids_max': 128}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def leb128(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, allow_nan=False) + '\n', encoding='utf-8')


def generate(directory, round_id):
    """Exact seed-73421 load generation shared with verify_baseline.py."""
    jobs = [[], []]
    for worker in range(WORKERS):
        for case in range(CASES_PER_WORKER):
            name = CLASSES[case // 2]
            seed = SEED + 1000 * round_id + 10 * worker + case
            rng = random.Random(seed)
            origin = (seed << 20) + rng.randrange(1024)
            if name == 'segments':
                base = list(range(origin, origin + KEYS))
                removed = rng.randrange(1024, 4096)
                target = base[:removed] + base[removed + 1024:] + list(range(origin + 10000, origin + 11024))
            else:
                base = [origin + 4 * key for key in range(KEYS)]
                indices = (rng.sample(range(KEYS), 24) if name == 'sparse'
                           else range(rng.randrange(2), KEYS, 2))
                edited = set(indices)
                target = [key + (1 if index in edited else 0) for index, key in enumerate(base)]
            prefix = f'{worker}-{case}'
            a, b = manifest(base), manifest(target)
            (directory / (prefix + '.base')).write_bytes(a)
            (directory / (prefix + '.target')).write_bytes(b)
            first, second = set(base), set(target)
            drops = sorted(first - second)
            adds = sorted(second - first)
            job = dict(id=prefix, scenario=name, seed=seed, block=BLOCKS[case],
                      base=str(directory / (prefix + '.base')),
                      target=str(directory / (prefix + '.target')),
                      base_sha256=digest(a), target_sha256=digest(b),
                      keep=len(first & second), drop=len(drops), add=len(adds),
                      expect_frames=1 if name in ('sparse', 'segments') else 2,
                      first_drop=[drops[-1]] if name == 'interleaved' else [],
                      first_add=[adds[-1]] if name == 'interleaved' else [],
                      cap=FRAME_CAP)
            jobs[worker].append(job)
    return jobs


def run_cli(args, *, timeout=240):
    proc = subprocess.run([PYTHON, *MODULE, *[str(arg) for arg in args]],
                          capture_output=True, timeout=timeout, env=ENV, cwd=str(ROOT))
    return proc.returncode, proc.stdout, proc.stderr


def write_sentinel(path, token=b'sentinel-bytes-unchanged'):
    path.write_bytes(token)
    return token


def process_job(directory, job):
    """Run the release CLI and the complete receiver acceptance for one pair."""
    started = time.monotonic()
    checks = {}

    def check(name, condition, detail=''):
        checks[name] = bool(condition)
        require(condition, f"{job['id']} {name} failed: {detail}")

    release_dir = directory / (job['id'] + '.release')
    require(not release_dir.exists(), f'release dir already exists: {release_dir}')
    release_args = ['release', '--base', job['base'], '--target', job['target'],
                    '--dir', release_dir, '--block', job['block'],
                    '--max-frame-bytes', job['cap']]
    for key in job['first_drop']:
        release_args += ['--first-drop', key]
    for key in job['first_add']:
        release_args += ['--first-add', key]
    rc, out, err = run_cli(release_args)
    check('release-cli', rc == 0, err.decode(errors='replace')[-2000:])
    try:
        meta = json.loads(out.decode())
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{job['id']} release stdout not JSON: {out!r} stderr={err!r}") from exc

    frame_meta = meta.get('frames', [])
    check('frame-count', meta.get('frame_count') == job['expect_frames']
          and len(frame_meta) == job['expect_frames'],
          f"meta={meta.get('frame_count')} expected={job['expect_frames']}")
    frame_paths = []
    lengths = []
    for item in frame_meta:
        path = release_dir / item['file']
        check('frame-file', path.is_file(), str(path))
        size = path.stat().st_size
        check('frame-length-meta', size == item['bytes'], f'{path.name} {size} != {item["bytes"]}')
        check('frame-cap', size <= job['cap'], f'{path.name} length {size} > {job["cap"]}')
        frame_paths.append(path)
        lengths.append(size)
    check('metadata-mode', meta.get('mode') == ('single' if job['expect_frames'] == 1 else 'split'),
          str(meta.get('mode')))

    target_bytes = Path(job['target']).read_bytes()
    base_bytes = Path(job['base']).read_bytes()

    def apply(frame, base, output):
        return run_cli(['apply', '--base', base, frame, '--output', output])

    def verify(frame, base):
        return run_cli(['verify', '--base', base, frame])

    def encode_canonical(base, target_manifest, output):
        return run_cli(['encode', '--base', base, target_manifest, '--output', output])

    if job['expect_frames'] == 1:
        frame = frame_paths[0]
        applied = directory / (job['id'] + '.applied')
        rc, _, err = apply(frame, job['base'], applied)
        check('single-apply', rc == 0, err.decode(errors='replace')[-2000:])
        check('single-result-byte-identical', applied.read_bytes() == target_bytes)
        rc, _, err = verify(frame, job['base'])
        check('single-verify', rc == 0, err.decode(errors='replace')[-2000:])
        reenc = directory / (job['id'] + '.reenc1')
        rc, _, err = encode_canonical(job['base'], job['target'], reenc)
        check('single-encode-identity', rc == 0 and reenc.read_bytes() == frame.read_bytes(),
              err.decode(errors='replace')[-1000:])
    else:
        f1, f2 = frame_paths
        mid = directory / (job['id'] + '.mid')
        final = directory / (job['id'] + '.final')
        rc, _, err = apply(f1, job['base'], mid)
        check('pass1-apply', rc == 0, err.decode(errors='replace')[-2000:])
        mid_bytes = mid.read_bytes()
        inter = meta['intermediate_manifest']
        check('intermediate-count', inter is not None
              and inter['count'] == meta['old_manifest']['count']
              and len(mid_bytes) == inter['count'] * 8,
              f"inter={inter} old={meta['old_manifest']} len={len(mid_bytes)}")
        check('intermediate-sha', digest(mid_bytes) == inter['sha256'],
              f"{digest(mid_bytes)} != {inter['sha256']}")
        mid_keys = sorted(int.from_bytes(mid_bytes[i:i + 8], 'little')
                          for i in range(0, len(mid_bytes), 8))
        mid_key_set = set(mid_keys)
        for key in job['first_drop']:
            check('mandatory-drop-applied', key not in mid_key_set, f'drop key {key} still present')
        for key in job['first_add']:
            check('mandatory-add-applied', key in mid_key_set, f'add key {key} missing')

        rc, _, err = verify(f2, mid)
        check('pass2-verify-against-mid', rc == 0, err.decode(errors='replace')[-2000:])

        reenc1 = directory / (job['id'] + '.reenc1')
        rc, _, err = encode_canonical(job['base'], mid, reenc1)
        check('frame1-canonical-identity', rc == 0 and reenc1.read_bytes() == f1.read_bytes(),
              err.decode(errors='replace')[-1000:])
        reenc2 = directory / (job['id'] + '.reenc2')
        rc, _, err = encode_canonical(mid, job['target'], reenc2)
        check('frame2-canonical-identity', rc == 0 and reenc2.read_bytes() == f2.read_bytes(),
              err.decode(errors='replace')[-1000:])

        # (a) Frame two submitted directly against the ORIGINAL manifest: the
        # stock entry must reject the base header mismatch.
        neg_base_out = directory / (job['id'] + '.neg-base.out')
        sentinel = write_sentinel(neg_base_out)
        rc, _, err = apply(f2, job['base'], neg_base_out)
        err_text = err.decode(errors='replace')
        check('f2-from-original-rejected', rc != 0 and 'base' in err_text, err_text[-1000:])
        check('neg-base-output-untouched', neg_base_out.read_bytes() == sentinel)

        # (b) Complete frame two plus a trailing byte, applied to the mid list.
        trail = directory / (job['id'] + '.f2.trail')
        trail.write_bytes(f2.read_bytes() + b'X')
        neg_trail_out = directory / (job['id'] + '.neg-trail.out')
        sentinel = write_sentinel(neg_trail_out)
        rc, _, err = apply(trail, mid, neg_trail_out)
        err_text = err.decode(errors='replace')
        check('f2-trailing-rejected', rc != 0 and 'trailing' in err_text, err_text[-1000:])
        check('neg-trail-output-untouched', neg_trail_out.read_bytes() == sentinel)

        # (c) Frame two truncated one byte before the final summary byte.
        trunc = directory / (job['id'] + '.f2.trunc')
        trunc.write_bytes(f2.read_bytes()[:-1])
        neg_trunc_out = directory / (job['id'] + '.neg-trunc.out')
        sentinel = write_sentinel(neg_trunc_out)
        rc, _, err = apply(trunc, mid, neg_trunc_out)
        err_text = err.decode(errors='replace')
        check('f2-truncated-rejected', rc != 0 and 'truncated' in err_text, err_text[-1000:])
        check('neg-trunc-output-untouched', neg_trunc_out.read_bytes() == sentinel)

        # The effective intermediate manifest must survive every rejection.
        check('mid-unchanged-after-rejections', mid.read_bytes() == mid_bytes)

        # (d) A locally synthesized frame with correct CRC and online SHA but an
        # illegal member operation: a DROP interval starting one key past the
        # current base cursor, so execution raises conflict at the op byte
        # regardless of the intermediate manifest's magnitude.
        bad_start = min(mid_keys) + 1 if min(mid_keys) < (1 << 64) - 1 else 0
        synth_body = b'\x01' + leb128(bad_start) + b'\x01'
        synth = directory / (job['id'] + '.synth.ssd')
        synth.write_bytes(fixture(mid_bytes, [(1, synth_body)], b''))
        synth_out = directory / (job['id'] + '.synth.out')
        sentinel = write_sentinel(synth_out)
        rc, _, err = apply(synth, mid, synth_out)
        err_text = err.decode(errors='replace')
        check('synthetic-illegal-op-apply-rejected', rc != 0 and 'conflict' in err_text, err_text[-1000:])
        check('synth-output-untouched', synth_out.read_bytes() == sentinel)
        rc, _, err = verify(synth, mid)
        check('synthetic-illegal-op-verify-rejected', rc != 0 and 'conflict' in err.decode(errors='replace'))

        # (e) Resend the complete second frame from the preserved mid list.
        rc, _, err = apply(f2, mid, final)
        check('pass2-resend-apply', rc == 0, err.decode(errors='replace')[-2000:])
        check('final-byte-identical-to-new', final.read_bytes() == target_bytes)

    return dict(id=job['id'], scenario=job['scenario'], seed=job['seed'], block=job['block'],
                release_dir=str(release_dir), frame_count=len(frame_paths),
                frame_files=[p.name for p in frame_paths], frame_bytes=lengths,
                max_frame_bytes=max(lengths), cap=job['cap'], checks=checks,
                elapsed_seconds=time.monotonic() - started, ok=all(checks.values()))


def worker_main(directory, worker, jobs, barrier):
    try:
        require(os.read(barrier, 1) == b'!', 'barrier closed')
        os.close(barrier)
        records = [process_job(directory, job) for job in jobs]
        save(directory / f'worker-{worker}.json',
             dict(pid=os.getpid(), finished=time.monotonic(), records=records))
    except BaseException:
        (directory / f'worker-{worker}.stderr').write_text(traceback.format_exc())
        os._exit(1)
    os._exit(0)


def kill_workers(pids, accounting):
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    for pid, worker in pids.items():
        reaped, status, usage = os.wait4(pid, 0)
        accounting[worker] = (reaped, status, usage.ru_maxrss)


def read_cgroup():
    info = {}
    for key in ('cpu.max', 'memory.max', 'pids.max'):
        path = Path('/sys/fs/cgroup') / key
        info[key] = path.read_text().strip() if path.is_file() else 'unknown'
    return info


def resource_checks(info):
    checks = []
    cpu = info.get('cpu.max', 'unknown')
    if cpu not in ('unknown', 'max') and ' ' in cpu:
        quota, period = cpu.split()
        if quota != 'max':
            checks.append(('cpu_quota_cpus', int(quota) / int(period), RESOURCE_SPEC['cpu_quota_cpus'],
                            abs(int(quota) / int(period) - RESOURCE_SPEC['cpu_quota_cpus']) < 1e-9))
    mem = info.get('memory.max', 'unknown')
    if mem != 'unknown':
        checks.append(('memory_max_bytes', int(mem), RESOURCE_SPEC['memory_max_bytes'],
                       int(mem) == RESOURCE_SPEC['memory_max_bytes']))
    pids = info.get('pids.max', 'unknown')
    if pids != 'unknown':
        checks.append(('pids_max', int(pids), RESOURCE_SPEC['pids_max'], int(pids) == RESOURCE_SPEC['pids_max']))
    return checks


def run_round(directory, round_id, deadline):
    deadline = min(deadline, time.monotonic() + 240)
    directory.mkdir()
    jobs = generate(directory, round_id)
    require(time.monotonic() < deadline, 'round setup deadline exceeded')
    alive = {}
    accounting = {}
    read_end, write_end = os.pipe()
    try:
        for worker in range(WORKERS):
            pid = os.fork()
            if pid == 0:
                os.close(write_end)
                worker_main(directory, worker, jobs[worker], read_end)
            alive[pid] = worker
        start = time.monotonic()
        require(os.write(write_end, b'!' * WORKERS) == WORKERS, 'short barrier write')
        while alive:
            require(time.monotonic() < deadline, 'round deadline exceeded')
            for pid in tuple(alive):
                reaped, status, usage = os.wait4(pid, os.WNOHANG)
                if reaped:
                    worker = alive.pop(pid)
                    accounting[worker] = (pid, status, usage.ru_maxrss)
                    require(status == 0, f'worker {pid} failed with wait status {status}')
            if alive:
                time.sleep(0.005)
    finally:
        os.close(read_end)
        os.close(write_end)
        kill_workers(alive, accounting)
        save(directory / 'wait4.json', accounting)

    kernel = platform.system()
    require(kernel in ('Linux', 'Darwin'), 'unknown ru_maxrss units')
    workers = []
    all_records = []
    for worker in range(WORKERS):
        record = json.loads((directory / f'worker-{worker}.json').read_text())
        pid, status, raw = accounting[worker]
        require(record['pid'] == pid and raw > 0, 'missing direct worker accounting')
        require(len(record['records']) == CASES_PER_WORKER, 'incomplete per-pair regression')
        record.update(wait_status=status, ru_maxrss_raw=raw,
                      peak_kib=raw if kernel == 'Linux' else raw / 1024)
        workers.append(record)
        all_records.extend(record['records'])
    require(len(all_records) == WORKERS * CASES_PER_WORKER, 'wrong pair count')
    for rec in all_records:
        require(rec['ok'], f"pair {rec['id']} failed checks: "
                           + ','.join(name for name, ok in rec['checks'].items() if not ok))
    max_frame = max(length for rec in all_records for length in rec['frame_bytes'])
    require(max_frame <= FRAME_CAP, f'published frame {max_frame} exceeds {FRAME_CAP}')
    seconds = max(worker['finished'] for worker in workers) - start
    return dict(index=round_id, warmup=round_id == 0, seconds=seconds,
                pairs_per_second=(WORKERS * CASES_PER_WORKER) / seconds,
                workers=workers, records=all_records, jobs=jobs,
                max_frame_bytes=max_frame)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    deadline = time.monotonic() + 600
    cgroup = read_cgroup()
    resource_results = resource_checks(cgroup)
    report = dict(kind='ssd1-split-release-v1',
                  workload=dict(seed=SEED, base_keys_per_pair=KEYS,
                                workers=WORKERS, pairs_per_worker=CASES_PER_WORKER,
                                classes=CLASSES, blocks=BLOCKS,
                                warmup_rounds=WARMUP_ROUNDS, measured_rounds=MEASURED_ROUNDS,
                                frame_cap=FRAME_CAP, mandatory_interleaved_extremes=True),
                  resources=dict(platform=platform.platform(), kernel=platform.system(),
                                 python=platform.python_version(), cgroup=cgroup,
                                 spec=RESOURCE_SPEC, checks=resource_results),
                  checks=[], measurements=[], rounds=[],
                  command=[PYTHON, '-B', 'tools/verify_split_release.py'])
    status = 1
    try:
        failed_resources = [c for c in resource_results if not c[-1]]
        require(not failed_resources, f'offline resource spec not met: {failed_resources}')
        with tempfile.TemporaryDirectory(prefix='ssd1-split-') as work:
            work = Path(work)
            for index in range(WARMUP_ROUNDS + MEASURED_ROUNDS):
                directory = work / f'round-{index}'
                try:
                    report['rounds'].append(run_round(directory, index, deadline))
                except BaseException:
                    report['failed_round'] = {
                        path.name: path.read_text(errors='replace')
                        for path in directory.glob('*.stderr')}
                    for path in directory.glob('*.json'):
                        report['failed_round'][path.name] = path.read_text(errors='replace')
                    raise
        measured = report['rounds'][WARMUP_ROUNDS:]
        require(len(measured) == MEASURED_ROUNDS, 'expected three measured rounds')
        measured_frames = [length for r in measured for rec in r['records']
                           for length in rec['frame_bytes']]
        report['measurements'] = [
            dict(name='max_published_frame_bytes', value=max(measured_frames), unit='bytes',
                 limit=FRAME_CAP, passed=max(measured_frames) <= FRAME_CAP),
            dict(name='peak_worker_rss',
                 value=max(w['peak_kib'] for r in measured for w in r['workers']), unit='KiB'),
            dict(name='release_pairs_per_second',
                 value=statistics.median(r['pairs_per_second'] for r in measured), unit='pairs/s'),
        ]
        for r in measured:
            for rec in r['records']:
                report['checks'].append(dict(round=r['index'], id=rec['id'],
                                             scenario=rec['scenario'], seed=rec['seed'],
                                             frame_count=rec['frame_count'],
                                             frame_bytes=rec['frame_bytes'],
                                             max_frame_bytes=rec['max_frame_bytes'],
                                             passed=rec['ok']))
        report['checks'].append(dict(name='all twelve seed pairs per round pass release, '
                                          'verify/apply handoff, rejection and resend', passed=True))
        report['checks'].append(dict(name='sparse/segments single frame; interleaved two frames '
                                          'with both extreme keys mandatory in pass one', passed=True))
        status = 0
    except Exception:
        report['failure'] = traceback.format_exc()
        report['checks'].append(dict(name='split release capacity regression completed', passed=False))
    report['exit_status'] = status
    line = json.dumps(report, ensure_ascii=False, allow_nan=False)
    if args.report_dir is not None:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / 'report.json').write_text(line + '\n', encoding='utf-8')
        (args.report_dir / 'report.sha256').write_text(digest((line + '\n').encode()) + '\n', encoding='utf-8')
    print(line)
    return status


if __name__ == '__main__':
    sys.exit(main())
