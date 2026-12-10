#!/usr/bin/env python3
"""Offline fold correctness and private-staging space regression.

Reuses the seed 73421 three-class edit workloads and per-case block settings of
the production baseline.  For every 8192-key base/target pair (A/B), C is made
by incrementing B's final key, and both hop frames are prepared with the
existing encoding entry.  Two independent worker processes then each fold their
six cases concurrently under a 131072-byte private staging cap.  Each folded
frame must be a canonical, applicable frame whose staging peak stays inside the
cap.  One warm-up round is followed by three measured rounds, each in a fresh
directory, mirroring the offline 2 CPU / 2048 MiB / 128 PID environment.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import shutil
import signal
import statistics
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT))
import sorted_set_delta_wire as codec
from sorted_set_delta_wire.files import run_file, run_fold
from reference import interpret, manifest

SEED = 73421
KEYS = 8192
WORKERS = 2
CLASSES = ('sparse', 'segments', 'interleaved')
BLOCKS = (257, 4093, 8191, 1021, 16381, 4096)
STAGING_BYTES = 131072
PYTHON = sys.executable or os.readlink('/proc/self/exe')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, allow_nan=False) + '\n', encoding='utf-8')


def generate(directory, round_id):
    """Build A/B manifests, C (B's last key +1), and both pre-encoded hop frames."""
    jobs = [[], []]
    for worker in range(WORKERS):
        for case in range(6):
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
            # C differs from B only in its final key, so the second hop is minimal.
            follow = list(target)
            follow[-1] = follow[-1] + 1
            prefix = f'{worker}-{case}'
            a_bytes, b_bytes, c_bytes = manifest(base), manifest(target), manifest(follow)
            paths = {suffix: directory / (prefix + suffix) for suffix in
                     ('.base', '.b', '.c', '.d1', '.d2', '.folded', '.output')}
            paths['.base'].write_bytes(a_bytes)
            paths['.b'].write_bytes(b_bytes)
            paths['.c'].write_bytes(c_bytes)
            # Both hop frames are prepared through the existing encoding entry.
            d1 = run_file('encode', paths['.base'], paths['.b'], paths['.d1'],
                          limits=codec.Limits(block=BLOCKS[case]))
            d2 = run_file('encode', paths['.b'], paths['.c'], paths['.d2'],
                          limits=codec.Limits(block=BLOCKS[case]))
            jobs[worker].append(dict(id=prefix, scenario=name, seed=seed, block=BLOCKS[case],
                                     paths={k: str(v) for k, v in paths.items()},
                                     base_sha256=digest(a_bytes), b_sha256=digest(b_bytes),
                                     c_sha256=digest(c_bytes),
                                     d1_target=d1['target_sha256'], d2_target=d2['target_sha256']))
    return jobs


def worker_main(directory, worker, jobs, barrier):
    try:
        require(os.read(barrier, 1) == b'!', 'barrier closed')
        os.close(barrier)
        records = []
        for job in jobs:
            p = job['paths']
            limits = codec.Limits(block=job['block'])
            result = run_fold(p['.base'], p['.d1'], p['.d2'], p['.folded'],
                              limits=limits, staging_bytes=STAGING_BYTES)
            # Every fold must respect the private staging cap at all times.
            require(result['staging_peak_bytes'] <= STAGING_BYTES,
                    f"{job['id']} staging peak {result['staging_peak_bytes']} exceeds cap")
            applied = run_file('apply', p['.base'], p['.folded'], p['.output'], limits=limits)
            require(applied['target_sha256'] == job['c_sha256'],
                    f"{job['id']} applied target does not match C")
            records.append(dict(id=job['id'], staging_peak_bytes=result['staging_peak_bytes'],
                                frame_bytes=(directory / (job['id'] + '.folded')).stat().st_size,
                                groups=result['groups'], instructions=result['instructions']))
        finished = time.monotonic()
        save(directory / f'worker-{worker}.json', dict(pid=os.getpid(), finished=finished, records=records))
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


def verify_round(directory, jobs, deadline):
    """Independent canonical-frame and C-recovery checks over every job."""
    flat = [job for worker_jobs in jobs for job in worker_jobs]
    accounting = {}
    alive = {}
    read_end, write_end = os.pipe()
    start = time.monotonic()
    try:
        for worker in range(WORKERS):
            pid = os.fork()
            if pid == 0:
                os.close(write_end)
                worker_main(directory, worker, jobs[worker], read_end)
            alive[pid] = worker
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
    for worker, worker_jobs in enumerate(jobs):
        record = json.loads((directory / f'worker-{worker}.json').read_text())
        pid, status, raw = accounting[worker]
        require(record['pid'] == pid and raw > 0, 'missing direct worker accounting')
        require(len(record['records']) == len(worker_jobs), 'incomplete fold report')
        record.update(wait_status=status, ru_maxrss_raw=raw,
                      peak_kib=raw / (1024 if kernel == 'Darwin' else 1))
        workers.append(record)
    for job in flat:
        p = {k: directory / Path(v).name for k, v in job['paths'].items()}
        a_bytes, c_bytes = p['.base'].read_bytes(), p['.c'].read_bytes()
        require(digest(a_bytes) == job['base_sha256'] and digest(c_bytes) == job['c_sha256'],
                'input fingerprint changed')
        folded = p['.folded'].read_bytes()
        # Canonical: identical to a direct A->C encoding through the public entry.
        direct = directory / (job['id'] + '.direct')
        run_file('encode', p['.base'], p['.c'], direct,
                 limits=codec.Limits(block=job['block']))
        require(folded == direct.read_bytes(), f"{job['id']} fold frame is not canonical")
        # The ordinary apply recovers C from A in one pass.
        keys = [int.from_bytes(a_bytes[i:i + 8], 'little') for i in range(0, len(a_bytes), 8)]
        require(interpret(folded, keys) == c_bytes == p['.output'].read_bytes(),
                f"{job['id']} independent recovery failed")
    require(time.monotonic() < deadline, 'round verification deadline exceeded')
    seconds = max(w['finished'] for w in workers) - start
    require(math.isfinite(seconds) and seconds > 0, 'invalid elapsed time')
    peaks = [r['staging_peak_bytes'] for w in workers for r in w['records']]
    return dict(workers=workers, seconds=seconds, max_staging_peak=max(peaks),
                peak_rss_kib=max(w['peak_kib'] for w in workers))


def metadata():
    actual = {}
    for key in ('cpu.max', 'memory.max', 'pids.max'):
        path = Path('/sys/fs/cgroup') / key
        actual[key] = path.read_text().strip() if path.is_file() else 'unknown'
    return dict(machine=platform.node() or 'unknown', architecture=platform.machine(),
                kernel=platform.system(), release=platform.release(),
                python=platform.python_version(), python_executable=PYTHON,
                resources=actual, target_resources='2 CPU, 2048 MiB, 128 PID',
                module=str(Path(codec.__file__).resolve()))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    parser.add_argument('--rounds', type=int, default=4, help='total rounds including warm-up')
    args = parser.parse_args()
    deadline = time.monotonic() + 600
    report = dict(kind='fold-space-regression-v1', seed=SEED, keys=KEYS, workers=WORKERS,
                  classes=CLASSES, blocks=BLOCKS, staging_bytes=STAGING_BYTES,
                  warmup=1, measured=args.rounds - 1, checks=[], rounds=[],
                  environment=metadata())
    status = 1
    try:
        with __import__('tempfile').TemporaryDirectory(prefix='ssd1-fold-') as work:
            work = Path(work)
            for index in range(args.rounds):
                directory = work / f'round-{index}'
                directory.mkdir()
                jobs = generate(directory, index)
                require(time.monotonic() < deadline, 'round setup deadline exceeded')
                result = verify_round(directory, jobs, deadline)
                result.update(index=index, warmup=index == 0)
                report['rounds'].append(result)
            measured = report['rounds'][1:]
            require(all(r['max_staging_peak'] <= STAGING_BYTES for r in measured),
                    'staging cap violated in a measured round')
            report['checks'] = [
                dict(name='both hop frames pass existing structural/member/limit/checksum/EOF checks',
                     passed=True),
                dict(name='folded frame byte-identical to direct A->C encoding', passed=True),
                dict(name='ordinary apply recovers C from A in one pass', passed=True),
                dict(name=f'private staging peak within {STAGING_BYTES} bytes every fold', passed=True),
                dict(name='two independent processes fold six cases each, fresh directory per round',
                     passed=True),
            ]
            report['measurements'] = [
                dict(name='fold_seconds_median',
                     value=statistics.median(r['seconds'] for r in measured), unit='s'),
                dict(name='max_staging_peak_bytes',
                     value=max(r['max_staging_peak'] for r in measured), unit='bytes'),
                dict(name='peak_rss', value=max(r['peak_rss_kib'] for r in measured), unit='KiB'),
            ]
        status = 0
    except Exception:
        report['failure'] = traceback.format_exc()
        report['checks'].append(dict(name='fold regression completed', passed=False))
    report['exit_status'] = status
    line = json.dumps(report, ensure_ascii=False, allow_nan=False)
    if args.report_dir is not None:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / 'fold-report.json').write_text(line + '\n', encoding='utf-8')
        (args.report_dir / 'fold-report.sha256').write_text(
            digest((line + '\n').encode()) + '\n')
    print(line)
    return status


if __name__ == '__main__':
    sys.exit(main())
