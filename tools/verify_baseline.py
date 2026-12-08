#!/usr/bin/env python3
"""Offline correctness and publication benchmark using directly reaped workers."""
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
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT))
import sorted_set_delta_wire as codec
from sorted_set_delta_wire.files import run_file
from reference import interpret, manifest

SEED = 73421
KEYS = 8192
WORKERS = 2
CLASSES = ('sparse', 'segments', 'interleaved')
BLOCKS = (257, 4093, 8191, 1021, 16381, 4096)
COMMAND = ['python3', '-B', 'tools/verify_baseline.py']
PYTHON = sys.executable or os.readlink('/proc/self/exe')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, allow_nan=False) + '\n', encoding='utf-8')


def generate(directory, round_id):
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
                target = base[:removed] + base[removed+1024:] + list(range(origin+10000, origin+11024))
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
            jobs[worker].append(dict(id=prefix, scenario=name, seed=seed, block=BLOCKS[case],
                                     base_sha256=digest(a), target_sha256=digest(b),
                                     keep=len(first & second), drop=len(first - second), add=len(second - first)))
    return jobs


def paths(directory, job):
    return [directory / (job['id'] + suffix) for suffix in ('.base', '.target', '.delta', '.output')]


def worker_main(directory, worker, jobs, barrier):
    try:
        require(os.read(barrier, 1) == b'!', 'barrier closed')
        os.close(barrier)
        summaries = []
        for job in jobs:
            base, target, delta, output = paths(directory, job)
            limits = codec.Limits(block=job['block'])
            encoded = run_file('encode', base, target, delta, limits=limits)
            applied = run_file('apply', base, delta, output, limits=limits)
            require(encoded == applied, 'encode/apply summary mismatch')
            summaries.append(encoded)
        finished = time.monotonic()
        save(directory / f'worker-{worker}.json', dict(pid=os.getpid(), finished=finished, summaries=summaries))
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


def run_round(directory, round_id, deadline):
    deadline = min(deadline, time.monotonic() + 120)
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
    for worker, cases in enumerate(jobs):
        record = json.loads((directory / f'worker-{worker}.json').read_text())
        pid, status, raw = accounting[worker]
        require(record['pid'] == pid and raw > 0, 'missing direct worker accounting')
        require(len(record['summaries']) == len(cases), 'incomplete publication report')
        record.update(wait_status=status, ru_maxrss_raw=raw, peak_kib=raw / (1024 if kernel == 'Darwin' else 1))
        workers.append(record)
        for job, outcome in zip(cases, record['summaries']):
            base, target, delta, output = paths(directory, job)
            source, expected, frame = base.read_bytes(), target.read_bytes(), delta.read_bytes()
            require(digest(source) == job['base_sha256'] and digest(expected) == job['target_sha256'],
                    'input fingerprint changed')
            keys = [int.from_bytes(source[i:i+8], 'little') for i in range(0, len(source), 8)]
            restored = interpret(frame, keys)
            require(restored == expected == output.read_bytes(), 'independent publication verification failed')
            if job['scenario'] == 'segments':
                require(outcome['instructions'] == 4 and outcome['groups'] == 1, 'segment ranges failed to fold')
            job.update(frame_bytes=len(frame), groups=outcome['groups'], instructions=outcome['instructions'],
                       frame_sha256=digest(frame), published_sha256=digest(restored))
    require(time.monotonic() < deadline, 'round verification deadline exceeded')
    seconds = max(worker['finished'] for worker in workers) - start
    require(math.isfinite(seconds) and seconds > 0, 'invalid elapsed time')
    return dict(index=round_id, warmup=round_id == 0, seconds=seconds, pairs_per_second=12 / seconds,
                barrier_monotonic=start, workers=workers, inputs=jobs)


def tests(deadline, cwd):
    command = [PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v']
    with subprocess.Popen(command, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as process:
        try:
            stdout, stderr = process.communicate(timeout=max(0.001, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate(timeout=10)
        return dict(command=command, exit_status=process.returncode, stdout=stdout.decode(errors='replace'),
                    stderr=stderr.decode(errors='replace'))


def metadata():
    actual = {}
    for key in ('cpu.max', 'memory.max', 'pids.max'):
        path = Path('/sys/fs/cgroup') / key
        actual[key] = path.read_text().strip() if path.is_file() else 'unknown'
    return dict(machine=platform.node() or 'unknown', architecture=platform.machine(), kernel=platform.system(),
                release=platform.release(), host_platform='unknown', python=platform.python_version(),
                python_executable=PYTHON, image=os.getenv('BASELINE_IMAGE', 'unknown'),
                image_digest=os.getenv('BASELINE_IMAGE_DIGEST', 'unknown'), resources=actual,
                network=os.getenv('BASELINE_NETWORK', 'unknown'), target_runner_measurement='unknown',
                module=str(Path(codec.__file__).resolve()), executable_command=[PYTHON, '-B', *sys.argv])


def source_files():
    return sorted(path for directory in ('sorted_set_delta_wire', 'tests', 'tools')
                  for path in (ROOT / directory).glob('*.py'))


def baseline(work, report, deadline):
    module = Path(codec.__file__).resolve()
    require(module == ROOT / 'sorted_set_delta_wire' / '__init__.py', 'unexpected production import')
    sources = source_files()
    report['source_sha256'] = {str(path.relative_to(ROOT)): digest(path.read_bytes()) for path in sources}
    isolated = work / 'source'
    for path in sources:
        target = isolated / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        compile(target.read_bytes(), str(target), 'exec')
    report['tests'] = tests(deadline, isolated)
    require(report['tests']['exit_status'] == 0, 'full offline suite failed')
    report['checks'].extend(dict(name=name, passed=True) for name in (
        'normal vectors, independent oracle and stdin EOF', 'malformed frames, deadlines and session reset',
        'encode/apply SIGKILL preserves previous bytes, contention and restart', 'commit-uncertain verification'))
    for index in range(4):
        directory = work / f'round-{index}'
        try:
            report['rounds'].append(run_round(directory, index, deadline))
        except BaseException:
            report['failed_round'] = {path.name: path.read_text(errors='replace') for path in directory.glob('*.stderr')}
            for path in directory.glob('*.json'):
                report['failed_round'][path.name] = path.read_text(errors='replace')
            raise
    require(time.monotonic() < deadline, 'suite deadline exceeded')
    require(report['source_sha256'] == {str(path.relative_to(ROOT)): digest(path.read_bytes()) for path in sources},
            'source changed during baseline')
    report['checks'].append(dict(name='two worker processes publish independently and match set oracle', passed=True))
    measured = report['rounds'][1:]
    report['workload']['inputs'] = [round_result['inputs'] for round_result in report['rounds']]
    report['measurements'] = [
        dict(name='throughput', value=statistics.median(r['pairs_per_second'] for r in measured), unit='pairs/s'),
        dict(name='peak_rss', value=max(w['peak_kib'] for r in measured for w in r['workers']), unit='KiB'),
    ]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    deadline = time.monotonic() + 600
    report = dict(kind='systems-baseline-v1', workload=dict(records=12, concurrency=2, warmup=1,
                  repetitions=3, seed=SEED, base_keys_per_pair=KEYS, target_keys_per_pair=KEYS,
                  blocks=BLOCKS), checks=[], measurements=[], rounds=[], command=COMMAND, environment=metadata(),
                  rss_method='direct worker os.wait4 lifecycle max; max of six measured workers, in KiB')
    status = 1
    try:
        with tempfile.TemporaryDirectory(prefix='ssd1-baseline-') as directory:
            baseline(Path(directory), report, deadline)
        status = 0
    except Exception:
        report['failure'] = traceback.format_exc()
        report['checks'].append(dict(name='baseline completed', passed=False))
    report['exit_status'] = status
    line = json.dumps(report, ensure_ascii=False, allow_nan=False)
    if args.report_dir is not None:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / 'report.json').write_text(line + '\n', encoding='utf-8')
        (args.report_dir / 'report.sha256').write_text(digest((line + '\n').encode()) + '\n')
        for stream in ('stdout', 'stderr'):
            (args.report_dir / ('tests.' + stream)).write_text(report.get('tests', {}).get(stream, ''))
    print(line)
    return status


if __name__ == '__main__':
    sys.exit(main())
