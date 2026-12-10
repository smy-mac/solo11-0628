"""Cooperative publication into a caller-controlled local directory."""
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import select
import stat
import sys
import time

from . import Limits, Operation, Snapshot, WireError, _apply, _encode, chunks, write_all
from .fold import fold as _fold


def _identity(info):
    return info.st_dev, info.st_ino


def _check_target(path, identities):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode) or _identity(info) in identities:
        raise WireError('unsafe-target', 'output')


def _private(info, *, directory=False):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or (not directory and info.st_nlink != 1)):
        raise WireError('unsafe-staging', 'output')


@contextmanager
def _staging(path, identities):
    token = hashlib.sha256(os.fsencode(path.name)).hexdigest()
    directory = path.parent / ('.ssd1-' + token)
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    _private(directory.lstat(), directory=True)
    lock = os.open(directory / 'lock', os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    try:
        _private(os.fstat(lock))
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise WireError('busy', 'output') from exc
        _check_target(path, identities)
        pending = directory / 'pending'
        try:
            info = pending.lstat()
        except FileNotFoundError:
            pass
        else:
            _private(info)
            pending.unlink()
        fd = os.open(pending, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'w+b') as file:
                yield pending, file
        finally:
            pending.unlink(missing_ok=True)
    finally:
        os.close(lock)


def _test_gate(op):
    if os.environ.get('SSD1_TEST_GATE') != '1':
        return
    ready = int(os.environ['SSD1_TEST_READY_FD'])
    release = int(os.environ['SSD1_TEST_RELEASE_FD'])
    write_all(lambda data: os.write(ready, data), b'!', op, 'output', 0)
    timeout = max(0, op.deadline - time.monotonic())
    if not select.select([release], [], [], timeout)[0] or os.read(release, 1) != b'!':
        raise WireError('deadline', 'output')
    op.tick('output')


def _publish(path, pending, file, identities, op):
    file.flush()
    os.fsync(file.fileno())
    _test_gate(op)
    _check_target(path, identities)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        op.tick('output')
        os.replace(pending, path)
        try:
            os.fsync(parent)
        except OSError as exc:
            raise WireError('commit-uncertain', 'output') from exc
    finally:
        os.close(parent)


def _input(stack, name, role, *, allow_stdin):
    if allow_stdin and os.fspath(name) == '-':
        return sys.stdin.buffer
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise WireError('input-type', role)
            return stack.enter_context(os.fdopen(fd, 'rb'))
        except BaseException:
            os.close(fd)
            raise
    except OSError as exc:
        raise WireError('io', role) from exc


class _PipeReader:
    def __init__(self, fd, op, role):
        self.fd, self.op, self.role = fd, op, role
        self.offset = 0

    def read(self, size):
        self.op.tick(self.role, self.offset)
        remaining = max(0, self.op.deadline - time.monotonic())
        if not select.select([self.fd], [], [], remaining)[0]:
            raise WireError('deadline', self.role, self.offset)
        data = os.read(self.fd, size)
        self.offset += len(data)
        return data


def _write_verified(mode, base, source, file, op):
    if mode == 'encode':
        def writer(data):
            op.reserve(len(data), 'output', file.tell())
            return file.write(data)

        result = _encode(base, source, writer, op)
        file.seek(0)
        verified, _ = _apply(base, file, op)
        if result != verified:
            raise WireError('readback', 'output')
    else:
        result, _ = _apply(base, source, op, file)
        digest = hashlib.sha256()
        size = 0
        for block in chunks(file, op, 'output'):
            size += len(block)
            digest.update(block)
        if size != result['target_count'] * 8 or digest.hexdigest() != result['target_sha256']:
            raise WireError('readback', 'output')
    return result


def _file_operation(mode, base_file, source, output, limits):
    op = Operation(limits)
    identity = _identity(os.fstat(source.fileno()))
    if source is sys.stdin.buffer:
        source = _PipeReader(source.fileno(), op, 'target' if mode == 'encode' else 'delta')
    with ExitStack() as stack:
        if mode != 'verify':
            path = Path(output)
            identities = {_identity(os.fstat(base_file.fileno())), identity}
            pending, file = stack.enter_context(_staging(path, identities))
        base = Snapshot(base_file, op)
        stack.callback(base.close)
        if mode == 'verify':
            return _apply(base, source, op)[0]
        result = _write_verified(mode, base, source, file, op)
        _publish(path, pending, file, identities, op)
        return result


def run_file(mode, base, source, output=None, *, limits=Limits()):
    if mode not in ('encode', 'apply', 'verify'):
        raise ValueError(mode)
    with ExitStack() as stack:
        base_file = _input(stack, base, 'base', allow_stdin=False)
        input_file = _input(stack, source, 'target' if mode == 'encode' else 'delta', allow_stdin=True)
        try:
            return _file_operation(mode, base_file, input_file, output, limits)
        except OSError as exc:
            raise WireError('io', 'output' if output is not None else 'base') from exc


def run_fold(base, delta1, delta2, output, *, limits=Limits(), staging_bytes=None):
    """Atomic publication of the two-hop fold product for ``output``.

    The three inputs are stable ordinary files; fold opens its own private
    read descriptors for the lazy intermediate streams, so here they are only
    validated and used for identity/symlink checks.
    """
    if staging_bytes is None:
        staging_bytes = limits.disk
    with ExitStack() as stack:
        base_file = _input(stack, base, 'base', allow_stdin=False)
        first_file = _input(stack, delta1, 'delta1', allow_stdin=False)
        second_file = _input(stack, delta2, 'delta2', allow_stdin=False)
        identities = {_identity(os.fstat(base_file.fileno())),
                      _identity(os.fstat(first_file.fileno())),
                      _identity(os.fstat(second_file.fileno()))}
        path = Path(output)
        try:
            pending, file = stack.enter_context(_staging(path, identities))
            result, peak = _fold(os.fspath(base), os.fspath(delta1), os.fspath(delta2),
                                 file.write, file, limits=limits,
                                 staging_bytes=staging_bytes)
        except OSError as exc:
            raise WireError('io', 'output') from exc
        result = dict(result)
        result['staging_peak_bytes'] = peak
        _publish(path, pending, file, identities, Operation(limits))
        return result
