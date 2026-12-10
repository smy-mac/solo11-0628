"""Two-hop SSD1 frame folding.

A base manifest A plus two SSD1 frames (A->B and B->C) are composed into a
single canonical A->C frame.  Intermediate manifests B and C are never stored
in full and never fully resident in memory: each hop is a lazy key stream
driven from its own private read descriptor, and the canonical output is
produced by the ordinary streaming encoder, so its bytes are identical to
encoding A and C directly.

Every lazy stream opens an independent file descriptor: the base cursor, the
first-hop stream and the second-hop stream advance concurrently during
encoding and must not share one seek position.  Descriptors are closed when
their generator is closed (including early teardown by the garbage collector).
"""
from contextlib import contextmanager
import hashlib
import os
import zlib

from . import (ApplySession, HEADER, GROUP, TAIL, CRC, KEY, MAX, Limits,
               Manifest, Operation, WireError, _apply, _encode, chunks,
               read_uint)


class StagingBudget:
    """Private staging byte ledger for one fold run.

    Counts the logical lengths of private data files existing at the same
    time.  For a fold the only such file is the unpublished product (an open,
    unlinked staging file).  Original inputs and already published outputs are
    excluded.  The peak is the maximum ledger value seen during the run.
    """

    def __init__(self, limit):
        if type(limit) is not int or not 0 < limit <= 1 << 63:
            raise ValueError('staging_bytes')
        self.limit = limit
        self.current = 0
        self.peak = 0

    def grow(self, size, offset):
        if self.current + size > self.limit:
            raise WireError('staging-budget', 'output', offset)
        self.current += size
        if self.current > self.peak:
            self.peak = self.current

    def release(self, size):
        self.current -= size


def _open_read(path, role):
    try:
        return open(path, 'rb')
    except OSError as exc:
        raise WireError('io', role) from exc


class _FileBase:
    """Base manifest backed by an original on-disk file; validated but never copied.

    Each cursor opens its own descriptor so concurrently advanced streams do
    not corrupt a shared seek position.
    """

    def __init__(self, path, op, role='base'):
        self._path = path
        self._op = op
        self._role = role
        with _open_read(path, role) as file:
            manifest = Manifest(file, op, role)
            for _ in manifest.keys:
                pass
            self.count = manifest.count
            self.digest = manifest.sha.digest()

    def cursor(self):
        file = _open_read(self._path, self._role)
        try:
            for key in Manifest(file, self._op, self._role).keys:
                yield key
        finally:
            file.close()

    def close(self):
        pass


class _VirtualBase:
    """Base whose keys are lazily produced by applying a frame to another base."""

    def __init__(self, count, digest, factory):
        self.count = count
        self.digest = digest
        self._factory = factory

    def cursor(self):
        return self._factory()

    def close(self):
        pass


class _FrameFeed:
    """Bounded streaming reads over one frame file with precise EOF tracking.

    Reads are capped well below the 64 KiB request limit so that a lazy key
    stream driven block by block can never let its pending-key queue grow to a
    full manifest: each block covers at most a few dozen instructions.
    """

    READ_CAP = 4096

    def __init__(self, file, op, role):
        self.file = file
        self.op = op
        self.role = role
        self.position = 0
        self._buf = bytearray()

    def take(self, size):
        while len(self._buf) < size:
            block = self.file.read(min(self.op.limits.block, self.READ_CAP))
            if block == b'':
                raise WireError('truncated', self.role, self.position + len(self._buf))
            self._buf.extend(block)
        data = bytes(self._buf[:size])
        del self._buf[:size]
        self.position += size
        self.op.tick(self.role, self.position)
        return data

    def eof(self):
        block = self.file.read(min(self.op.limits.block, self.READ_CAP))
        if block:
            raise WireError('trailing', self.role, self.position)


def stream_apply(base, frame_path, op, role):
    """Apply a validated frame to a base, yielding target keys one at a time.

    Streaming twin of ApplySession._parse: identical structural, member-change,
    limit, checksum and exact-EOF validation, but instead of materializing the
    target it yields keys lazily and retains nothing larger than one group's
    decoded instructions plus one incomplete field.  Opens its own descriptor
    for ``frame_path`` and closes it when the generator finishes or is closed.
    """
    limits = op.limits
    frame = _open_read(frame_path, role)
    try:
        feed = _FrameFeed(frame, op, role)
        cursor = base.cursor()
        current = next(cursor, None)
        wire = hashlib.sha256()
        target = hashlib.sha256()
        groups = instructions = count = consumed = 0
        last_end, last_code = -1, None
        short_group = False

        raw = feed.take(HEADER.size)
        wire.update(raw)
        magic, version, reserved, base_count, digest = HEADER.unpack(raw)
        for bad, category, offset in ((magic != b'SSD1', 'magic', 0),
                                      (version != 1, 'version', 4),
                                      (reserved != 0, 'reserved', 5),
                                      (base_count != base.count, 'base', 6),
                                      (digest != base.digest, 'base', 10)):
            if bad:
                raise WireError(category, role, offset)
        while True:
            origin = feed.position
            tag = feed.take(1)
            wire.update(tag)
            if tag == b'\xff':
                break
            if tag != b'\x01':
                raise WireError('tag', role, origin)
            if short_group:
                raise WireError('noncanonical', role, origin)
            if groups >= limits.groups:
                raise WireError('budget', role, origin)
            fields = feed.take(GROUP.size - 1)
            wire.update(fields)
            _, number, amount, size = GROUP.unpack(tag + fields)
            if number != groups or not 1 <= amount <= 128:
                raise WireError('structure', role, origin + (1 if number != groups else 5))
            if instructions + amount > limits.instructions:
                raise WireError('budget', role, origin + 5)
            if not 3 * amount <= size <= 21 * amount:
                raise WireError('structure', role, origin + 7)
            if size > limits.group_bytes or feed.position + size + CRC.size > limits.delta_bytes:
                raise WireError('budget', role, origin + 7)
            body_origin = feed.position
            body = feed.take(size)
            wire.update(body)
            checksum = feed.take(CRC.size)
            wire.update(checksum)
            if CRC.unpack(checksum)[0] != zlib.crc32(tag + fields + body):
                raise WireError('crc', role, body_origin + size)
            decoded = []
            index = 0
            for _ in range(amount):
                position = body_origin + index
                if index == size or body[index] > 2:
                    raise WireError('structure', role, position)
                code = body[index]
                gap, index = read_uint(body, index + 1, body_origin)
                length, index = read_uint(body, index, body_origin)
                start = last_end + 1 + gap
                end = start + length - 1
                if start > MAX or end > MAX:
                    raise WireError('overflow', role, position)
                if not length or (last_code == code and start == last_end + 1):
                    raise WireError('noncanonical', role, position)
                if length > limits.interval:
                    raise WireError('budget', role, position)
                decoded.append((code, start, end, length, position))
                last_end, last_code = end, code
            if index != size:
                raise WireError('structure', role, body_origin + index)
            for code, start, end, length, position in decoded:
                op.tick(role, position)
                if code != 1:
                    if count + length > limits.target_keys or 8 * (count + length) > limits.target_bytes:
                        raise WireError('budget', role, position)
                if code == 2:
                    if current is not None and end >= current:
                        raise WireError('conflict', role, position)
                elif length > base.count - consumed or current != start:
                    raise WireError('conflict', role, position)
                for key in range(start, end + 1):
                    if key % 256 == 0:
                        op.tick(role, position)
                    if code != 2:
                        if current != key:
                            raise WireError('conflict', role, position)
                        current = next(cursor, None)
                    if code != 1:
                        target.update(KEY.pack(key))
                        yield key
                consumed += length if code != 2 else 0
                count += length if code != 1 else 0
            groups += 1
            instructions += amount
            short_group = amount < 128
        fields = feed.take(TAIL.size - 1)
        checksum = feed.take(32)
        # The wire hash covers the tail tag, three counts and target digest
        # (45 bytes), but not the trailing online SHA-256 field.  The tag was
        # already hashed when read; the 44 tail fields all join it here.
        wire.update(fields)
        packet = tag + fields
        _, declared_groups, declared_instructions, declared_count, digest = TAIL.unpack(packet)
        for bad, category, offset in (
            (checksum != wire.digest(), 'sha', origin + 45),
            (current is not None, 'conflict', origin),
            (declared_groups != groups, 'count', origin + 1),
            (declared_instructions != instructions, 'count', origin + 5),
            (declared_count != count, 'count', origin + 9),
            (digest != target.digest(), 'sha', origin + 13),
        ):
            if bad:
                raise WireError(category, role, offset)
        feed.eof()
    finally:
        frame.close()


@contextmanager
def _hop_errors(role):
    """Label a frame failure with its hop while keeping zero-based offsets."""
    try:
        yield
    except WireError as exc:
        if exc.role == 'delta':
            raise WireError(exc.category, role, exc.offset)
        raise


def _verify_frame(base, frame_path, op, role):
    """Full existing verify machinery against a caller-owned base."""
    with _open_read(frame_path, role) as frame_file:
        session = ApplySession.attach(base, op)
        try:
            with _hop_errors(role):
                for block in chunks(frame_file, op, 'delta'):
                    session.feed(block)
                summary, handle = session.finish()
            assert handle is None
            return summary
        finally:
            session.close()


def _key_chunks(keys):
    """Adapt a lazy key iterator to the <=64 KiB byte-chunk source contract."""
    block = bytearray()
    for key in keys:
        if len(block) == 65536:
            yield bytes(block)
            block = bytearray()
        block.extend(KEY.pack(key))
    if block:
        yield bytes(block)


def fold(base_path, delta1_path, delta2_path, writer, staged_file, *,
         limits=None, staging_bytes):
    """Compose A->B and B->C frames into a canonical A->C frame.

    Both input frames pass the existing structural, member-change, limit,
    checksum and exact-EOF checks against their own bases.  B and C exist only
    as lazy key streams over private descriptors; the product is encoded by the
    ordinary streaming encoder, hence byte-identical to a direct A/C encoding.
    ``staging_bytes`` bounds the logical length of private staging at every
    point.

    Returns ``(summary, staging_peak_bytes)``.  The caller owns the writer and
    the staging file, and discards partial product bytes on error.
    """
    op = Operation(limits if limits is not None else Limits())
    budget = StagingBudget(staging_bytes)
    base = _FileBase(base_path, op)

    # Hop 1: frame one must fully verify against A using the existing parser.
    first = _verify_frame(base, delta1_path, op, 'delta1')

    def b_cursor():
        return stream_apply(base, delta1_path, op, 'delta1')

    middle = _VirtualBase(first['target_count'],
                          bytes.fromhex(first['target_sha256']), b_cursor)

    # Hop 2: frame two must fully verify against streamed B.  A frame bound to
    # another same-size intermediate fails on its base count/digest here.
    second = _verify_frame(middle, delta2_path, op, 'delta2')

    def c_chunks():
        return _key_chunks(stream_apply(middle, delta2_path, op, 'delta2'))

    offset = 0

    def staged_writer(data):
        nonlocal offset
        budget.grow(len(data), offset)
        try:
            count = writer(data)
        except Exception:
            budget.release(len(data))
            raise
        if type(count) is not int or not 0 < count <= len(data):
            budget.release(len(data))
            raise WireError('io', 'output', offset)
        if count < len(data):
            budget.release(len(data) - count)
        offset += count
        return count

    summary = _encode(base, c_chunks(), staged_writer, op)
    if summary['target_count'] != second['target_count'] \
            or summary['target_sha256'] != second['target_sha256']:
        raise WireError('readback', 'output')

    # Independent readback of the unpublished product through the existing applier.
    staged_file.seek(0)
    checked, _ = _apply(base, staged_file, op)
    if checked != summary:
        raise WireError('readback', 'output')
    base.close()
    return summary, budget.peak
