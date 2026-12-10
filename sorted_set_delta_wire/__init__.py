"""Streaming SSD1 codec. Sources are binary readers or iterables of byte chunks."""
from contextlib import ExitStack
from dataclasses import asdict, dataclass
import hashlib
import math
import os
import struct
import tempfile
import time
import zlib

MAX = (1 << 64) - 1
HEADER = struct.Struct('<4sBBI32s')
GROUP = struct.Struct('<BIHH')
TAIL = struct.Struct('<BIII32s')
KEY = struct.Struct('<Q')
CRC = struct.Struct('<I')


class WireError(Exception):
    def __init__(self, category, role, offset=None):
        self.category, self.role, self.offset = category, role, offset
        super().__init__(f'{category} {role}' + ('' if offset is None else f' @{offset}'))


@dataclass(frozen=True)
class Limits:
    base_keys: int = 262144
    target_keys: int = 262144
    base_bytes: int = 2097152
    target_bytes: int = 2097152
    delta_bytes: int = 12582912
    instructions: int = 524288
    groups: int = 4096
    interval: int = 262144
    group_bytes: int = 2688
    block: int = 65536
    disk: int = 18874368
    seconds: float = 60

    def __post_init__(self):
        for name, value in asdict(self).items():
            ceiling = type(self).__dataclass_fields__[name].default
            if name == 'seconds':
                valid = type(value) in (int, float) and 0 < value <= ceiling and math.isfinite(value)
            else:
                valid = type(value) is int and (1 if name == 'block' else 0) <= value <= ceiling
            if not valid:
                raise ValueError(name)


class Operation:
    def __init__(self, limits):
        self.limits = limits
        self.deadline = time.monotonic() + limits.seconds
        self.disk = 0

    def tick(self, role, offset=None):
        if time.monotonic() >= self.deadline:
            raise WireError('deadline', role, offset)

    def reserve(self, size, role, offset=None):
        if self.disk + size > self.limits.disk:
            raise WireError('budget', role, offset)
        self.disk += size


def chunks(source, op, role):
    offset = 0
    try:
        if hasattr(source, 'read'):
            def read_blocks(reader):
                while True:
                    data = reader(op.limits.block)
                    if data == b'':
                        return
                    yield data
            source = read_blocks(getattr(source, 'read1', source.read))
        iterator = iter(source)
        while True:
            op.tick(role, offset)
            try:
                data = next(iterator)
            except StopIteration:
                op.tick(role, offset)
                return
            view = memoryview(data).cast('B')
            for start in range(0, len(view), op.limits.block):
                op.tick(role, offset)
                block = view[start:start + op.limits.block]
                yield block
                offset += len(block)
    except WireError:
        raise
    except Exception as exc:
        raise WireError('io', role, offset) from exc


def write_all(writer, data, op, role, offset):
    sent = 0
    view = memoryview(data)
    while sent < len(view):
        op.tick(role, offset + sent)
        try:
            count = writer(view[sent:sent + op.limits.block])
            if type(count) is not int or not 0 < count <= min(op.limits.block, len(view) - sent):
                raise ValueError('invalid write progress')
        except WireError:
            raise
        except Exception as exc:
            raise WireError('io', role, offset + sent) from exc
        sent += count
    op.tick(role, offset + sent)


class Manifest:
    def __init__(self, source, op, role, copy=None):
        self.count = 0
        self.sha = hashlib.sha256()
        self.keys = self._keys(source, op, role, copy)

    def _keys(self, source, op, role, copy):
        byte_limit = getattr(op.limits, role + '_bytes')
        key_limit = getattr(op.limits, role + '_keys')
        pending = b''
        previous = -1
        offset = 0
        for chunk in chunks(source, op, role):
            block = pending + chunk.tobytes()
            end = len(block) // 8 * 8
            for index in range(0, end, 8):
                position = offset + index
                if position + 8 > byte_limit:
                    raise WireError('budget', role, byte_limit)
                if self.count >= key_limit:
                    raise WireError('budget', role, position)
                key = KEY.unpack_from(block, index)[0]
                if key <= previous:
                    raise WireError('order', role, position)
                previous = key
                self.count += 1
                yield key
            if offset + len(block) > byte_limit:
                raise WireError('budget', role, byte_limit)
            self.sha.update(block[:end])
            if copy is not None:
                op.reserve(end, role, offset)
                write_all(copy.write, block[:end], op, role, offset)
            offset += end
            pending = block[end:]
        if pending:
            raise WireError('truncated', role, offset + len(pending))


class Snapshot:
    def __init__(self, source, op):
        try:
            self.file = tempfile.TemporaryFile()
        except OSError as exc:
            raise WireError('io', 'base') from exc
        self.op = op
        start = op.disk
        try:
            manifest = Manifest(source, op, 'base', self.file)
            for _ in manifest.keys:
                pass
            try:
                self.file.flush()
            except OSError as exc:
                raise WireError('io', 'base') from exc
            self.count = manifest.count
            self.digest = manifest.sha.digest()
        except BaseException:
            self.file.close()
            op.disk = start
            raise
        self._window_start = 0
        self._window = b''

    def close(self):
        if not self.file.closed:
            self.file.close()
            self.op.disk -= self.count * 8

    def cursor(self):
        try:
            self.file.seek(0)
        except OSError as exc:
            raise WireError('io', 'base', 0) from exc
        return Manifest(self.file, self.op, 'base').keys

    def prefetch(self, index, length):
        """Hint: cache keys [index, index + length) for upcoming key_at calls.

        Only serves spans bounded by the caller's block size; larger spans are
        left to per-key reads so segment migrations stay sparse.
        """
        ceiling = min(512, max(1, self.op.limits.block // KEY.size))
        if not 0 < length <= ceiling:
            return
        length = min(length, self.count - index)
        if length <= 0:
            return
        try:
            data = os.pread(self.file.fileno(), length * KEY.size, index * KEY.size)
        except OSError as exc:
            raise WireError('io', 'base', index * KEY.size) from exc
        if len(data) != length * KEY.size:
            raise WireError('io', 'base', index * KEY.size)
        self._window_start = index
        self._window = data

    def key_at(self, index):
        """Single base key by zero-based position, without streaming the snapshot."""
        offset = index - self._window_start
        if 0 <= offset < len(self._window) // KEY.size:
            return KEY.unpack_from(self._window, offset * KEY.size)[0]
        try:
            data = os.pread(self.file.fileno(), KEY.size, index * KEY.size)
        except OSError as exc:
            raise WireError('io', 'base', index * KEY.size) from exc
        if len(data) != KEY.size:
            raise WireError('io', 'base', index * KEY.size)
        self._window_start = index
        self._window = data
        return KEY.unpack(data)[0]


def uint(value):
    encoded = bytearray()
    while value >= 128:
        encoded.append((value & 127) | 128)
        value >>= 7
    encoded.append(value)
    return bytes(encoded)


def read_uint(body, index, origin):
    value = 0
    for part in range(10):
        if index >= len(body):
            raise WireError('structure', 'delta', origin + index)
        byte = body[index]
        index += 1
        if part == 9 and byte > 1:
            raise WireError('overflow', 'delta', origin + index - 1)
        value |= (byte & 127) << (7 * part)
        if byte < 128:
            if part and byte == 0:
                raise WireError('noncanonical', 'delta', origin + index - 1)
            return value, index
    raise AssertionError('unreachable')


def summary(base, count, digest, groups, instructions, ops):
    return dict(base_count=base.count, base_sha256=base.digest.hex(), target_count=count,
                target_sha256=digest.hex(), groups=groups, instructions=instructions,
                operations=dict(zip(('keep', 'drop', 'add'), ops)))


def ranges(base, target, op):
    a, b = next(base, None), next(target, None)
    previous = None
    while a is not None or b is not None:
        op.tick('target')
        if a == b:
            code, key = 0, a
            a, b = next(base, None), next(target, None)
        elif b is None or (a is not None and a < b):
            code, key = 1, a
            a = next(base, None)
        else:
            code, key = 2, b
            b = next(target, None)
        if previous is not None:
            old_code, start, end = previous
            if code == old_code and key == end + 1:
                if key - start + 1 > op.limits.interval:
                    raise WireError('budget', 'target')
                previous = code, start, key
                continue
            yield previous
        previous = code, key, key
    if previous is not None:
        yield previous


def _encode(base, target_source, writer, op):
    limits = op.limits
    wire = hashlib.sha256()
    offset = groups = instructions = group_count = 0
    ops = [0, 0, 0]
    previous = -1
    body = bytearray()
    target = Manifest(target_source, op, 'target')

    def emit(data, hashed=True):
        nonlocal offset
        if offset + len(data) > limits.delta_bytes:
            raise WireError('budget', 'delta', limits.delta_bytes)
        write_all(writer, data, op, 'delta', offset)
        offset += len(data)
        if hashed:
            wire.update(data)

    def flush():
        nonlocal groups, group_count
        packet = GROUP.pack(1, groups, group_count, len(body)) + body
        emit(packet + CRC.pack(zlib.crc32(packet)))
        groups += 1
        group_count = 0
        body.clear()

    emit(HEADER.pack(b'SSD1', 1, 0, base.count, base.digest))
    for code, start, end in ranges(base.cursor(), target.keys, op):
        encoded = bytes((code,)) + uint(start - previous - 1) + uint(end - start + 1)
        if (end - start + 1 > limits.interval or instructions >= limits.instructions
                or groups >= limits.groups or len(body) + len(encoded) > limits.group_bytes):
            raise WireError('budget', 'delta', offset)
        body.extend(encoded)
        instructions += 1
        group_count += 1
        ops[code] += 1
        previous = end
        if group_count == 128:
            flush()
    if group_count:
        flush()
    digest = target.sha.digest()
    emit(TAIL.pack(255, groups, instructions, target.count, digest))
    emit(wire.digest(), hashed=False)
    return summary(base, target.count, digest, groups, instructions, ops)


def encode(base_source, target_source, writer, *, limits=Limits()):
    """Write an unpublished frame. The caller owns writer and discards partial bytes on error."""
    op = Operation(limits)
    base = Snapshot(base_source, op)
    try:
        return _encode(base, target_source, writer, op)
    finally:
        base.close()


class ApplySession:
    """Single-caller session. finish returns (summary, caller-owned file or None).

    reset takes a new base source and optionally new limits and verify mode.
    Closing a session never closes an already transferred output.
    """
    def __init__(self, base_source, *, limits=Limits(), verify=False):
        self._busy = False
        self._base = self._output = self._parser = None
        self.reset(base_source, limits=limits, verify=verify)

    @classmethod
    def _shared(cls, base, op, output=None):
        session = cls.__new__(cls)
        session._busy = False
        session._start(base, op, output, False)
        return session

    def _enter(self):
        if self._busy:
            raise WireError('reentrant', 'session')
        self._busy = True

    def _close(self):
        with ExitStack() as cleanup:
            if self._base is not None and self._own_base:
                cleanup.callback(self._base.close)
            if self._output is not None:
                cleanup.callback(self._output.close)
            if self._parser is not None:
                cleanup.callback(self._parser.close)
            self._base = self._output = self._parser = self._op = self._result = None
            self._pending = bytearray()
            self._need = self._position = 0

    def close(self):
        self._enter()
        try:
            self._state = 'closed'
            self._close()
        finally:
            self._busy = False

    def reset(self, base_source, *, limits=Limits(), verify=False):
        self._enter()
        try:
            self._close()
            self._state = 'failed'
            op = Operation(limits)
            self._base = Snapshot(base_source, op)
            self._own_base = True
            try:
                output = None if verify else tempfile.TemporaryFile()
            except OSError as exc:
                raise WireError('io', 'output') from exc
            self._start(self._base, op, output, True)
        except BaseException:
            self._close()
            raise
        finally:
            self._busy = False

    def _start(self, base, op, output, own_base):
        self._base, self._op, self._output = base, op, output
        self._own_base = own_base
        self._position = 0
        self._pending = bytearray()
        self._parser = self._parse()
        self._need = next(self._parser)
        self._state = 'active'

    def feed(self, data):
        self._enter()
        try:
            self._active()
            view = memoryview(data).cast('B')
            cursor = 0
            while cursor < len(view):
                self._op.tick('delta', self._position)
                if self._need == 0:
                    raise WireError('trailing', 'delta', self._position)
                amount = min(len(view) - cursor, self._need - len(self._pending), self._op.limits.block)
                self._pending.extend(view[cursor:cursor + amount])
                cursor += amount
                self._position += amount
                if len(self._pending) == self._need:
                    completed = bytes(self._pending)
                    self._pending.clear()
                    self._need = self._parser.send(completed)
            self._op.tick('delta', self._position)
        except BaseException:
            if self._state == 'active':
                self._state = 'failed'
                self._close()
            raise
        finally:
            self._busy = False

    def _active(self):
        if self._state != 'active':
            raise WireError('state', 'session')

    def finish(self):
        self._enter()
        try:
            self._active()
            self._op.tick('delta', self._position)
            if self._need:
                raise WireError('truncated', 'delta', self._position)
            if self._output is not None:
                try:
                    self._output.seek(0)
                except OSError as exc:
                    raise WireError('io', 'output', 0) from exc
            result, output = self._result, self._output
            self._output = None
            try:
                self._close()
            except BaseException:
                if output is not None:
                    output.close()
                raise
            self._state = 'finished'
            return result, output
        except BaseException:
            if self._state == 'active':
                self._state = 'failed'
                self._close()
            raise
        finally:
            self._busy = False

    def _parse(self):
        op, base = self._op, self._base
        limits = op.limits
        wire, target = hashlib.sha256(), hashlib.sha256()
        groups = instructions = count = consumed = 0
        ops = [0, 0, 0]
        last_end, last_code = -1, None
        short_group = False
        output_block = bytearray()
        written = 0

        def take(size, hashed=True):
            if self._position + size > limits.delta_bytes:
                raise WireError('budget', 'delta', limits.delta_bytes)
            data = yield size
            if hashed:
                wire.update(data)
            return data

        def flush():
            nonlocal written
            if output_block:
                target.update(output_block)
                if self._output is not None:
                    write_all(self._output.write, output_block, op, 'output', written)
                written += len(output_block)
                output_block.clear()

        raw = yield from take(HEADER.size)
        magic, version, reserved, base_count, digest = HEADER.unpack(raw)
        for bad, category, offset in ((magic != b'SSD1', 'magic', 0), (version != 1, 'version', 4),
                                      (reserved != 0, 'reserved', 5), (base_count != base.count, 'base', 6),
                                      (digest != base.digest, 'base', 10)):
            if bad:
                raise WireError(category, 'delta', offset)
        while True:
            origin = self._position
            tag = yield from take(1)
            if tag == b'\xff':
                break
            if tag != b'\x01':
                raise WireError('tag', 'delta', origin)
            if short_group:
                raise WireError('noncanonical', 'delta', origin)
            if groups >= limits.groups:
                raise WireError('budget', 'delta', origin)
            fields = yield from take(GROUP.size - 1)
            _, number, amount, size = GROUP.unpack(tag + fields)
            if number != groups or not 1 <= amount <= 128:
                raise WireError('structure', 'delta', origin + (1 if number != groups else 5))
            if instructions + amount > limits.instructions:
                raise WireError('budget', 'delta', origin + 5)
            if not 3 * amount <= size <= 21 * amount:
                raise WireError('structure', 'delta', origin + 7)
            if size > limits.group_bytes or self._position + size + CRC.size > limits.delta_bytes:
                raise WireError('budget', 'delta', origin + 7)
            body_origin = self._position
            body = yield from take(size)
            checksum = yield from take(CRC.size)
            if CRC.unpack(checksum)[0] != zlib.crc32(tag + fields + body):
                raise WireError('crc', 'delta', body_origin + size)
            decoded = []
            index = 0
            for _ in range(amount):
                position = body_origin + index
                if index == size or body[index] > 2:
                    raise WireError('structure', 'delta', position)
                code = body[index]
                gap, index = read_uint(body, index + 1, body_origin)
                length, index = read_uint(body, index, body_origin)
                start = last_end + 1 + gap
                end = start + length - 1
                if start > MAX or end > MAX:
                    raise WireError('overflow', 'delta', position)
                if not length or (last_code == code and start == last_end + 1):
                    raise WireError('noncanonical', 'delta', position)
                if length > limits.interval:
                    raise WireError('budget', 'delta', position)
                decoded.append((code, start, end, length, position))
                last_end, last_code = end, code
            if index != size:
                raise WireError('structure', 'delta', body_origin + index)
            base.prefetch(consumed, sum(length for code, _, _, length, _ in decoded if code != 2) + 1)
            for code, start, end, length, position in decoded:
                op.tick('delta', position)
                if code != 1:
                    if count + length > limits.target_keys or 8 * (count + length) > limits.target_bytes:
                        raise WireError('budget', 'delta', position)
                if code == 2:
                    if consumed < base.count and end >= base.key_at(consumed):
                        raise WireError('conflict', 'delta', position)
                elif length > base.count - consumed:
                    raise WireError('conflict', 'delta', position)
                else:
                    # Strictly increasing snapshot keys: matching both endpoints of a
                    # consecutive interval proves every key in between matches exactly.
                    first = base.key_at(consumed)
                    if first != start or (length > 1 and base.key_at(consumed + length - 1) != end):
                        raise WireError('conflict', 'delta', position)
                if code != 1 and self._output is not None:
                    op.reserve(length * 8, 'output', count * 8)
                if code != 1:
                    for key in range(start, end + 1):
                        if key % 256 == 0:
                            op.tick('delta', position)
                        if len(output_block) + 8 > limits.block:
                            flush()
                        output_block.extend(KEY.pack(key))
                consumed += length if code != 2 else 0
                count += length if code != 1 else 0
                ops[code] += 1
            groups += 1
            instructions += amount
            short_group = amount < 128
        fields = yield from take(TAIL.size - 1)
        checksum = yield from take(32, hashed=False)
        _, declared_groups, declared_instructions, declared_count, digest = TAIL.unpack(tag + fields)
        flush()
        for bad, category, offset in (
            (checksum != wire.digest(), 'sha', 45), (consumed != base.count, 'conflict', 0),
            (declared_groups != groups, 'count', 1), (declared_instructions != instructions, 'count', 5),
            (declared_count != count, 'count', 9), (digest != target.digest(), 'sha', 13),
        ):
            if bad:
                raise WireError(category, 'delta', origin + offset)
        self._result = summary(base, count, digest, groups, instructions, ops)
        yield 0


def _apply(base, source, op, output=None):
    session = ApplySession._shared(base, op, output)
    try:
        for block in chunks(source, op, 'delta'):
            session.feed(block)
        return session.finish()
    finally:
        session.close()
