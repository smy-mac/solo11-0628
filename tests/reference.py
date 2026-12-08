"""Independent test oracle for valid SSD1 frames."""
import hashlib
from itertools import groupby
import zlib


def manifest(keys):
    return b''.join(n.to_bytes(8, 'little') for n in keys)


def number(data):
    return int.from_bytes(data, 'little')


def expected_ranges(base, target):
    base, target = set(base), set(target)
    labeled = sorted((key, label) for label, keys in enumerate(
        (base & target, base - target, target - base)) for key in keys)
    for _, consecutive in groupby(enumerate(labeled), lambda item: (item[1][1], item[1][0] - item[0])):
        entries = [pair for _, pair in consecutive]
        yield entries[0][1], entries[0][0], len(entries)


def interpret(frame, base):
    cursor = 42
    ranges = []
    target = set()
    remaining = set(base)
    last = -1
    groups = 0
    assert frame[:6] == b'SSD1\x01\x00'
    assert number(frame[6:10]) == len(base)
    assert frame[10:42] == hashlib.sha256(manifest(base)).digest()
    while frame[cursor] == 1:
        start = cursor
        assert number(frame[cursor+1:cursor+5]) == groups
        amount = number(frame[cursor+5:cursor+7])
        end = cursor + 9 + number(frame[cursor+7:cursor+9])
        cursor += 9
        for _ in range(amount):
            code = frame[cursor]
            cursor += 1
            fields = []
            for _ in range(2):
                field = 0
                for digit in range(10):
                    byte = frame[cursor]
                    cursor += 1
                    field += (byte % 128) * 128 ** digit
                    if byte < 128:
                        break
                fields.append(field)
            first = last + 1 + fields[0]
            last = first + fields[1] - 1
            keys = set(range(first, last + 1))
            if code in (0, 1):
                assert keys <= remaining
                remaining -= keys
            else:
                assert code == 2 and keys.isdisjoint(remaining)
            if code in (0, 2):
                target |= keys
            ranges.append((code, first, fields[1]))
        assert cursor == end
        assert number(frame[end:end+4]) == zlib.crc32(frame[start:end])
        cursor += 4
        groups += 1
    assert not remaining
    assert frame[cursor] == 255 and len(frame) == cursor + 77
    assert number(frame[cursor+1:cursor+5]) == groups
    assert number(frame[cursor+5:cursor+9]) == len(ranges)
    assert number(frame[cursor+9:cursor+13]) == len(target)
    assert frame[cursor+13:cursor+45] == hashlib.sha256(manifest(sorted(target))).digest()
    assert frame[-32:] == hashlib.sha256(frame[:-32]).digest()
    assert ranges == list(expected_ranges(base, target))
    return manifest(sorted(target))


def fixture(base=b'', bodies=(), target=b'', *, counts=None):
    """Frame literal instruction bodies with independent integrity fields."""
    def le(value, width):
        return value.to_bytes(width, 'little')

    frame = b'SSD1\x01\x00' + le(len(base)//8, 4) + hashlib.sha256(base).digest()
    for index, (count, body) in enumerate(bodies):
        packet = b'\x01' + le(index, 4) + le(count, 2) + le(len(body), 2) + body
        frame += packet + le(zlib.crc32(packet), 4)
    if counts is None:
        counts = len(bodies), sum(count for count, _ in bodies), len(target)//8
    frame += b'\xff' + b''.join(le(value, 4) for value in counts) + hashlib.sha256(target).digest()
    return frame + hashlib.sha256(frame).digest()
