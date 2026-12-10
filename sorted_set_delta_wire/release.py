"""Two-trip SSD1 release station.

Reads two stable canonical manifests (old/base and new/target), plans one or
two standard SSD1 v1 frames whose complete file lengths stay within the
caller's per-frame medium budget (default 32 KiB), and publishes them into a
brand-new delivery directory.

Every delivered frame is produced by the same canonical :func:`encode` used by
the stock ``encode`` entry; a two-frame plan is simply the chain
``old -> intermediate -> new`` where the intermediate manifest has the same
key count as the old one and every change moves exactly once toward the new
manifest.
"""
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile

from . import ApplySession, Limits, Manifest, Operation, WireError, encode

MAX_UINT64 = (1 << 64) - 1
DEFAULT_FRAME_CAP = 32768
EMPTY_FRAME_LENGTH = 119
FRAME_FILE_TEMPLATE = 'frame-{index:02d}.ssd1'
RELEASE_METADATA = 'release.json'


class ReleaseError(Exception):
    """User-facing release failure; the CLI reports it on stderr with status 1."""


def canonical_manifest(keys):
    """Serialize a strictly increasing uint64 key sequence as canonical bytes."""
    return b''.join(struct.pack('<Q', key) for key in keys)


def load_manifest(path, role, limits):
    """Validate and fully read a canonical manifest through the SSD1 parser.

    Returns ``(keys, sha256_digest)``.  The parser enforces strict order,
    exact 8-byte framing and the existing base/target resource limits.
    """
    op = Operation(limits)
    try:
        with open(os.fspath(path), 'rb') as source:
            manifest = Manifest(source, op, role)
            keys = list(manifest.keys)
            digest = manifest.sha.digest()
            count = manifest.count
    except WireError:
        raise
    except OSError as exc:
        raise WireError('io', role) from exc
    if count != len(keys):  # pragma: no cover - defensive
        raise ReleaseError(f'{role} manifest key accounting mismatch')
    return keys, digest


def diff_sets(old_keys, new_keys):
    """Sorted deletes (old only) and adds (new only)."""
    old_set = set(old_keys)
    new_set = set(new_keys)
    drops = sorted(old_set - new_set)
    adds = sorted(new_set - old_set)
    return drops, adds


def resolve_mandatory(keys, allowed, kind):
    """Map caller-mandated keys to indices in the sorted change array.

    Mandatory adds must exist only in the new manifest; mandatory drops only
    in the old manifest.
    """
    index_of = {key: index for index, key in enumerate(allowed)}
    pins = []
    for key in keys:
        if type(key) is not int or not 0 <= key <= MAX_UINT64:
            raise ReleaseError(f'{kind} key out of uint64 range: {key!r}')
        if key not in index_of:
            if kind == 'first-add':
                raise ReleaseError(
                    f'--first-add key {key} is not a new-only key (it must exist '
                    'in the new manifest and not in the old manifest)')
            raise ReleaseError(
                f'--first-drop key {key} is not an old-only key (it must exist '
                'in the old manifest and not in the new manifest)')
        pins.append(index_of[key])
    return sorted(set(pins))


def encode_to_bytes(base_keys, target_keys, limits, delta_cap=None):
    """Run the canonical encoder into memory.

    ``delta_cap`` replaces the delta byte budget so an over-budget candidate
    fails with the existing ``budget delta`` WireError instead of producing an
    oversized frame.  The emitted bytes are unchanged by the budget value.
    """
    frame_limits = limits if delta_cap is None else replace(limits, delta_bytes=delta_cap)
    buffer = bytearray()

    def writer(data):
        buffer.extend(data)
        return len(data)

    summary = encode([canonical_manifest(base_keys)],
                     [canonical_manifest(target_keys)], writer, limits=frame_limits)
    return bytes(buffer), summary


@dataclass(frozen=True)
class FrameSpec:
    index: int
    base_keys: tuple
    target_keys: tuple
    wire: bytes
    summary: dict


@dataclass(frozen=True)
class ReleasePlan:
    mode: str                      # 'single' | 'split'
    frames: tuple                  # tuple[FrameSpec, ...] in application order
    intermediate_keys: tuple | None
    intermediate_digest: bytes | None
    cardinality: int | None       # k = number of changes assigned to pass 1
    strategy: str | None
    cap: int


def _grid(lo, hi, points=33):
    if hi <= lo:
        return [lo]
    values = {lo, hi}
    for i in range(points):
        values.add(round(lo + (hi - lo) * i / (points - 1)))
    return sorted(k for k in values if lo <= k <= hi)


def _select_indices(count, pins, cardinality, strategy):
    """Deterministically choose ``cardinality`` change indices including pins."""
    pins = frozenset(pins)
    if cardinality < len(pins) or cardinality > count:
        raise ReleaseError('internal partition cardinality out of range')
    rest = [i for i in range(count) if i not in pins]
    if strategy == 'high':
        # Largest keys first; naturally carries the maximum-key mandatory pair
        # of the dense interleaved workload into pass one.
        rest.sort(key=lambda i: (-i, i))
    elif strategy == 'low':
        rest.sort(key=lambda i: (i,))
    elif strategy == 'spread':
        center = (count - 1) / 2.0
        rest.sort(key=lambda i: (abs(i - center), i))
    else:  # pragma: no cover - guarded by caller
        raise ReleaseError(f'unknown partition strategy {strategy!r}')
    chosen = set(pins)
    chosen.update(rest[:cardinality - len(pins)])
    return frozenset(chosen)


def _build_intermediate(old_keys, drop_keys, add_keys):
    """M = (old - pass1 drops) + pass1 adds, returned sorted and unique."""
    removed = set(drop_keys)
    merged = [key for key in old_keys if key not in removed]
    merged.extend(add_keys)
    merged.sort()
    return tuple(merged)


@dataclass(frozen=True)
class _Candidate:
    k: int
    strategy: str
    intermediate: tuple
    wire1: bytes
    wire2: bytes
    summary1: dict
    summary2: dict

    @property
    def length1(self):
        return len(self.wire1)

    @property
    def length2(self):
        return len(self.wire2)

    def score(self):
        return max(self.length1, self.length2), abs(self.length1 - self.length2), self.k


def _evaluate(old_keys, new_keys, drops, adds, pin_d, pin_a, k, strategy, limits, cap):
    sel_d = _select_indices(len(drops), pin_d, k, strategy)
    sel_a = _select_indices(len(adds), pin_a, k, strategy)
    drop_keys = [drops[i] for i in sorted(sel_d)]
    add_keys = [adds[i] for i in sorted(sel_a)]
    intermediate = _build_intermediate(old_keys, drop_keys, add_keys)
    try:
        wire1, summary1 = encode_to_bytes(old_keys, intermediate, limits, cap)
        wire2, summary2 = encode_to_bytes(intermediate, new_keys, limits, cap)
    except WireError as exc:
        if exc.category == 'budget':
            return None
        raise
    if len(wire1) > cap or len(wire2) > cap:  # defensive; budget encoder enforces
        return None
    return _Candidate(k, strategy, intermediate, wire1, wire2, summary1, summary2)


def _split_plan(old_keys, new_keys, drops, adds, first_drop, first_add, cap, limits):
    if len(old_keys) != len(new_keys):
        raise ReleaseError(
            'two-trip handoff requires old and new manifests with the same key count; '
            f'got {len(old_keys)} and {len(new_keys)} and the direct frame exceeds '
            f'{cap} bytes')
    if len(drops) != len(adds):
        raise ReleaseError(
            'two-trip handoff requires equal add/delete counts between the manifests')
    m = len(drops)
    pin_d = resolve_mandatory(first_drop, drops, 'first-drop')
    pin_a = resolve_mandatory(first_add, adds, 'first-add')
    # Pass one must contain at least one real change and all mandatory keys;
    # pass two must still contain at least one real change.
    lo = max(1, len(pin_d), len(pin_a))
    hi = m - 1
    if m == 0 or lo > hi:
        raise ReleaseError(
            f'cannot split the change set into two non-empty updates honoring the '
            f'mandatory keys within a {cap}-byte frame limit '
            f'(changes={m}, mandatory drops={len(pin_d)}, mandatory adds={len(pin_a)})')

    strategies = ('high', 'low', 'spread')
    best = None

    def consider(candidate):
        nonlocal best
        if candidate is None:
            return False
        if best is None or candidate.score() < best.score():
            best = candidate
        return True

    for strategy in strategies:
        for k in _grid(lo, hi):
            consider(_evaluate(old_keys, new_keys, drops, adds, pin_d, pin_a,
                               k, strategy, limits, cap))
        if best is not None and best.strategy == strategy:
            # Local refinement around the grid winner (group/LEB boundaries can
            # shift lengths by a few bytes); deterministic and bounded.
            for k in range(max(lo, best.k - 3), min(hi, best.k + 3) + 1):
                if k == best.k:
                    continue
                consider(_evaluate(old_keys, new_keys, drops, adds, pin_d, pin_a,
                                   k, strategy, limits, cap))
            break

    if best is None:
        # Exhaustive cardinality fallback for the primary deterministic rule.
        for k in range(lo, hi + 1):
            consider(_evaluate(old_keys, new_keys, drops, adds, pin_d, pin_a,
                               k, 'high', limits, cap))

    if best is None:
        mandatory = ''
        if first_drop or first_add:
            mandatory = (f' with mandatory first-pass keys '
                         f'drops={list(first_drop)} adds={list(first_add)}')
        raise ReleaseError(
            f'no one-or-two-frame partition fits the {cap}-byte per-frame limit '
            f'under the supported handoff conditions{mandatory}; tighten the '
            'limit or adjust the mandatory keys')

    intermediate_digest = hashlib.sha256(canonical_manifest(best.intermediate)).digest()
    frames = (
        FrameSpec(1, tuple(old_keys), best.intermediate, best.wire1, best.summary1),
        FrameSpec(2, best.intermediate, tuple(new_keys), best.wire2, best.summary2),
    )
    return ReleasePlan('split', frames, best.intermediate, intermediate_digest,
                       best.k, best.strategy, cap)


def plan_release(old_keys, new_keys, *, max_frame_bytes=DEFAULT_FRAME_CAP,
                 first_add=(), first_drop=(), limits=None):
    """Choose the delivery plan.

    A canonical direct frame is delivered alone whenever it fits the cap.
    Otherwise a deterministic two-frame old->intermediate->new chain is
    searched.  Raises :class:`ReleaseError` when no supported delivery exists.
    """
    limits = limits or Limits()
    cap = max_frame_bytes
    if type(cap) is not int or not 1 <= cap <= DEFAULT_FRAME_CAP:
        raise ReleaseError(
            f'--max-frame-bytes must be an integer in [1, {DEFAULT_FRAME_CAP}]')
    if len(old_keys) != len(set(old_keys)) or len(new_keys) != len(set(new_keys)):
        raise ReleaseError('manifests must contain strictly increasing unique keys')

    drops, adds = diff_sets(old_keys, new_keys)
    # Priority constraints must match the inputs even when the direct frame
    # already fits: every mandated key is a caller requirement, not a hint
    # used only while searching a two-frame split.
    resolve_mandatory(first_drop, drops, 'first-drop')
    resolve_mandatory(first_add, adds, 'first-add')

    direct_wire, direct_summary = encode_to_bytes(old_keys, new_keys, limits)
    if len(direct_wire) <= cap:
        return ReleasePlan(
            'single',
            (FrameSpec(1, tuple(old_keys), tuple(new_keys), direct_wire, direct_summary),),
            None, None, None, None, cap)

    return _split_plan(old_keys, new_keys, drops, adds,
                       tuple(first_drop), tuple(first_add), cap, limits)


def apply_bytes(base_keys, wire, limits):
    """Apply a complete frame with the stock ApplySession; return target bytes."""
    session = ApplySession([canonical_manifest(base_keys)], limits=limits)
    try:
        session.feed(wire)
        _, handle = session.finish()
        with handle:
            return handle.read()
    finally:
        session.close()


def _frame_record(spec, sha256_hex):
    summary = spec.summary
    return {
        'index': spec.index,
        'file': FRAME_FILE_TEMPLATE.format(index=spec.index),
        'bytes': len(spec.wire),
        'sha256': sha256_hex,
        'groups': summary['groups'],
        'instructions': summary['instructions'],
        'operations': summary['operations'],
        'base_count': summary['base_count'],
        'base_sha256': summary['base_sha256'],
        'target_count': summary['target_count'],
        'target_sha256': summary['target_sha256'],
    }


def run_release(*, base_path, target_path, directory,
                max_frame_bytes=DEFAULT_FRAME_CAP, first_add=(), first_drop=(),
                limits=None):
    """Validate inputs, plan and atomically publish the delivery directory.

    The requested directory is created only by an atomic rename of a fully
    built hidden staging directory, so a handled failure (or a kill before
    publication) never leaves a half-built directory at ``directory``.  An
    existing target path is refused.  Returns the JSON-serializable report.
    """
    limits = limits or Limits()
    old_keys, old_digest = load_manifest(base_path, 'base', limits)
    new_keys, new_digest = load_manifest(target_path, 'target', limits)
    plan = plan_release(old_keys, new_keys, max_frame_bytes=max_frame_bytes,
                        first_add=first_add, first_drop=first_drop, limits=limits)

    destination = Path(os.fspath(directory))
    try:
        destination.lstat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise WireError('io', 'release-dir') from exc
    else:
        raise ReleaseError(f'delivery directory already exists, refusing overwrite: {destination}')

    parent = destination.parent
    if str(parent) == '':
        parent = Path('.')
    try:
        parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix='.' + destination.name + '.',
                                        suffix='.staging', dir=parent))
    except OSError as exc:
        raise WireError('io', 'release-dir') from exc

    try:
        os.chmod(staging, 0o755)
        records = []
        for spec in plan.frames:
            # The frame must independently apply against the manifests it is
            # actually connected to and reproduce its declared target bytes.
            expected = canonical_manifest(spec.target_keys)
            received = apply_bytes(spec.base_keys, spec.wire, limits)
            if received != expected:
                raise ReleaseError(f'frame {spec.index} readback mismatch')
            frame_path = staging / FRAME_FILE_TEMPLATE.format(index=spec.index)
            fd = os.open(frame_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            try:
                with os.fdopen(fd, 'wb') as handle:
                    handle.write(spec.wire)
                    handle.flush()
                    os.fsync(handle.fileno())
            except BaseException:
                if os.path.exists(frame_path):
                    frame_path.unlink()
                raise
            os.chmod(frame_path, 0o644)
            records.append(_frame_record(spec, hashlib.sha256(spec.wire).hexdigest()))

        metadata = {
            'format': 'ssd1-release-v1',
            'directory': str(destination),
            'mode': plan.mode,
            'frame_count': len(plan.frames),
            'max_frame_bytes': plan.cap,
            'old_manifest': {'count': len(old_keys), 'sha256': old_digest.hex()},
            'new_manifest': {'count': len(new_keys), 'sha256': new_digest.hex()},
            'intermediate_manifest': (
                None if plan.intermediate_keys is None else {
                    'count': len(plan.intermediate_keys),
                    'sha256': plan.intermediate_digest.hex(),
                }),
            'partition': None if plan.mode == 'single' else {
                'pass_one_changes': plan.cardinality,
                'strategy': plan.strategy,
            },
            'mandatory_first_add': list(first_add),
            'mandatory_first_drop': list(first_drop),
            'frames': records,
        }
        metadata_path = staging / RELEASE_METADATA
        tmp_metadata = staging / (RELEASE_METADATA + '.tmp')
        fd = os.open(tmp_metadata, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                handle.write(json.dumps(metadata, ensure_ascii=False, sort_keys=True,
                                        allow_nan=False, indent=2))
                handle.write('\n')
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_metadata, metadata_path)
        except BaseException:
            tmp_metadata.unlink(missing_ok=True)
            raise

        directory_fd = os.open(staging, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

        os.rename(staging, destination)
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        except OSError:
            # The rename itself succeeded; a parent sync failure is reported by
            # the caller's environment semantics and does not invalidate bytes.
            pass
        finally:
            os.close(parent_fd)
        return metadata
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
