import argparse
import json
import sys

from . import Limits, WireError
from .files import run_file
from .release import DEFAULT_FRAME_CAP, MAX_UINT64, ReleaseError, run_release


def uint64_argument(value):
    try:
        number = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f'expected a decimal uint64 key, got {value!r}') from exc
    if not 0 <= number <= MAX_UINT64:
        raise argparse.ArgumentTypeError(f'key out of uint64 range: {value}')
    return number


def frame_cap_argument(value):
    try:
        number = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f'expected an integer byte limit, got {value!r}') from exc
    if not 1 <= number <= DEFAULT_FRAME_CAP:
        raise argparse.ArgumentTypeError(
            f'--max-frame-bytes must be in [1, {DEFAULT_FRAME_CAP}], got {value}')
    return number


def build_parser():
    parser = argparse.ArgumentParser(
        prog='python -m sorted_set_delta_wire',
        description='SSD1 v1 sorted-set delta codec and two-trip release station')
    commands = parser.add_subparsers(dest='mode', required=True)
    for mode in ('encode', 'apply', 'verify'):
        command = commands.add_parser(mode)
        command.add_argument('--base', required=True)
        command.add_argument('input')
        if mode != 'verify':
            command.add_argument('--output', required=True)

    release = commands.add_parser(
        'release',
        help='publish one canonical frame, or two numbered frames via an equal-count '
             'intermediate manifest, into a new delivery directory')
    release.add_argument('--base', '--old', dest='base', required=True,
                         help='stable old (current effective) canonical manifest')
    release.add_argument('--target', '--new', dest='target', required=True,
                         help='stable new canonical manifest')
    release.add_argument('--dir', '--output-dir', dest='directory', required=True,
                         help='brand-new delivery directory to create and fill atomically')
    release.add_argument('--max-frame-bytes', type=frame_cap_argument,
                         default=DEFAULT_FRAME_CAP,
                         help=f'maximum complete logical frame length in bytes '
                              f'(default {DEFAULT_FRAME_CAP}); may only tighten')
    release.add_argument('--first-add', action='append', default=[], type=uint64_argument,
                         metavar='KEY',
                         help='new-only key that must be applied by frame 1; repeatable')
    release.add_argument('--first-drop', action='append', default=[], type=uint64_argument,
                         metavar='KEY',
                         help='old-only key that must be deleted by frame 1; repeatable')
    release.add_argument('--block', type=int, default=Limits().block,
                         help='working block size for manifest reads (default 65536)')
    release.add_argument('--seconds', type=float, default=Limits().seconds,
                         help='monotonic deadline seconds per codec operation (default 60)')
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.mode == 'release':
            try:
                limits = Limits(block=args.block, seconds=args.seconds)
            except ValueError as exc:
                print(f'invalid limits: {exc}', file=sys.stderr)
                return 2
            result = run_release(
                base_path=args.base, target_path=args.target, directory=args.directory,
                max_frame_bytes=args.max_frame_bytes, first_add=args.first_add,
                first_drop=args.first_drop, limits=limits)
        else:
            result = run_file(args.mode, args.base, args.input, getattr(args, 'output', None))
    except (WireError, ReleaseError) as exc:
        print(exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print(f'io release: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
