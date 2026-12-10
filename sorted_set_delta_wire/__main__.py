import argparse
import json
import sys

from . import WireError
from .files import run_file, run_fold


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='mode', required=True)
    for mode in ('encode', 'apply', 'verify'):
        command = commands.add_parser(mode)
        command.add_argument('--base', required=True)
        command.add_argument('input')
        if mode != 'verify':
            command.add_argument('--output', required=True)
    fold = commands.add_parser('fold')
    fold.add_argument('--base', required=True)
    fold.add_argument('--delta1', required=True)
    fold.add_argument('--delta2', required=True)
    fold.add_argument('--output', required=True)
    fold.add_argument('--staging-bytes', type=int, default=None)
    args = parser.parse_args()
    try:
        if args.mode == 'fold':
            result = run_fold(args.base, args.delta1, args.delta2, args.output,
                              staging_bytes=args.staging_bytes)
        else:
            result = run_file(args.mode, args.base, args.input,
                              getattr(args, 'output', None))
    except WireError as exc:
        print(exc, file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f'invalid-argument {exc}', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
