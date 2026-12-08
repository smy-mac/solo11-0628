import argparse
import json
import sys

from . import WireError
from .files import run_file


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='mode', required=True)
    for mode in ('encode', 'apply', 'verify'):
        command = commands.add_parser(mode)
        command.add_argument('--base', required=True)
        command.add_argument('input')
        if mode != 'verify':
            command.add_argument('--output', required=True)
    args = parser.parse_args()
    try:
        result = run_file(args.mode, args.base, args.input, getattr(args, 'output', None))
    except WireError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
