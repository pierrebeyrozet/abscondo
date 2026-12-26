"""Pack a directory into a carrier file and read it back out.

    python app.py pack   [--carrier PATH] [--source DIR] [--extensions .py,.ipynb]
    python app.py unpack [--carrier PATH] [--project NAME] [--out assets]

The passphrase is read from ABSCONDO_PASSPHRASE (or a local .env file).
See README.md for details.
"""
import argparse
import configparser
import sys
from pathlib import Path

from .encrypter import AuthenticationError
from .filehandler import FileHandler


def load_config(path):
    cfg = configparser.RawConfigParser()
    if not cfg.read(path):
        raise SystemExit(f'could not read config: {path}')
    return cfg


def resolve_loaded(path):
    """Return the ``loaded/<name>`` copy next to *path* if it exists, else *path*.

    pack writes its output to ``<carrier dir>/loaded/<name>``; unpack therefore
    defaults to that loaded copy without the config having to name it twice.
    """
    p = Path(path).resolve()
    candidate = p.parent / 'loaded' / p.name
    return candidate if candidate.exists() else p


def cmd_pack(args, cfg):
    carrier = args.carrier or cfg.get('DEFAULT', 'CARRIER_FILE_PATH')
    source = args.source or cfg.get('DEFAULT', 'DIRECTORY_TO_LOAD')
    extensions = args.extensions or cfg.get('DEFAULT', 'EXTENSIONS')

    fh = FileHandler(carrier, source, extensions)
    payload = fh.build_payload()
    fh.create_carrier_copy()
    fh.add_payload(fh.encrypter.encrypt(payload))
    print(f'packed {len(payload)} bytes from {source}')
    print(f'carrier with payload: {fh.copy_of_file}')


def cmd_unpack(args, cfg):
    base = args.carrier or cfg.get('DEFAULT', 'CARRIER_FILE_PATH')
    project = args.project or cfg.get('DEFAULT', 'PROJECT_NAME')

    carrier = resolve_loaded(base)
    fh = FileHandler(str(carrier))
    payload = fh.encrypter.decrypt(fh.read_payload())
    fh.reconstruct_payload(payload, project, base_dir=args.out)
    print(f'reconstructed into {Path(args.out) / project}')


def build_parser():
    parser = argparse.ArgumentParser(
        prog='app.py', description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest='command', required=True)

    pack = sub.add_parser('pack', help='pack a directory into a carrier file')
    pack.add_argument('--config', default='config.ini')
    pack.add_argument('--carrier', help='carrier file (default: CARRIER_FILE_PATH)')
    pack.add_argument('--source', help='directory to pack (default: DIRECTORY_TO_LOAD)')
    pack.add_argument('--extensions', help='comma-separated extensions (default: EXTENSIONS)')
    pack.set_defaults(func=cmd_pack)

    unpack = sub.add_parser('unpack', help='read a payload back out of a carrier')
    unpack.add_argument('--config', default='config.ini')
    unpack.add_argument('--carrier',
                        help='carrier file; its loaded/ copy is used if present '
                             '(default: CARRIER_FILE_PATH)')
    unpack.add_argument('--project', help='output folder name (default: PROJECT_NAME)')
    unpack.add_argument('--out', default='assets', help='base output dir (default: assets)')
    unpack.set_defaults(func=cmd_unpack)

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg = load_config(args.config)
    try:
        args.func(args, cfg)
    except (AuthenticationError, ValueError, RuntimeError, OSError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
