"""CLI operations, terminal-only passwords and fixed public error messages."""
import argparse
from contextlib import contextmanager
import hmac
import sys
import termios

from sfm import __version__, audit, memory, storage
from sfm.crypto import AUTH_ERROR
from sfm.errors import AuthenticationError, CompletionError, VaultError
from sfm.paths import filename, path_arg
from sfm.records import timestamp
from sfm.vault import initialize, unlock

EXIT_OK, EXIT_ERROR, EXIT_USAGE = 0, 1, 2


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message):
        # argparse messages can contain untrusted values and terminal controls.
        self.exit(EXIT_USAGE, 'sfm: invalid arguments. Use sfm --help.\n')


def build_parser() -> argparse.ArgumentParser:
    p = Parser(prog="sfm", description="Secure File Manager (encrypted vault)")
    p.add_argument("--version", action="version", version=f"sfm {__version__}")
    p.add_argument("--vault", default="~/.sfm-vault", help="vault directory")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create a new vault")
    a = sub.add_parser("add", help="encrypt and import a file")
    a.add_argument("src")
    a.add_argument("--as", dest="name", help="logical name inside the vault")
    g = sub.add_parser("get", help="decrypt and export a file")
    g.add_argument("name")
    g.add_argument("dest")
    g.add_argument("--force", action="store_true", help="replace an existing destination")
    ls = sub.add_parser("ls", help="list files")
    ls.add_argument("prefix", nargs="?", default="")
    sub.add_parser("info", help="show file details").add_argument("name")
    m = sub.add_parser("mv", help="rename a file in the vault")
    m.add_argument("old")
    m.add_argument("new")
    sub.add_parser("rm", help="remove a file and rotate the vault key").add_argument("name")
    sub.add_parser("verify", help="check vault integrity")
    sub.add_parser("passwd", help="change the password")
    sub.add_parser("rekey", help="rotate the master key")
    return p


@contextmanager
def new_password():
    with memory.password_input('New master password (12-1024 characters): ') as first:
        chars = sum((b & 0xc0) != 0x80 for b in first)
        if not 12 <= chars <= 1024:
            raise VaultError()
        with memory.password_input('Confirm master password: ') as second:
            if not hmac.compare_digest(first, second):
                raise VaultError()
        yield first


def validate_args(args):
    for field in ('vault', 'src', 'dest'):
        if hasattr(args, field):
            path = path_arg(getattr(args, field))
            if path.is_relative_to(audit.location()):
                raise VaultError()
            setattr(args, field, path)
    for field in ('name', 'old', 'new', 'prefix'):
        value = getattr(args, field, None)
        if value is not None:
            filename(value, empty=(field == 'prefix'))


def operate(args, vault):
    command = args.command
    if command == 'add':
        vault.add(args.src, args.name)
    elif command == 'get':
        storage.export_file(args.dest, vault.require(args.name)['data'], vault.fd, args.force)
    elif command == 'ls':
        return [name for name in sorted(vault.entries) if name.startswith(args.prefix)]
    elif command == 'info':
        entry = vault.require(args.name)
        return [f'{key}: {entry[key]}' for key in ('size', 'created', 'modified')]
    elif command == 'mv':
        entry = vault.require(args.old)
        if args.new in vault.entries:
            raise VaultError()
        vault.entries[args.new] = vault.entries.pop(args.old)
        entry['modified'] = timestamp()
        vault.save()
    elif command == 'rm':
        vault.remove(args.name)
    elif command == 'passwd':
        with new_password() as replacement:
            vault.password = replacement
            vault.save()
    elif command == 'rekey':
        vault.rekey()
    elif command == 'verify':
        return ['Vault authenticated; all files verified.']
    return ['Done.']


def dispatch(args, log):
    validate_args(args)
    if args.command == 'init':
        with new_password() as password:
            initialize(args.vault, password)
        return ['Vault created.']
    with memory.password_input('Master password: ') as password:
        with unlock(args.vault, password) as vault:
            audit.record(log, args.command, 'authenticated')
            return operate(args, vault)


def main(argv=None):
    try:
        try:
            args = build_parser().parse_args(argv)
        except SystemExit as exit_status:
            if exit_status.code == EXIT_USAGE:
                with audit.journal() as log:
                    audit.record(log, 'usage', 'invalid')
            raise
        with audit.journal() as log:
            audit.record(log, args.command, 'started')
            try:
                memory.protect_process()
                lines = dispatch(args, log)
            except AuthenticationError:
                audit.record(log, args.command, 'auth_failed')
                print('sfm: ' + AUTH_ERROR, file=sys.stderr)
                return EXIT_ERROR
            except CompletionError:
                audit.record(log, args.command, 'incomplete')
                raise
            except (VaultError, OSError, KeyboardInterrupt, ValueError, termios.error):
                audit.record(log, args.command, 'denied')
                raise
            try:
                audit.record(log, args.command, 'completed')
            except OSError:
                raise CompletionError() from None
        for line in lines:
            print(line)
        return EXIT_OK
    except CompletionError:
        print('sfm: completion unconfirmed. Check the result before retrying.', file=sys.stderr)
    except (VaultError, OSError, KeyboardInterrupt, ValueError, termios.error):
        print('sfm: operation could not be completed.', file=sys.stderr)
    return EXIT_ERROR
