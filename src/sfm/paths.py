"""Validate user paths and traverse directories by descriptor."""
from contextlib import contextmanager
import os
from pathlib import Path
import stat

from sfm.errors import VaultError

DIR = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW


def filename(value, *, empty=False):
    if (not isinstance(value, str) or (not value and not empty) or len(value) > 255
            or value in {'.', '..'} or '/' in value or '\\' in value
            or (value and not value.isprintable())):
        raise VaultError()
    return value


def path_arg(value):
    raw = os.fspath(value)
    if (not raw or not raw.isprintable() or '\\' in raw or raw.startswith('//')
            or len(os.fsencode(raw)) > 4095 or raw.endswith(('/', '/.'))
            or raw in {'.', '~'} or '..' in raw.split('/')):
        raise VaultError()
    if raw.startswith('~') and not raw.startswith('~/'):
        raise VaultError()
    p = Path(raw).expanduser().absolute()
    for part in p.parts[1:]:
        if len(os.fsencode(part)) > 255:
            raise VaultError()
    return p


def owned_dir(fd, *, private=False):
    s = os.fstat(fd)
    if (not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid()
            or s.st_mode & (0o077 if private else 0o022)):
        raise VaultError()


def trusted_ancestor(fd):
    s = os.fstat(fd)
    # Sticky shared ancestors such as /tmp protect other users' directory entries.
    if s.st_uid not in {0, os.geteuid()} or (s.st_mode & 0o022 and not s.st_mode & stat.S_ISVTX):
        raise VaultError()


@contextmanager
def directory(path, *, outside=None):
    fd = os.open('/', DIR)
    try:
        for part in path.parts[1:]:
            trusted_ancestor(fd)
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            if outside is not None and os.path.samestat(os.fstat(fd), os.fstat(outside)):
                raise VaultError()
        trusted_ancestor(fd)
        yield fd
    finally:
        os.close(fd)


def checked_file(info, *, private=False):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & (0o077 if private else 0o022)):
        raise VaultError()
