"""File access, serialization of writers and durable publication on Linux."""
from contextlib import contextmanager, ExitStack
import errno
import fcntl
import os
import uuid

from sfm.errors import CompletionError, VaultError
from sfm.memory import wipe
from sfm.paths import DIR, checked_file, directory, owned_dir, path_arg

MAX_FILE = 8 * 1024 * 1024
MAX_VAULT = 32 * 1024 * 1024
VAULT_FILE = 'vault.json'


def open_regular(parent, name, flags, *, private=False):
    # O_PATH inspects special files without opening a device or waiting on a FIFO.
    handle = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    try:
        checked_file(os.fstat(handle), private=private)
        return os.open(f'/proc/self/fd/{handle}', flags | os.O_NONBLOCK)
    finally:
        os.close(handle)


def read_at(parent, name, limit, *, private=False):
    fd = open_regular(parent, name, os.O_RDONLY, private=private)
    with os.fdopen(fd, 'rb', buffering=0) as stream:
        info = os.fstat(fd)
        checked_file(info, private=private)
        if info.st_size > limit:
            raise VaultError()
        data = bytearray(info.st_size)
        try:
            if stream.readinto(data) != len(data) or stream.read(1):
                raise VaultError()
            return data
        except BaseException:
            wipe(data)
            raise


def read_regular(path, limit, *, outside=None):
    path = path_arg(path)
    with directory(path.parent, outside=outside) as parent:
        return read_at(parent, path.name, limit)


@contextmanager
def locked_vault(path, create=False):
    path = path_arg(path)
    with directory(path.parent) as parent:
        if create:
            owned_dir(parent)
            os.mkdir(path.name, mode=0o700, dir_fd=parent)
        fd = os.open(path.name, DIR, dir_fd=parent)
        try:
            owned_dir(fd, private=True)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield fd
            except BaseException:
                if create:
                    try:
                        os.rmdir(path.name, dir_fd=parent)
                    except OSError as exc:
                        if exc.errno != errno.ENOTEMPTY:
                            raise
                raise
        finally:
            os.close(fd)


def load(fd):
    return read_at(fd, VAULT_FILE, MAX_VAULT, private=True)


def atomic_write(fd, name, data, *, overwrite=True):
    owned_dir(fd)
    temporary = '.sfm-' + uuid.uuid4().hex
    out = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                  0o600, dir_fd=fd)
    published = False
    try:
        with os.fdopen(out, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
        else:
            os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        published = True
        if not overwrite:
            os.unlink(temporary, dir_fd=fd)
        os.fsync(fd)
    except OSError:
        if published:
            raise CompletionError() from None
        raise
    finally:
        if not published:
            try:
                os.unlink(temporary, dir_fd=fd)
            except FileNotFoundError:
                pass


def replace_vault(fd, data, *, creating=False):
    with ExitStack() as stack:
        if not creating:
            old = open_regular(fd, VAULT_FILE, os.O_RDWR, private=True)
            stack.callback(os.close, old)
            info = os.fstat(old)
            checked_file(info, private=True)
            if info.st_size > MAX_VAULT:
                raise VaultError()
        atomic_write(fd, VAULT_FILE, data, overwrite=not creating)
        if not creating:
            # Retire only the unlinked inode, after the new vault is durable.
            try:
                if os.fstat(old).st_nlink != 0:
                    raise CompletionError()
                remaining = info.st_size
                zeros = bytes(65536)
                while remaining:
                    wrote = os.write(old, zeros[:min(len(zeros), remaining)])
                    if wrote == 0:
                        raise CompletionError()
                    remaining -= wrote
                os.fsync(old)
            except OSError:
                raise CompletionError() from None


def export_file(destination, data, vault_fd, force=False):
    path = path_arg(destination)
    if path.name in {VAULT_FILE, 'events.jsonl'} or path.name.startswith('.sfm-'):
        raise VaultError()
    with directory(path.parent, outside=vault_fd) as parent:
        owned_dir(parent)
        if force:
            try:
                info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                checked_file(info)
        atomic_write(parent, path.name, data, overwrite=force)
