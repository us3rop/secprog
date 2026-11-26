"""Private JSON Lines audit. All variable text comes from fixed enums."""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path

from sfm.errors import VaultError
from sfm.storage import open_regular
from sfm.paths import DIR, checked_file, directory, owned_dir

COMMANDS = frozenset('init add get ls info mv rm verify passwd rekey usage'.split())
EVENTS = frozenset('started authenticated completed denied auth_failed invalid incomplete'.split())


def location():
    return Path.home() / '.sfm-audit'


@contextmanager
def journal():
    path = location()
    with directory(path.parent) as parent:
        owned_dir(parent)
        try:
            os.mkdir(path.name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        folder = os.open(path.name, DIR, dir_fd=parent)
        try:
            owned_dir(folder, private=True)
            flags = os.O_WRONLY | os.O_APPEND
            try:
                fd = os.open('events.jsonl', flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder)
            except FileExistsError:
                fd = open_regular(folder, 'events.jsonl', flags, private=True)
            try:
                checked_file(os.fstat(fd), private=True)
                yield fd
            finally:
                os.close(fd)
        finally:
            os.close(folder)


def record(fd, command, event):
    if command not in COMMANDS or event not in EVENTS:
        raise VaultError()
    row = {'time': datetime.now(timezone.utc).isoformat(timespec='seconds'),
           'uid': os.geteuid(), 'command': command, 'event': event}
    data = (json.dumps(row, separators=(',', ':')) + '\n').encode('ascii')
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        if os.write(fd, data) != len(data):
            raise OSError()
        os.fsync(fd)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
