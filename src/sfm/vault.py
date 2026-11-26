"""One authenticated vault session under the owner's directory lock."""
from contextlib import contextmanager
from pathlib import Path

from sfm import crypto, records, storage
from sfm.errors import VaultError
from sfm.memory import locked, randomize, wipe
from sfm.paths import filename as validate_name


class Vault:
    def __init__(self, fd, password, master, entries):
        self.fd, self.password, self.master, self.entries = fd, password, master, entries

    def save(self):
        storage.replace_vault(self.fd, crypto.encrypt(self.password, self.master, self.entries))

    def add(self, source, name=None):
        name = validate_name(Path(source).name if name is None else name)
        if name in self.entries or len(self.entries) >= records.MAX_ENTRIES:
            raise VaultError()
        now = records.timestamp()
        data = storage.read_regular(source, storage.MAX_FILE, outside=self.fd)
        self.entries[name] = dict(data=data, size=len(data), created=now, modified=now)
        self.save()

    def require(self, name):
        if validate_name(name) not in self.entries:
            raise VaultError()
        return self.entries[name]

    def remove(self, name):
        row = self.require(name)
        wipe(row['data'])
        del self.entries[name]
        self.rekey()

    def rekey(self):
        randomize(self.master)
        self.save()


def initialize(path, password):
    with locked(32) as master:
        randomize(master)
        encrypted = crypto.encrypt(password, master, {})
        with storage.locked_vault(path, create=True) as fd:
            storage.replace_vault(fd, encrypted, creating=True)


@contextmanager
def unlock(path, password):
    with storage.locked_vault(path) as fd, locked(32) as master:
        entries = crypto.decrypt(password, storage.load(fd), master)
        vault = Vault(fd, password, master, entries)
        try:
            yield vault
        finally:
            records.release(entries)
            vault.password = None
