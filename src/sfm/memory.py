"""Scoped Linux memory for passwords and keys."""
import ctypes
from contextlib import contextmanager
import mmap
import os
import resource
import termios

from sfm.errors import VaultError

libc = ctypes.CDLL(None, use_errno=True)
libc.mlock.argtypes = (ctypes.c_void_p, ctypes.c_size_t)


def protect_process():
    if os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        raise VaultError()
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # PR_SET_DUMPABLE also restricts unprivileged tracing of this process.
    if libc.prctl(4, 0, 0, 0, 0) != 0:
        raise VaultError()


def wipe(buffer):
    if len(buffer):
        ctypes.memset(ctypes.addressof(ctypes.c_char.from_buffer(buffer)), 0, len(buffer))


@contextmanager
def locked(size):
    with mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as page:
        addr = ctypes.addressof(ctypes.c_char.from_buffer(page))
        if libc.mlock(addr, size) != 0:
            raise VaultError()
        page.madvise(mmap.MADV_DONTDUMP)
        with memoryview(page) as view:
            try:
                yield view
            finally:
                wipe(view)  # Closing the mapping releases the lock after the wipe.


@contextmanager
def password_input(label):
    """Read one bounded terminal line directly into a locked page."""
    with locked(4096) as buf, open('/dev/tty', 'r+b', buffering=0) as tty:
        fd = tty.fileno()
        original = termios.tcgetattr(fd)
        hidden = original.copy()
        hidden[3] = (hidden[3] | termios.ICANON) & ~(termios.ECHO | termios.ECHONL)
        termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
        try:
            tty.write(label.encode('ascii'))
            size = os.readv(fd, [buf])
        finally:
            termios.tcsetattr(fd, termios.TCSAFLUSH, original)
            tty.write(b'\n')
        if not 1 < size < len(buf) or buf[size - 1] != 10:
            raise VaultError()
        with buf[:size - 1] as secret:
            yield secret


def randomize(buffer):
    # Fill existing key storage directly, without a Python bytes copy.
    with open('/dev/urandom', 'rb', buffering=0) as rng:
        if rng.readinto(buffer) != len(buffer):
            raise VaultError()
