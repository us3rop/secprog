"""Exercise the installed CLI with the kernel's real terminal echo settings."""
import errno
import os
import pty
import select
import signal
import sys
import time


def run_terminal(root, args, answers, expected=0):
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.environ['HOME'] = str(root)
            os.chdir(root)
            os.execv(sys.executable, [sys.executable, '-m', 'sfm', '--vault', 'v', *args])
        finally:
            os._exit(127)

    output = bytearray()
    end = time.monotonic() + 30
    cursor = 0
    pending = list(answers)
    try:
        while True:
            left = end - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise TimeoutError('terminal prompt timed out')
            try:
                block = os.read(fd, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:  # Linux PTY reports EIO when its slave closes.
                    break
                raise
            if not block:
                break
            output.extend(block)
            if pending:
                prompt, response = pending[0]
                at = output.find(prompt, cursor)
                if at >= 0:
                    cursor = at + len(prompt)
                    pending.pop(0)
                    os.write(fd, response + b'\n')
    except BaseException:
        os.kill(pid, signal.SIGKILL)
        raise
    finally:
        os.close(fd)
        _, status = os.waitpid(pid, 0)

    assert os.waitstatus_to_exitcode(status) == expected and not pending
    for _, response in answers:
        assert response not in output
    return output


def test_hidden_terminal_round_trip(tmp_path):
    secret = 'sample terminal passphrase'.encode()
    prompt = b'Master password: '
    run_terminal(tmp_path, ['init'], [(b'characters): ', secret), (b'Confirm master password: ', secret)])
    raw = bytes(range(256))
    (tmp_path / 'src').write_bytes(raw)
    run_terminal(tmp_path, ['add', 'src'], [(prompt, secret)])
    run_terminal(tmp_path, ['get', 'src', 'denied'], [(prompt, b'wrong-echo-canary')], expected=1)
    assert not (tmp_path / 'denied').exists()
    run_terminal(tmp_path, ['get', 'src', 'restored'], [(prompt, secret)])
    assert (tmp_path / 'restored').read_bytes() == raw
