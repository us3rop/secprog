import base64
import json
import os
from pathlib import Path
import stat

import pytest
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF, scrypt

from sfm import audit, crypto, memory, paths, records, storage
from sfm.cli import main
from sfm.errors import AuthenticationError, CompletionError, VaultError
from sfm.vault import initialize, unlock

PW = b'week twelve example phrase'
TIME = '2026-11-26T00:00:00+00:00'


def test_delete_wipes_retired_inode_and_preserves_survivor(tmp_path):
    path = tmp_path / 'vault'
    initialize(path, PW)
    with unlock(path, PW) as v:
        for name, contents in [('removed', b'sample zero'), ('kept', b'\0\xff')]:
            (tmp_path / name).write_bytes(contents)
            v.add(tmp_path / name)
        with (path / 'vault.json').open('rb', buffering=0) as old:
            size = os.fstat(old.fileno()).st_size
            before = bytes(v.master)
            removed = v.require('removed')['data']
            v.remove('removed')
            assert bytes(v.master) != before
            assert removed == bytes(len(b'sample zero'))
            assert os.fstat(old.fileno()).st_nlink == 0
            assert old.read() == bytes(size)
    with unlock(path, PW) as v:
        assert list(v.entries) == ['kept']
        assert v.require('kept')['data'] == b'\0\xff'


def test_remove_failed_publication_preserves_original(tmp_path, monkeypatch):
    path = tmp_path / 'vault'
    source = tmp_path / 'record'
    source.write_text('survive interrupted save')
    initialize(path, PW)
    with unlock(path, PW) as v:
        v.add(source)
    original = (path / 'vault.json').read_bytes()

    def fail(*args, **kw):
        raise OSError()

    monkeypatch.setattr(storage.os, 'replace', fail)
    with pytest.raises(OSError), unlock(path, PW) as v:
        v.remove('record')
    assert (path / 'vault.json').read_bytes() == original
    with unlock(path, PW) as v:
        assert v.require('record')['data'] == source.read_bytes()


def test_cleanup_failure_reports_publication(tmp_path, monkeypatch):
    path = tmp_path / 'vault'
    initialize(path, PW)
    source = tmp_path / 'a'
    source.write_bytes(b'abc')
    with unlock(path, PW) as v:
        v.add(source)
        def fail(*args):
            raise OSError()
        monkeypatch.setattr(storage.os, 'write', fail)
        with pytest.raises(CompletionError):
            v.remove('a')
    with unlock(path, PW) as v:
        assert v.entries == {}


def test_legacy_vault_migrates_on_first_write(tmp_path):
    # Independent fixture using the exact key schedule and JSON fields from v1.
    def b64(x):
        return base64.b64encode(x).decode('ascii')

    salt, master = bytes(range(16)), bytes(range(32))
    header = dict(version=1, kdf='scrypt', N=131072, r=8, p=1, salt=b64(salt))
    aad = json.dumps(header, sort_keys=True, separators=(',', ':')).encode()

    def seal(key, nonce, data):
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        encrypted, tag = cipher.encrypt_and_digest(data)
        return dict(data=b64(encrypted), tag=b64(tag), nonce=b64(nonce))

    contents = bytes(range(256))
    entry = dict(data=b64(contents), size=len(contents), created=TIME, modified=TIME)
    wrapped = seal(scrypt(PW, salt, 32, 2**17, 8, 1), bytes(range(12)), master)
    key = HKDF(master, 32, salt, SHA256, context=b'sfm-payload-v1')
    payload = seal(key, bytes(range(12, 24)), json.dumps({'old': entry}).encode())
    path = tmp_path / 'legacy'
    path.mkdir(mode=0o700)
    file = path / 'vault.json'
    file.write_text(json.dumps(dict(header=header, wrapped_key=wrapped, payload=payload)))
    file.chmod(0o600)
    original = file.read_bytes()
    with unlock(path, PW) as v:
        assert v.require('old')['data'] == contents
    assert file.read_bytes() == original
    with unlock(path, PW) as v:
        v.rekey()
    assert json.loads(file.read_bytes())['header']['version'] == 2
    with unlock(path, PW) as v:
        assert v.require('old')['data'] == contents


def test_secret_lifetimes_on_exception(tmp_path):
    path = tmp_path / 'vault'
    initialize(path, PW)
    with pytest.raises(RuntimeError), unlock(path, PW) as v:
        (tmp_path / 'demo').write_bytes(b'plain')
        v.add(tmp_path / 'demo')
        data = v.entries['demo']['data']
        master = v.master
        raise RuntimeError()
    assert data == bytes(5)
    assert not v.entries and v.password is None
    with pytest.raises(ValueError):
        bytes(master)  # Released mapping cannot be used after session exit.


def test_mlock_failure_aborts_before_read(monkeypatch):
    monkeypatch.setattr(memory.libc, 'mlock', lambda *args: -1)
    with pytest.raises(VaultError), memory.locked(32):
        pytest.fail('page lock was required')


def test_locked_page_wiped_before_release(monkeypatch):
    seen = []
    wipe = memory.wipe

    def observe(buf):
        wipe(buf)
        seen.append(bytes(buf))

    monkeypatch.setattr(memory, 'wipe', observe)
    with pytest.raises(RuntimeError), memory.locked(32) as page:
        page[:] = b'K' * 32
        raise RuntimeError()
    assert seen == [bytes(32)]


def test_auth_failure_wipes_kernel_output_buffer():
    blob = json.loads(crypto.encrypt(PW, bytes(32), {}))
    blob['payload']['tag'] = crypto.encode(b'!' * 16)
    with memory.locked(32) as result:
        result[:] = b'X' * 32
        with pytest.raises(AuthenticationError):
            crypto.decrypt(PW, crypto.pack(blob), result)
        assert bytes(result) == bytes(32)


@pytest.mark.parametrize('raw', ['', '../a', 'a/../b', '/a/../b', 'a/./', '~other/a',
                                 'a\x00b', 'a\nb', '\x1b[0m', 'a\\b', '//server/share', 'z'*256])
def test_path_validation(raw):
    with pytest.raises(VaultError):
        paths.path_arg(raw)


def test_symlinked_ancestors_and_shared_output_directory(tmp_path):
    real = tmp_path / 'real'
    real.mkdir()
    (real / 'in').write_bytes(b'data')
    alias = tmp_path / 'alias'
    alias.symlink_to(real, target_is_directory=True)
    with pytest.raises(OSError):
        storage.read_regular(alias / 'in', 10)
    with pytest.raises(OSError):
        initialize(alias / 'vault', PW)
    path = tmp_path / 'vault'
    initialize(path, PW)
    with unlock(path, PW) as v:
        with pytest.raises(OSError):
            storage.export_file(alias / 'out', b'data', v.fd)
        real.chmod(0o777)
        with pytest.raises(VaultError):
            storage.export_file(real / 'out', b'data', v.fd)
    assert not (real / 'out').exists()


def test_os_file_ownership_for_all_targets(tmp_path, monkeypatch):
    path = tmp_path / 'vault'
    initialize(path, PW)
    source = tmp_path / 'source'
    source.write_text('owned elsewhere')
    # Simulate kernel owner values on just the selected inode; retain real I/O.
    real_fstat, real_stat = os.fstat, os.stat

    def foreign(s):
        fields = list(s)
        fields[4] = os.geteuid() + 1
        return os.stat_result(fields)

    def pretend_foreign(target):
        identity = real_stat(target)
        def change(s):
            return foreign(s) if os.path.samestat(s, identity) else s
        monkeypatch.setattr(os, 'fstat', lambda fd: change(real_fstat(fd)))
        monkeypatch.setattr(os, 'stat', lambda *a, **kw: change(real_stat(*a, **kw)))

    pretend_foreign(source)
    with unlock(path, PW) as v:
        with pytest.raises(VaultError):
            v.add(source)
        with pytest.raises(VaultError):
            storage.export_file(source, b'replaced', v.fd, force=True)
    assert source.read_text() == 'owned elsewhere'
    for target in (path / 'vault.json', path):
        pretend_foreign(target)
        with pytest.raises(VaultError), unlock(path, PW):
            pytest.fail('foreign vault opened')


def test_real_foreign_uid_source():
    # /usr/bin/env normally belongs to root on Linux.
    source = Path('/usr/bin/env')
    if not source.is_file() or source.stat().st_uid == os.geteuid():
        pytest.skip('no foreign-owned fixture at /usr/bin/env')
    parent = os.open(source.parent, paths.DIR)
    try:
        with pytest.raises(VaultError):
            storage.read_at(parent, source.name, storage.MAX_FILE)
    finally:
        os.close(parent)


def test_audit_schema_and_no_user_data(tmp_path, private_audit, answers, capsys):
    password = 'private-password-canary'
    wrong = 'wrong-secret-canary'
    src = tmp_path / 'private-filename-canary'
    src.write_bytes(b'private-content-canary')
    label = 'quoted ; $() & literal'
    path = tmp_path / 'private-vault-canary'
    args = ['--vault', str(path)]

    def run(command, *rest, prompts=(password,)):
        answers(*prompts)
        return main([*args, command, *rest])

    assert run('init', prompts=(password, password)) == 0
    assert run('add', str(src), '--as', label) == 0
    assert run('ls') == 0 and label in capsys.readouterr().out
    assert run('get', label, str(tmp_path / 'restored')) == 0
    assert (tmp_path / 'restored').read_bytes() == src.read_bytes()
    for command, tail in [('info', [label]), ('mv', [label, 'renamed']), ('rekey', []),
                          ('passwd', []), ('verify', []), ('rm', ['renamed'])]:
        assert run(command, *tail, prompts=(password,)*3) == 0
    assert run('get', label, str(tmp_path / 'denied'), prompts=(wrong,)) == 1
    assert not (tmp_path / 'denied').exists()
    with pytest.raises(SystemExit):
        main(['unknown-argument-canary'])
    assert run('ls', 'bad\nprefix', prompts=()) == 1
    assert capsys.readouterr().err.splitlines() == [
        'sfm: wrong password or corrupted vault', 'sfm: invalid arguments. Use sfm --help.',
        'sfm: operation could not be completed.']
    log = private_audit / 'events.jsonl'
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    assert stat.S_IMODE(private_audit.stat().st_mode) == 0o700
    raw = log.read_text()
    for marker in [password, wrong, src.name, 'private-content-canary', label, str(path),
                   'renamed', 'unknown-argument-canary', 'bad', str(tmp_path)]:
        assert marker not in raw
    rows = [json.loads(line) for line in raw.splitlines()]
    assert all(set(r) == {'time', 'uid', 'command', 'event'} and r['uid'] == os.geteuid()
               and r['command'] in audit.COMMANDS and r['event'] in audit.EVENTS for r in rows)
    assert {r['command'] for r in rows if r['event'] == 'completed'} == audit.COMMANDS - {'usage'}
    assert [r['event'] for r in rows][-5:] == ['started', 'auth_failed', 'invalid', 'started', 'denied']


def test_unsafe_audit_sink_aborts_before_initialization(tmp_path, private_audit, answers):
    private_audit.mkdir(mode=0o700)
    other = tmp_path / 'unrelated'
    other.write_text('unchanged')
    (private_audit / 'events.jsonl').symlink_to(other)
    answers()
    assert main(['--vault', str(tmp_path / 'v'), 'init']) == 1
    assert not (tmp_path / 'v').exists()
    assert other.read_text() == 'unchanged'


def test_ambiguous_or_truncated_payload_rejected():
    with pytest.raises(ValueError):
        records.parse_json(b'{"size":1,"size":2}')
    data = records.serialize({'a': dict(data=b'x', size=1, created=TIME, modified=TIME)})
    for bad in [data[:-1], data + b'!', b'\xff\xff\xff\xff']:
        with pytest.raises(ValueError):
            records.deserialize(bad)


def test_replacement_password_confirmation_failure(tmp_path, answers):
    path = tmp_path / 'vault'
    initialize(path, PW)
    original = (path / 'vault.json').read_bytes()
    answers(PW.decode(), 'different passphrase A', 'different passphrase B')
    assert main(['--vault', str(path), 'passwd']) == 1
    assert (path / 'vault.json').read_bytes() == original


def test_invalid_metadata_never_reaches_display():
    for stamp in ['2026-11-26\x1b00:00:00+00:00', '2026-11-26 00:00:00+00:00']:
        with pytest.raises(ValueError):
            records.metadata({'name': dict(size=0, created=stamp, modified=TIME)})
    for name in ['..', 'line\nbreak', 'invisible\u202efile']:
        with pytest.raises(ValueError):
            records.metadata({name: dict(size=0, created=TIME, modified=TIME)})


def test_foreign_or_public_audit_file_is_denied(private_audit, tmp_path, monkeypatch):
    private_audit.mkdir(mode=0o700)
    file = private_audit / 'events.jsonl'
    file.touch(mode=0o600)
    file.chmod(0o644)
    with pytest.raises(VaultError), audit.journal():
        pass
    file.chmod(0o600)
    original = os.fstat

    def changed(fd):
        info = original(fd)
        if info.st_ino == file.stat().st_ino:
            fields = list(info)
            fields[4] = os.geteuid() + 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(os, 'fstat', changed)
    with pytest.raises(VaultError), audit.journal():
        pass
    assert file.read_bytes() == b''


def test_login_failure_has_same_public_result_as_modified_vault(tmp_path, answers, capsys):
    path = tmp_path / 'vault'
    initialize(path, PW)
    args = ['--vault', str(path), 'ls']
    answers('incorrect')
    assert main(args) == 1
    first = capsys.readouterr()
    file = path / 'vault.json'
    env = json.loads(file.read_bytes())
    env['payload']['tag'] = crypto.encode(bytes(16))
    file.write_bytes(crypto.pack(env))
    answers(PW.decode())
    assert main(args) == 1
    second = capsys.readouterr()
    assert first == second and first.out == ''


def test_failed_creation_releases_empty_directory(tmp_path, monkeypatch):
    def fail(*args, **kw):
        raise OSError()

    path = tmp_path / 'vault'
    monkeypatch.setattr(storage, 'atomic_write', fail)
    with pytest.raises(OSError):
        initialize(path, PW)
    assert not path.exists()
