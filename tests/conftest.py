from contextlib import contextmanager

import pytest

from sfm import audit, memory


@pytest.fixture(autouse=True)
def private_audit(tmp_path, monkeypatch):
    path = tmp_path / '.sfm-audit'
    monkeypatch.setattr(audit, 'location', lambda: path)
    return path


@pytest.fixture
def answers(monkeypatch):
    def supply(*values):
        seq = iter(values)

        @contextmanager
        def read(label):
            raw = next(seq).encode()
            with memory.locked(len(raw)) as secret:
                secret[:] = raw
                yield secret
        monkeypatch.setattr(memory, 'password_input', read)
    return supply


@pytest.fixture(autouse=True)
def private_test_permissions():
    """Create private test files regardless of the user's default umask."""
    import os

    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)
