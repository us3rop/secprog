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
