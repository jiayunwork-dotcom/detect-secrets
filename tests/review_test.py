import fcntl
import os
import subprocess
import sys
import tempfile
import time

from detect_secrets.review import baseline_lock
from detect_secrets.review import is_review_mode_baseline
from detect_secrets.review import REQUIRE_REVIEW_KEY
from detect_secrets.review import secret_key
from testing.factories import potential_secret_factory
from testing.mocks import mock_named_temporary_file


def test_is_review_mode_baseline():
    assert is_review_mode_baseline({}) is False
    assert is_review_mode_baseline({REQUIRE_REVIEW_KEY: False}) is False
    assert is_review_mode_baseline({REQUIRE_REVIEW_KEY: True}) is True


def test_secret_key_identity_ignores_line_number():
    first = potential_secret_factory(
        type='type', filename='a.py', secret='value', line_number=1,
    )
    moved = potential_secret_factory(
        type='type', filename='a.py', secret='value', line_number=42,
    )
    assert secret_key(first) == secret_key(moved)

    different_file = potential_secret_factory(filename='b.py', secret='value')
    assert secret_key(first) != secret_key(different_file)

    different_secret = potential_secret_factory(filename='a.py', secret='other')
    assert secret_key(first) != secret_key(different_secret)


def test_baseline_lock_creates_sibling_lock_file():
    with mock_named_temporary_file() as f:
        assert not os.path.exists(f'{f.name}.lock')
        with baseline_lock(f.name):
            assert os.path.exists(f'{f.name}.lock')


def test_shared_and_exclusive_locks_coexist():
    with mock_named_temporary_file() as f:
        # A shared lock can be acquired while another shared lock is held.
        with baseline_lock(f.name, shared=True):
            with baseline_lock(f.name, shared=True):
                pass


def test_exclusive_lock_blocks_until_released():
    """An exclusive lock waits for a held lock instead of failing immediately."""
    with tempfile.TemporaryDirectory() as d:
        target = os.path.join(d, 'base.json')
        open(target, 'w').write('{}')
        lock_file = open(f'{target}.lock', 'a+')

        # Hold the exclusive lock in this process.
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)

        script = (
            'import sys\n'
            'sys.path.insert(0, %r)\n'
            'from detect_secrets.review import baseline_lock\n'
            'with baseline_lock(%r):\n'
            '    print("acquired")\n'
        ) % (os.getcwd(), target)

        proc = subprocess.Popen(
            [sys.executable, '-c', script],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            cwd=os.getcwd(),
        )
        time.sleep(0.5)
        assert proc.poll() is None          # still waiting on the lock

        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        lock_file.close()

        stdout, stderr = proc.communicate(timeout=10)
        assert proc.returncode == 0, stderr
        assert 'acquired' in stdout
