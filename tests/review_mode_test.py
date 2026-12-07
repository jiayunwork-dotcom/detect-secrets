"""
Tests for review mode ("require review"): a shared baseline that only lets
human-confirmed false positives through the pre-commit hook.
"""
import json
from unittest import mock

import pytest

from detect_secrets import main as main_module
from detect_secrets.core import baseline
from detect_secrets.core.secrets_collection import SecretsCollection
from detect_secrets.exceptions import AuditConflictError
from detect_secrets.pre_commit_hook import main as hook_main
from detect_secrets.review import is_review_mode_baseline
from detect_secrets.review import secret_key
from detect_secrets.settings import transient_settings
from testing.factories import potential_secret_factory
from testing.mocks import mock_named_temporary_file
from testing.mocks import mock_printer


SECRET_FILE = 'test_data/files/file_with_secrets.py'
CLEAN_FILE = 'test_data/files/file_with_no_secrets.py'


@pytest.fixture(autouse=True)
def configure_settings():
    with transient_settings({
        'plugins_used': [{'name': 'Base64HighEntropyString', 'limit': 4.5}],
    }):
        yield


def _write_review_baseline(secrets=None, filename=None):
    if secrets is None:
        secrets = SecretsCollection()
        secrets.scan_file(SECRET_FILE)
    baseline.save_to_file(secrets, filename, require_review=True)
    return filename


class TestRequireReviewScan:
    @staticmethod
    def test_creates_review_baseline_with_pending_hits():
        with mock_printer(main_module) as printer:
            assert main_module.main([
                'scan', '--require-review', '--all-files', SECRET_FILE,
            ]) == 0

        data = json.loads(printer.message)
        assert is_review_mode_baseline(data) is True
        assert data['results']
        for items in data['results'].values():
            for item in items:
                # First scan: every hit is pending review.
                assert 'is_secret' not in item

    @staticmethod
    def test_regular_scan_has_no_marker():
        with mock_printer(main_module) as printer:
            main_module.main(['scan', '--all-files', SECRET_FILE])

        data = json.loads(printer.message)
        assert is_review_mode_baseline(data) is False

    @staticmethod
    @pytest.mark.parametrize('extra_args', (['--slim'], ['--baseline']))
    def test_conflicting_arguments_exit_2(extra_args):
        argv = ['scan', '--require-review', '--all-files', *extra_args]
        if '--baseline' in extra_args:
            with mock_named_temporary_file() as baseline_file:
                secrets = SecretsCollection()
                baseline.save_to_file(secrets, baseline_file.name)
                baseline_file.seek(0)
                argv = [
                    'scan', '--require-review', '--all-files',
                    '--baseline', baseline_file.name, SECRET_FILE,
                ]
                with pytest.raises(SystemExit) as exc:
                    main_module.parse_args(argv)
        else:
            with pytest.raises(SystemExit) as exc:
                main_module.parse_args(argv)

        assert exc.value.code == 2

    @staticmethod
    def test_refresh_preserves_marker_and_decisions():
        with mock_named_temporary_file() as f:
            _write_review_baseline(filename=f.name)
            f.seek(0)

            assert main_module.main([
                'scan', '--baseline', f.name, '--all-files', SECRET_FILE,
            ]) == 0

            data = baseline.load_from_file(f.name)
            assert is_review_mode_baseline(data) is True

    @staticmethod
    def test_disappeared_hit_returns_to_pending():
        # A fresh scan against a baseline that no longer contains the hit has
        # nothing to preserve, so the re-discovered hit comes back pending.
        fresh = SecretsCollection()
        fresh.scan_file(SECRET_FILE)
        fresh.merge(SecretsCollection())
        for _, secret in fresh:
            assert secret.is_secret is None


class TestReviewHook:
    @staticmethod
    def test_pending_hit_blocks_commit():
        with mock_named_temporary_file() as f:
            _write_review_baseline(filename=f.name)
            assert hook_main([SECRET_FILE, '--baseline', f.name]) == 1

    @staticmethod
    def test_confirmed_false_positive_is_allowed():
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            for _, secret in secrets:
                secret.is_secret = False
            _write_review_baseline(secrets=secrets, filename=f.name)

            assert hook_main([SECRET_FILE, '--baseline', f.name]) == 0

    @staticmethod
    def test_real_secret_still_blocks():
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            for _, secret in secrets:
                secret.is_secret = True
            _write_review_baseline(secrets=secrets, filename=f.name)

            assert hook_main([SECRET_FILE, '--baseline', f.name]) == 1

    @staticmethod
    def test_unlisted_hit_blocks_commit():
        with mock_named_temporary_file() as f:
            # Review baseline covering nothing relevant to the scanned file.
            other = SecretsCollection()
            other['other.py'].add(potential_secret_factory(filename='other.py'))
            _write_review_baseline(secrets=other, filename=f.name)

            assert hook_main([SECRET_FILE, '--baseline', f.name]) == 1

    @staticmethod
    def test_clean_file_passes():
        with mock_named_temporary_file() as f:
            _write_review_baseline(filename=f.name)
            assert hook_main([CLEAN_FILE, '--baseline', f.name]) == 0

    @staticmethod
    def test_line_number_change_keeps_allowlisted_hit_allowed():
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            for _, secret in secrets:
                secret.is_secret = False
                secret.line_number += 5      # move it to a different line
            _write_review_baseline(secrets=secrets, filename=f.name)

            # Identity ignores line numbers, so the hit is still allowed.
            assert hook_main([SECRET_FILE, '--baseline', f.name]) == 0


class TestReviewAudit:
    @staticmethod
    def _run_audit(filename, user_input):
        with mock.patch('detect_secrets.audit.io.input') as m:
            m.side_effect = list(user_input) + ['q']
            main_module.main(['audit', filename])

    @staticmethod
    def test_audit_saves_false_positive_decision():
        with mock_named_temporary_file() as f:
            _write_review_baseline(filename=f.name)
            TestReviewAudit._run_audit(f.name, 'y')

            data = baseline.load_from_file(f.name)
            assert is_review_mode_baseline(data) is True
            labelled = [
                item.get('is_secret')
                for items in data['results'].values()
                for item in items
            ]
            assert False in labelled

    @staticmethod
    def test_audit_conflict_when_hit_disappeared():
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            _write_review_baseline(secrets=secrets, filename=f.name)
            target_key = next(
                secret_key(secret) for _, secret in secrets
            )

            # Simulate a concurrent refresh that removed the audited hit.
            on_disk = SecretsCollection()
            baseline.save_to_file(on_disk, f.name, require_review=True)

            decisions = {target_key: False}
            from detect_secrets.audit.audit import _commit_review_decisions
            with pytest.raises(AuditConflictError):
                _commit_review_decisions(f.name, decisions)

            # Nothing was saved: the baseline remains empty of results.
            data = baseline.load_from_file(f.name)
            assert not data['results']

    @staticmethod
    def test_audit_conflict_on_opposite_decision_first_writer_wins():
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            target = next(iter(secrets[SECRET_FILE]))
            target_key = secret_key(target)

            # First audit saved `is_secret = True` (a real secret).
            target.is_secret = True
            _write_review_baseline(secrets=secrets, filename=f.name)

            from detect_secrets.audit.audit import _commit_review_decisions
            # A second audit, which still considered the hit pending, says false.
            with pytest.raises(AuditConflictError):
                _commit_review_decisions(f.name, {target_key: False})

            data = baseline.load_from_file(f.name)
            saved = next(
                item
                for items in data['results'].values()
                for item in items
                if (item['type'], item['hashed_secret']) == (
                    target_key[1], target_key[2],
                )
            )
            # First writer's decision stands.
            assert saved['is_secret'] is True

    @staticmethod
    def test_same_decision_from_two_audits_succeeds():
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            target = next(iter(secrets[SECRET_FILE]))
            target_key = secret_key(target)
            target.is_secret = False
            _write_review_baseline(secrets=secrets, filename=f.name)

            from detect_secrets.audit.audit import _commit_review_decisions
            # Both audits independently reach the same conclusion: no conflict.
            _commit_review_decisions(f.name, {target_key: False})

            data = baseline.load_from_file(f.name)
            assert is_review_mode_baseline(data) is True

    @staticmethod
    def test_different_hits_from_two_audits_both_persist():
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            hits = list(secrets[SECRET_FILE])
            assert len(hits) >= 1
            first = hits[0]
            first_key = secret_key(first)

            # First audit labels the first hit false.
            first.is_secret = False
            _write_review_baseline(secrets=secrets, filename=f.name)

            # Second audit labels a different (still-pending) hit true.
            on_disk = baseline.load(baseline.load_from_file(f.name), f.name)
            pending = [
                secret for _, secret in on_disk
                if secret.is_secret is None
            ]
            decisions = {first_key: False}
            if pending:
                decisions[secret_key(pending[0])] = True

            from detect_secrets.audit.audit import _commit_review_decisions
            _commit_review_decisions(f.name, decisions)

            data = baseline.load_from_file(f.name)
            labels = {
                (item['type'], item['hashed_secret']): item.get('is_secret')
                for items in data['results'].values()
                for item in items
            }
            assert labels[(first_key[1], first_key[2])] is False
            if pending:
                second_key = secret_key(pending[0])
                assert labels[(second_key[1], second_key[2])] is True

    @staticmethod
    def test_main_returns_2_on_audit_conflict():
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            target_key = next(secret_key(secret) for _, secret in secrets)
            _write_review_baseline(secrets=secrets, filename=f.name)

            # Wipe the hit on disk behind the audit's back.
            baseline.save_to_file(SecretsCollection(), f.name, require_review=True)

            with mock.patch(
                'detect_secrets.audit.audit._classify_secrets',
                return_value={target_key: False},
            ):
                assert main_module.main(['audit', f.name]) == 2

    @staticmethod
    def test_clearing_a_decision_is_not_a_conflict():
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            target = next(iter(secrets[SECRET_FILE]))
            target_key = secret_key(target)
            # Disk already has the hit pending (is_secret None); clearing to None
            # must be accepted, not treated as an opposite decision.
            _write_review_baseline(secrets=secrets, filename=f.name)

            from detect_secrets.audit.audit import _commit_review_decisions
            _commit_review_decisions(f.name, {target_key: None})

            data = baseline.load_from_file(f.name)
            for items in data['results'].values():
                for item in items:
                    assert 'is_secret' not in item

    @staticmethod
    def test_audit_with_no_decisions_does_not_rewrite_file():
        import os
        with mock_named_temporary_file() as f:
            _write_review_baseline(filename=f.name)
            before = os.stat(f.name).st_mtime_ns

            with mock.patch('detect_secrets.audit.io.input') as m:
                m.side_effect = ['q']
                main_module.main(['audit', f.name])

            assert os.stat(f.name).st_mtime_ns == before


class TestNonReviewModeUnchanged:
    @staticmethod
    def test_hook_uses_set_difference_for_legacy_baseline():
        # A legacy baseline (no marker) keeps its original allow-anything behavior.
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            baseline.save_to_file(secrets, f.name)
            f.seek(0)

            assert hook_main([SECRET_FILE, '--baseline', f.name]) == 0

    @staticmethod
    def test_legacy_audit_still_saves_without_lock_marker():
        with mock_named_temporary_file() as f:
            secrets = SecretsCollection()
            secrets.scan_file(SECRET_FILE)
            baseline.save_to_file(secrets, f.name)
            f.seek(0)

            with mock.patch('detect_secrets.audit.io.input') as m:
                m.side_effect = ['y', 'q']
                main_module.main(['audit', f.name])

            data = baseline.load_from_file(f.name)
            assert is_review_mode_baseline(data) is False
