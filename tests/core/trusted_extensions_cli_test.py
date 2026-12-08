"""
End-to-end tests for the ``--trusted-extensions`` option on both
``detect-secrets scan`` and ``detect-secrets-hook``.
"""
import hashlib
import io
import json
import os
from contextlib import redirect_stderr
from contextlib import redirect_stdout

import pytest

from detect_secrets import main as main_module
from detect_secrets.core.usage import ParserBuilder
from detect_secrets.pre_commit_hook import main as hook_main
from testing.mocks import mock_named_temporary_file


PLUGIN_RELATIVE = 'testing/plugins.py'
FILTER_RELATIVE = 'testing/custom_filters.py'
PLUGIN_ABSOLUTE = os.path.abspath(PLUGIN_RELATIVE)
FILTER_ABSOLUTE = os.path.abspath(FILTER_RELATIVE)


def _sha256(path: str) -> str:
    with open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


@pytest.fixture
def policy_path(tmp_path):
    def _write(entries):
        path = tmp_path / 'policy.json'
        path.write_text(json.dumps(entries), encoding='utf-8')
        return str(path)

    return _write


@pytest.fixture
def full_policy(policy_path):
    return policy_path({
        PLUGIN_ABSOLUTE: _sha256(PLUGIN_RELATIVE),
        FILTER_ABSOLUTE: _sha256(FILTER_RELATIVE),
    })


class TestScanCommand:
    @staticmethod
    def test_flag_accepted_without_extensions(policy_path):
        # An empty policy is valid: a plain scan with no local extensions.
        parser = ParserBuilder().add_console_use_arguments()
        args = parser.parse_args(['scan', '--trusted-extensions', policy_path({}), 'test_data'])
        assert args.trusted_extensions

    @staticmethod
    def test_trusted_custom_plugin_runs(full_policy):
        buf = io.StringIO()
        with redirect_stdout(buf):
            exit_code = main_module.main([
                'scan',
                '--trusted-extensions', full_policy,
                '-p', PLUGIN_RELATIVE,
                '--disable-filter', 'detect_secrets.filters.gibberish.should_exclude_secret',
                'test_data/files/file_with_secrets.py',
            ])

        assert exit_code == 0
        output = json.loads(buf.getvalue())
        assert any(
            plugin['name'] == 'HippoDetector'
            and plugin['path'] == f'file://{PLUGIN_ABSOLUTE}'
            for plugin in output['plugins_used']
        )

    @staticmethod
    def test_unlisted_plugin_exits_two_and_prints_nothing(policy_path):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            with pytest.raises(SystemExit) as exc_info:
                main_module.main([
                    'scan',
                    '--trusted-extensions', policy_path({}),
                    '-p', PLUGIN_RELATIVE,
                    'test_data/files/file_with_secrets.py',
                ])

        assert exc_info.value.code == 2
        assert stdout.getvalue() == ''
        assert 'not listed in the trusted extensions policy' in stderr.getvalue()

    @staticmethod
    def test_wrong_digest_exits_two(policy_path):
        policy = policy_path({PLUGIN_ABSOLUTE: '0' * 64})
        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            with pytest.raises(SystemExit) as exc_info:
                main_module.main([
                    'scan', '--trusted-extensions', policy,
                    '-p', PLUGIN_RELATIVE,
                    'test_data/files/file_with_secrets.py',
                ])

        assert exc_info.value.code == 2
        assert 'SHA-256 mismatch' in stderr.getvalue()

    @staticmethod
    def test_unreadable_policy_exits_two(tmp_path):
        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            with pytest.raises(SystemExit) as exc_info:
                main_module.main([
                    'scan',
                    '--trusted-extensions', str(tmp_path / 'missing.json'),
                    'test_data/files/file_with_secrets.py',
                ])

        assert exc_info.value.code == 2
        assert 'Unable to read trusted extensions policy' in stderr.getvalue()

    @staticmethod
    def test_malformed_policy_exits_two(policy_path):
        # policy_path dumps JSON; write malformed bytes to the same location.
        path = policy_path({})
        with open(path, 'w') as f:
            f.write('{not json')

        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with pytest.raises(SystemExit) as exc_info:
                main_module.main([
                    'scan', '--trusted-extensions', path,
                    'test_data/files/file_with_secrets.py',
                ])
        assert exc_info.value.code == 2

    @staticmethod
    def test_trusted_custom_filter_runs(full_policy):
        from detect_secrets.settings import get_settings

        buf = io.StringIO()
        with redirect_stdout(buf):
            exit_code = main_module.main([
                'scan',
                '--trusted-extensions', full_policy,
                '--filter', f'{FILTER_RELATIVE}::is_invalid_secret',
                'test_data/config.env',
            ])

        assert exit_code == 0
        assert json.loads(buf.getvalue())
        # The file:// filter is registered in the live settings (its output
        # serialization is governed separately by default-filter rules).
        assert any(
            path.endswith('custom_filters.py::is_invalid_secret')
            for path in get_settings().filters
        )

    @staticmethod
    def test_non_builtin_dotted_filter_rejected(policy_path):
        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            with pytest.raises(SystemExit) as exc_info:
                main_module.main([
                    'scan',
                    '--trusted-extensions', policy_path({}),
                    '--filter', 'some_private_pkg.filters.customer_filter',
                    'test_data/files/file_with_secrets.py',
                ])

        assert exc_info.value.code == 2
        assert 'dotted import paths' in stderr.getvalue()

    @staticmethod
    def test_builtin_dotted_filter_allowed(policy_path):
        buf = io.StringIO()
        with redirect_stdout(buf):
            exit_code = main_module.main([
                'scan',
                '--trusted-extensions', policy_path({}),
                '--disable-filter',
                'detect_secrets.filters.heuristic.is_lock_file',
                'test_data/files/file_with_secrets.py',
            ])
        assert exit_code == 0
        assert json.loads(buf.getvalue())

    @staticmethod
    def test_baseline_extension_must_be_listed(policy_path):
        baseline = {
            'version': '1.5.0',
            'plugins_used': [
                {'name': 'HippoDetector', 'path': f'file://{PLUGIN_ABSOLUTE}'},
            ],
            'filters_used': [],
            'results': {},
        }
        with mock_named_temporary_file() as f:
            f.write(json.dumps(baseline).encode())
            f.seek(0)

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with pytest.raises(SystemExit) as exc_info:
                    main_module.main([
                        'scan',
                        '--trusted-extensions', policy_path({}),
                        '--baseline', f.name,
                        'test_data/files/file_with_secrets.py',
                    ])
            assert exc_info.value.code == 2

    @staticmethod
    def test_baseline_not_modified_on_policy_failure(policy_path):
        baseline = {
            'version': '1.5.0',
            'plugins_used': [
                {'name': 'HippoDetector', 'path': f'file://{PLUGIN_ABSOLUTE}'},
            ],
            'filters_used': [],
            'results': {},
        }
        with mock_named_temporary_file() as f:
            f.write(json.dumps(baseline).encode())
            f.seek(0)
            before = open(f.name, 'rb').read()

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with pytest.raises(SystemExit) as exc_info:
                    main_module.main([
                        'scan',
                        '--trusted-extensions', policy_path({}),
                        '--baseline', f.name,
                        'test_data/files/file_with_secrets.py',
                    ])
            assert exc_info.value.code == 2
            assert open(f.name, 'rb').read() == before

    @staticmethod
    def test_without_policy_behavior_unchanged():
        buf = io.StringIO()
        with redirect_stdout(buf):
            exit_code = main_module.main([
                'scan', '-p', PLUGIN_RELATIVE,
                'test_data/files/file_with_secrets.py',
            ])
        assert exit_code == 0
        assert json.loads(buf.getvalue())

    @staticmethod
    def test_multiprocessing_workers_use_trusted_plugin(full_policy):
        # Two files force a worker pool (scan_files only parallelizes >1 file).
        buf = io.StringIO()
        with redirect_stdout(buf):
            exit_code = main_module.main([
                '-c', '2', 'scan',
                '--trusted-extensions', full_policy,
                '-p', PLUGIN_RELATIVE,
                '--all-files',
                'test_data/files/file_with_secrets.py',
                'test_data/config.env',
            ])

        assert exit_code == 0
        output = json.loads(buf.getvalue())
        assert any(plugin['name'] == 'HippoDetector' for plugin in output['plugins_used'])

    @staticmethod
    def test_multiprocessing_rejects_unlisted_extension(policy_path):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with pytest.raises(SystemExit) as exc_info:
                main_module.main([
                    '-c', '2', 'scan',
                    '--trusted-extensions', policy_path({}),
                    '-p', PLUGIN_RELATIVE,
                    '--all-files',
                    'test_data/files/file_with_secrets.py',
                    'test_data/config.env',
                ])
        assert exc_info.value.code == 2


class TestHookCommand:
    @staticmethod
    def test_trusted_plugin_runs(full_policy):
        # The custom HippoDetector does not match this file, so a clean run
        # exits 0; the important assertion is that loading was permitted.
        assert hook_main([
            '--trusted-extensions', full_policy,
            '-p', PLUGIN_RELATIVE,
            'test_data/files/file_with_secrets.py',
        ]) in (0, 1)

    @staticmethod
    def test_unlisted_plugin_exits_two(policy_path):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with pytest.raises(SystemExit) as exc_info:
                hook_main([
                    '--trusted-extensions', policy_path({}),
                    '-p', PLUGIN_RELATIVE,
                    'test_data/files/file_with_secrets.py',
                ])
        assert exc_info.value.code == 2

    @staticmethod
    def test_unreadable_policy_exits_two(tmp_path):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with pytest.raises(SystemExit) as exc_info:
                hook_main([
                    '--trusted-extensions', str(tmp_path / 'missing.json'),
                    'test_data/files/file_with_secrets.py',
                ])
        assert exc_info.value.code == 2

    @staticmethod
    def test_baseline_extension_must_be_listed(policy_path):
        baseline = {
            'version': '1.5.0',
            'plugins_used': [
                {'name': 'HippoDetector', 'path': f'file://{PLUGIN_ABSOLUTE}'},
            ],
            'filters_used': [],
            'results': {},
        }
        with mock_named_temporary_file() as f:
            f.write(json.dumps(baseline).encode())
            f.seek(0)

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with pytest.raises(SystemExit) as exc_info:
                    hook_main([
                        '--trusted-extensions', policy_path({}),
                        '--baseline', f.name,
                        'test_data/files/file_with_secrets.py',
                    ])
            assert exc_info.value.code == 2

    @staticmethod
    def test_baseline_not_modified_on_policy_failure(policy_path):
        baseline = {
            'version': '1.5.0',
            'plugins_used': [
                {'name': 'HippoDetector', 'path': f'file://{PLUGIN_ABSOLUTE}'},
            ],
            'filters_used': [],
            'results': {},
        }
        with mock_named_temporary_file() as f:
            f.write(json.dumps(baseline).encode())
            f.seek(0)
            before = open(f.name, 'rb').read()

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with pytest.raises(SystemExit) as exc_info:
                    hook_main([
                        '--trusted-extensions', policy_path({}),
                        '--baseline', f.name,
                        'test_data/files/file_with_secrets.py',
                    ])
            assert exc_info.value.code == 2
            assert open(f.name, 'rb').read() == before

    @staticmethod
    def test_without_policy_behavior_unchanged():
        # Normal hook behavior: this test file contains a secret, so the hook
        # returns 1 when no baseline suppresses it.
        assert hook_main([
            '-p', PLUGIN_RELATIVE,
            'test_data/files/file_with_secrets.py',
        ]) == 1
