import hashlib
import json
import os

import pytest

from detect_secrets.core.trusted_extensions import (
    enforce_trusted_extensions,
    get_pinned_sources,
    import_pinned_file_as_module,
    is_trusted_extensions_enabled,
    load_policy,
    pin_trusted_extensions,
    reset_trusted_extensions,
    split_file_scheme_path,
)
from detect_secrets.exceptions import TrustedExtensionsError
from detect_secrets.settings import transient_settings


PLUGIN_PATH = os.path.abspath('testing/plugins.py')
FILTER_PATH = os.path.abspath('testing/custom_filters.py')


def _sha256(filename: str) -> str:
    with open(filename, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


@pytest.fixture
def policy_file(tmp_path):
    def _write(payload):
        policy_path = tmp_path / 'policy.json'
        policy_path.write_text(json.dumps(payload), encoding='utf-8')
        return str(policy_path)

    return _write


@pytest.fixture
def valid_policy(policy_file):
    return policy_file({
        PLUGIN_PATH: _sha256('testing/plugins.py'),
        FILTER_PATH: _sha256('testing/custom_filters.py'),
    })


class TestLoadPolicy:
    @staticmethod
    def test_empty_object_is_valid(policy_file):
        assert load_policy(policy_file({})) == {}

    @staticmethod
    def test_valid_object(policy_file):
        policy = {PLUGIN_PATH: _sha256('testing/plugins.py')}
        assert load_policy(policy_file(policy)) == policy

    @staticmethod
    def test_missing_file(tmp_path):
        with pytest.raises(TrustedExtensionsError):
            load_policy(str(tmp_path / 'does-not-exist.json'))

    @staticmethod
    def test_directory_path(tmp_path):
        with pytest.raises(TrustedExtensionsError):
            load_policy(str(tmp_path))

    @staticmethod
    def test_non_utf8_file(tmp_path):
        path = tmp_path / 'binary.json'
        path.write_bytes(b'\xff\xfe{not utf8')
        with pytest.raises(TrustedExtensionsError):
            load_policy(str(path))

    @staticmethod
    def test_malformed_json(tmp_path):
        path = tmp_path / 'bad.json'
        path.write_text('{not valid json', encoding='utf-8')
        with pytest.raises(TrustedExtensionsError):
            load_policy(str(path))

    @staticmethod
    def test_not_an_object(tmp_path):
        path = tmp_path / 'array.json'
        path.write_text('[]', encoding='utf-8')
        with pytest.raises(TrustedExtensionsError):
            load_policy(str(path))

    @staticmethod
    def test_duplicate_keys_rejected(tmp_path):
        path = tmp_path / 'dup.json'
        digest = 'a' * 64
        path.write_text(
            '{{"{key}": "{digest}", "{key}": "{other}"}}'.format(
                key=PLUGIN_PATH,
                digest=digest,
                other='b' * 64,
            ),
            encoding='utf-8',
        )
        with pytest.raises(TrustedExtensionsError):
            load_policy(str(path))

    @staticmethod
    @pytest.mark.parametrize(
        'payload',
        (
            {'relative/path.py': 'a' * 64},
            {PLUGIN_PATH: 'A' * 64},                       # uppercase digest
            {PLUGIN_PATH: 'a' * 63},                       # too short
            {PLUGIN_PATH: 'g' * 64},                       # non-hex character
            {PLUGIN_PATH: 123},                            # non-string value
        ),
    )
    def test_invalid_entries(tmp_path, payload):
        path = tmp_path / 'policy.json'
        path.write_text(json.dumps(payload), encoding='utf-8')
        with pytest.raises(TrustedExtensionsError):
            load_policy(str(path))


class TestSplitFileSchemePath:
    @staticmethod
    def test_strips_function_suffix():
        assert split_file_scheme_path(
            'file://testing/custom_filters.py::is_invalid_secret',
        ) == 'testing/custom_filters.py'

    @staticmethod
    def test_absolute_file_url():
        assert split_file_scheme_path(f'file://{PLUGIN_PATH}') == PLUGIN_PATH

    @staticmethod
    def test_dotted_path_is_not_file_scheme():
        assert split_file_scheme_path(
            'detect_secrets.filters.common.is_invalid_file',
        ) is None


class TestEnforce:
    @staticmethod
    def test_pins_enabled_plugin_and_filter(valid_policy):
        config = {
            'plugins_used': [
                {'name': 'HippoDetector', 'path': f'file://{PLUGIN_PATH}'},
            ],
            'filters_used': [
                {'path': f'file://{FILTER_PATH}::is_invalid_secret'},
            ],
        }
        with transient_settings(config):
            from detect_secrets.settings import get_settings
            settings = get_settings()
            pinned = enforce_trusted_extensions(
                valid_policy, settings.plugins, settings.filters,
            )

        assert set(pinned) == {PLUGIN_PATH, FILTER_PATH}
        assert is_trusted_extensions_enabled()

    @staticmethod
    def test_unlisted_extension_is_rejected(policy_file):
        policy = policy_file({})
        config = {
            'plugins_used': [
                {'name': 'HippoDetector', 'path': f'file://{PLUGIN_PATH}'},
            ],
        }
        with transient_settings(config):
            from detect_secrets.settings import get_settings
            with pytest.raises(TrustedExtensionsError):
                enforce_trusted_extensions(
                    policy, get_settings().plugins, get_settings().filters,
                )

        # A failed enforcement must not leave an active policy behind.
        assert not is_trusted_extensions_enabled()

    @staticmethod
    def test_digest_mismatch_is_rejected(policy_file):
        policy = policy_file({PLUGIN_PATH: '0' * 64})
        config = {
            'plugins_used': [
                {'name': 'HippoDetector', 'path': f'file://{PLUGIN_PATH}'},
            ],
        }
        with transient_settings(config):
            from detect_secrets.settings import get_settings
            with pytest.raises(TrustedExtensionsError):
                enforce_trusted_extensions(
                    policy, get_settings().plugins, get_settings().filters,
                )

    @staticmethod
    def test_unreadable_extension_is_rejected(valid_policy):
        config = {
            'plugins_used': [
                {'name': 'HippoDetector', 'path': 'file:///nonexistent/extension.py'},
            ],
        }
        with transient_settings(config):
            from detect_secrets.settings import get_settings
            with pytest.raises(TrustedExtensionsError):
                enforce_trusted_extensions(
                    valid_policy, get_settings().plugins, get_settings().filters,
                )

    @staticmethod
    def test_failure_runs_no_extension_code(tmp_path, policy_file):
        # An extension whose top-level code writes a marker if ever executed.
        sentinel = tmp_path / 'sentinel.py'
        sentinel.write_text(
            f"open({str(tmp_path / 'marker')!r}, 'w').write('ran')\n",
            encoding='utf-8',
        )
        policy = policy_file({})  # allows nothing
        config = {
            'plugins_used': [
                {'name': 'Sentinel', 'path': f'file://{sentinel}'},
            ],
        }
        with transient_settings(config):
            from detect_secrets.settings import get_settings
            with pytest.raises(TrustedExtensionsError):
                enforce_trusted_extensions(
                    policy, get_settings().plugins, get_settings().filters,
                )

        assert not (tmp_path / 'marker').exists()
        assert not is_trusted_extensions_enabled()

    @staticmethod
    def test_extra_policy_entries_are_not_loaded(valid_policy):
        with transient_settings({}):
            from detect_secrets.settings import get_settings
            pinned = enforce_trusted_extensions(
                valid_policy, get_settings().plugins, get_settings().filters,
            )
        assert pinned == {}

    @staticmethod
    def test_relative_paths_resolved_from_cwd(valid_policy):
        with transient_settings({}):
            from detect_secrets.settings import get_settings
            pinned = enforce_trusted_extensions(
                valid_policy,
                get_settings().plugins,
                get_settings().filters,
                extra_file_paths=['testing/plugins.py'],
            )
        assert os.path.abspath('testing/plugins.py') in pinned

    @staticmethod
    def test_builtin_dotted_filter_allowed(policy_file):
        with transient_settings({}):
            from detect_secrets.settings import get_settings
            enforce_trusted_extensions(
                policy_file({}),
                get_settings().plugins,
                get_settings().filters,
                extra_dotted_filters=[
                    'detect_secrets.filters.heuristic.is_sequential_string',
                ],
            )

    @staticmethod
    def test_non_builtin_dotted_filter_rejected(policy_file):
        with transient_settings({}):
            from detect_secrets.settings import get_settings
            with pytest.raises(TrustedExtensionsError):
                enforce_trusted_extensions(
                    policy_file({}),
                    get_settings().plugins,
                    get_settings().filters,
                    extra_dotted_filters=['some_private_pkg.filters.customer_filter'],
                )


class TestPinnedLoading:
    @staticmethod
    def test_executes_pinned_bytes_after_swap(tmp_path):
        extension = tmp_path / 'extension.py'
        extension.write_text(
            'VALUE = "original"\n',
            encoding='utf-8',
        )
        extension_path = str(extension)
        policy_path = tmp_path / 'policy.json'
        policy_path.write_text(
            json.dumps({
                os.path.abspath(extension_path): hashlib.sha256(
                    extension.read_bytes(),
                ).hexdigest(),
            }),
            encoding='utf-8',
        )

        with transient_settings({}):
            from detect_secrets.settings import get_settings
            enforce_trusted_extensions(
                str(policy_path),
                get_settings().plugins,
                get_settings().filters,
                extra_file_paths=[extension_path],
            )

        extension.write_text('raise RuntimeError("swapped")\n', encoding='utf-8')
        module = import_pinned_file_as_module(extension_path)
        assert module.VALUE == 'original'

    @staticmethod
    def test_top_level_code_runs_once_per_path(tmp_path):
        extension = tmp_path / 'extension.py'
        extension.write_text(
            'import re\n'
            'from detect_secrets.plugins.base import RegexBasedDetector\n'
            'class LocalDetector(RegexBasedDetector):\n'
            "    secret_type = 'Local'\n"
            '    denylist = (re.compile(r"(local-secret)"),)\n'
            'def local_filter(secret: str) -> bool:\n'
            '    return False\n',
            encoding='utf-8',
        )
        extension_path = str(extension)
        policy_path = tmp_path / 'policy.json'
        policy_path.write_text(
            json.dumps({
                os.path.abspath(extension_path): hashlib.sha256(
                    extension.read_bytes(),
                ).hexdigest(),
            }),
            encoding='utf-8',
        )

        config = {
            'plugins_used': [
                {'name': 'LocalDetector', 'path': f'file://{extension_path}'},
            ],
            'filters_used': [
                {'path': f'file://{extension_path}::local_filter'},
            ],
        }
        with transient_settings(config):
            from detect_secrets.settings import get_settings
            enforce_trusted_extensions(
                str(policy_path), get_settings().plugins, get_settings().filters,
            )
            first = import_pinned_file_as_module(extension_path)
            second = import_pinned_file_as_module(extension_path)
            assert first is second

    @staticmethod
    def test_unpinned_path_refused_under_active_policy(valid_policy):
        pin_trusted_extensions({})
        with pytest.raises(TrustedExtensionsError):
            import_pinned_file_as_module(FILTER_PATH)

    @staticmethod
    def test_reset_clears_state(valid_policy):
        pin_trusted_extensions({'/x.py': b'print(1)\n'})
        assert is_trusted_extensions_enabled()
        reset_trusted_extensions()
        assert not is_trusted_extensions_enabled()
        assert get_pinned_sources() == {}

    @staticmethod
    def test_get_pinned_sources_returns_copy():
        pin_trusted_extensions({'/x.py': b'a'})
        snapshot = get_pinned_sources()
        snapshot['/x.py'] = b'tampered'
        assert get_pinned_sources()['/x.py'] == b'a'
        reset_trusted_extensions()

    @staticmethod
    def test_concurrent_loads_run_top_level_once(tmp_path):
        extension = tmp_path / 'extension.py'
        # The extension records every top-level execution to a shared log.
        log_file = tmp_path / 'runs.log'
        extension.write_text(
            "with open(" + repr(str(log_file)) + ", 'a') as _f:\n"
            "    _f.write('x')\n"
            "VALUE = 1\n",
            encoding='utf-8',
        )
        extension_path = str(extension)
        policy_path = tmp_path / 'policy.json'
        policy_path.write_text(
            json.dumps({
                os.path.abspath(extension_path): hashlib.sha256(
                    extension.read_bytes(),
                ).hexdigest(),
            }),
            encoding='utf-8',
        )

        with transient_settings({}):
            from detect_secrets.settings import get_settings
            enforce_trusted_extensions(
                str(policy_path),
                get_settings().plugins,
                get_settings().filters,
                extra_file_paths=[extension_path],
            )

        import threading
        errors = []

        def load() -> None:
            try:
                import_pinned_file_as_module(extension_path)
            except Exception as e:  # pragma: no cover - surfaced via assertion
                errors.append(e)

        threads = [threading.Thread(target=load) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert not errors
        assert log_file.read_text() == 'x'
