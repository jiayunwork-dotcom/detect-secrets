"""
Trust policy for locally loaded extensions (custom detectors and filters).

When a command is run with ``--trusted-extensions POLICY``, every local
extension that the command would otherwise import (i.e. every ``file://``
plugin or filter enabled on the command line or by the supplied baseline)
must be explicitly allowed by the policy. The policy is a UTF-8 JSON object:

    {
        "/absolute/path/to/extension.py": "<sha256 of the file's bytes>",
        ...
    }

Before any local extension is loaded, we:

  1. parse and validate the policy,
  2. collect every enabled local extension, relative paths resolved against the
     current working directory (a ``::function_name`` suffix is not part of the
     file name),
  3. read each enabled extension's bytes, verify its SHA-256 digest against the
     policy, and pin the verified bytes for the lifetime of the process.

After this point, loading an extension executes the pinned bytes rather than
re-reading the file: swapping the policy or an extension file on disk can
neither fail the running command nor change its findings. The next command
re-verifies everything from scratch.
"""
import hashlib
import importlib.util
import json
import os
import re
import threading
from types import ModuleType
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple
from urllib.parse import urlparse

from ..exceptions import TrustedExtensionsError

_DIGEST_PATTERN = re.compile(r'^[0-9a-f]{64}$')

# Root directory of the detect-secrets package itself: dotted filter paths are
# only considered "built-in" if the module they reference lives under here.
_PACKAGE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _DuplicateKeyError(ValueError):
    pass


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """``object_pairs_hook`` that refuses JSON objects with duplicate keys."""
    output: Dict[str, Any] = {}
    for key, value in pairs:
        if key in output:
            raise _DuplicateKeyError(key)
        output[key] = value
    return output


def load_policy(filename: str) -> Dict[str, str]:
    """
    Loads and validates a trusted-extensions policy file.

    :raises: TrustedExtensionsError
    """
    try:
        with open(filename, encoding='utf-8') as f:
            raw = f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise TrustedExtensionsError(
            f'Unable to read trusted extensions policy: {filename}: {e}',
        )

    try:
        policy = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, _DuplicateKeyError) as e:
        raise TrustedExtensionsError(
            f'Invalid trusted extensions policy: {filename}: {e}',
        )

    if not isinstance(policy, dict):
        raise TrustedExtensionsError(
            f'Invalid trusted extensions policy: {filename}: '
            'expected a JSON object mapping absolute file paths to SHA-256 digests.',
        )

    for path, digest in policy.items():
        if not isinstance(path, str) or not isinstance(digest, str):
            raise TrustedExtensionsError(
                f'Invalid trusted extensions policy: {filename}: '
                'every key must be a file path string and every value a digest string.',
            )

        if os.path.abspath(path) != path:
            raise TrustedExtensionsError(
                f'Invalid trusted extensions policy: {filename}: '
                f'policy key is not an absolute path: {path}',
            )

        if not _DIGEST_PATTERN.match(digest):
            raise TrustedExtensionsError(
                f'Invalid trusted extensions policy: {filename}: '
                f'digest for {path} is not 64 lowercase hexadecimal characters.',
            )

    return policy


def split_file_scheme_path(path: str) -> Optional[str]:
    """
    Returns the file-system path portion of a ``file://`` extension reference,
    or ``None`` if the reference does not use the ``file`` scheme.

    The ``::function_name`` suffix used by filters is not part of the file name.
    """
    parts = urlparse(path)
    if parts.scheme != 'file':
        return None

    return path[len('file://'):].split('::')[0]


def _is_builtin_dotted_filter(path: str) -> bool:
    """
    Whether a scheme-less (dotted import path) filter reference points at a
    module that ships as part of the detect-secrets package itself.

    This does not execute the referenced module: resolving a spec only imports
    its parent packages, which are themselves detect-secrets modules.
    """
    if not path.startswith('detect_secrets.'):
        return False

    module_path, _, function_name = path.rpartition('.')
    if not module_path or not function_name:
        return False

    try:
        spec = importlib.util.find_spec(module_path)
    except (ModuleNotFoundError, ValueError):
        return False

    if not spec or not spec.origin:
        return False

    origin = os.path.abspath(spec.origin)
    try:
        return os.path.commonpath((origin, _PACKAGE_ROOT)) == _PACKAGE_ROOT
    except ValueError:
        return False


def _collect_enabled_extensions(
    plugins: Dict[str, Dict[str, Any]],
    filters: Dict[str, Dict[str, Any]],
) -> Tuple[List[str], List[str]]:
    """
    Splits enabled extension references into local file paths and dotted filter
    paths. Plugin paths only support the ``file://`` scheme; filter paths may
    use ``file://`` or a dotted import path.
    """
    file_paths: List[str] = []
    dotted_filters: List[str] = []

    for config in plugins.values():
        path = config.get('path')
        if not isinstance(path, str):
            continue

        file_path = split_file_scheme_path(path)
        if file_path is not None:
            file_paths.append(file_path)

    for path in filters:
        file_path = split_file_scheme_path(path)
        if file_path is not None:
            file_paths.append(file_path)
        elif not urlparse(path).scheme:
            dotted_filters.append(path)

    return file_paths, dotted_filters


def enforce_trusted_extensions(
    policy_filename: str,
    plugins: Dict[str, Dict[str, Any]],
    filters: Dict[str, Dict[str, Any]],
    extra_file_paths: Optional[List[str]] = None,
    extra_dotted_filters: Optional[List[str]] = None,
) -> Dict[str, bytes]:
    """
    Validates every enabled local extension against the policy, and pins the
    verified source bytes for the lifetime of this process.

    ``plugins``/``filters`` are the settings already configured (e.g. from a
    baseline); ``extra_file_paths``/``extra_dotted_filters`` carry extensions
    supplied on the command line, which are not merged into settings until
    later post-processors run.

    Relative extension paths are resolved against the current working
    directory. Entries listed in the policy but not needed by this command are
    ignored (their files are not loaded).

    :raises: TrustedExtensionsError
    """
    policy = load_policy(policy_filename)

    file_paths, dotted_filters = _collect_enabled_extensions(plugins, filters)
    if extra_file_paths:
        file_paths.extend(extra_file_paths)
    if extra_dotted_filters:
        dotted_filters.extend(extra_dotted_filters)

    for path in dotted_filters:
        if not _is_builtin_dotted_filter(path):
            raise TrustedExtensionsError(
                f'Custom filter is not allowed by the trusted extensions policy '
                f'(only built-in detect-secrets filters may use dotted import paths): {path}',
            )

    pinned_sources: Dict[str, bytes] = {}
    for raw_path in file_paths:
        filename = os.path.abspath(raw_path)

        expected_digest = policy.get(filename)
        if expected_digest is None:
            raise TrustedExtensionsError(
                f'Local extension is not listed in the trusted extensions policy: {raw_path}',
            )

        try:
            with open(filename, 'rb') as f:
                source = f.read()
        except OSError as e:
            raise TrustedExtensionsError(
                f'Unable to read trusted extension {filename}: {e}',
            )

        actual_digest = hashlib.sha256(source).hexdigest()
        if actual_digest != expected_digest:
            raise TrustedExtensionsError(
                f'SHA-256 mismatch for trusted extension {filename}: '
                f'expected {expected_digest}, got {actual_digest}.',
            )

        pinned_sources[filename] = source

    pin_trusted_extensions(pinned_sources)
    return pinned_sources


# ---------------------------------------------------------------------------
# Pinned source registry
# ---------------------------------------------------------------------------

# Mapping of absolute extension path -> verified source bytes.
_pinned_sources: Dict[str, bytes] = {}

# Mapping of absolute extension path -> executed module, so the top-level code
# of a shared extension (used as both a detector and a filter, say) runs at
# most once per process.
_pinned_modules: Dict[str, ModuleType] = {}

# Per-path locks, so distinct extensions can load concurrently while a given
# extension's top-level code still executes at most once.
_path_locks: Dict[str, threading.Lock] = {}

# Whether a policy is in force at all. Needed because an empty policy pins no
# sources yet must still forbid unlisted extensions.
_active: bool = False

_registry_lock = threading.Lock()


def pin_trusted_extensions(pinned_sources: Dict[str, bytes]) -> None:
    """
    Fixes the set of verified extension sources for this process. Called once
    per command, before any local extension is loaded.
    """
    global _pinned_sources, _pinned_modules, _path_locks, _active
    with _registry_lock:
        _pinned_sources = dict(pinned_sources)
        _pinned_modules = {}
        _path_locks = {}
        _active = True


def get_pinned_sources() -> Dict[str, bytes]:
    """Returns the pinned, verified extension sources (a copy)."""
    with _registry_lock:
        return dict(_pinned_sources)


def is_trusted_extensions_enabled() -> bool:
    with _registry_lock:
        return _active


def reset_trusted_extensions() -> None:
    """Removes any pinned policy state (mainly used by tests)."""
    global _pinned_sources, _pinned_modules, _path_locks, _active
    with _registry_lock:
        _pinned_sources = {}
        _pinned_modules = {}
        _path_locks = {}
        _active = False


def import_pinned_file_as_module(
    filename: str,
    name: Optional[str] = None,
) -> ModuleType:
    """
    Loads a local extension from the bytes pinned by
    :func:`enforce_trusted_extensions`, instead of reading ``filename`` again.

    The module for a given path is cached, so top-level code runs at most once
    per process even when the same file backs both a detector and a filter.

    :raises: TrustedExtensionsError if enforcement is on but the path was not
        verified and pinned (this indicates a bug in the enforcement flow, and
        must never result in untrusted code being executed).
    """
    normalized = os.path.abspath(filename)

    with _registry_lock:
        if not _active:
            raise TrustedExtensionsError(
                'No trusted extensions policy is active; use '
                'import_file_as_module for unconstrained extension loading.',
            )

        cached = _pinned_modules.get(normalized)
        if cached is not None:
            return cached

        source = _pinned_sources.get(normalized)
        if source is None:
            raise TrustedExtensionsError(
                f'Refusing to load unverified local extension while a trusted '
                f'extensions policy is in force: {filename}',
            )

        path_lock = _path_locks.setdefault(normalized, threading.Lock())

    # Serialize concurrent loads of the same path; distinct paths can still
    # load in parallel.
    with path_lock:
        with _registry_lock:
            cached = _pinned_modules.get(normalized)
            if cached is not None:
                return cached

        if not name:
            name = os.path.splitext(os.path.basename(normalized))[0]

        spec = importlib.util.spec_from_file_location(name, normalized)
        if not spec or not spec.loader:
            raise TrustedExtensionsError(
                f'Unable to build an import specification for trusted extension: {filename}',
            )

        module = importlib.util.module_from_spec(spec)
        # Execute the pinned bytes: the on-disk file is deliberately not consulted
        # again, so replacing it mid-command cannot change the result.
        code_object = compile(source, normalized, 'exec')
        exec(code_object, module.__dict__)
        module.__file__ = normalized
        module.__path__ = normalized  # type: ignore

        with _registry_lock:
            _pinned_modules[normalized] = module

        return module
