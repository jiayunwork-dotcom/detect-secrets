import argparse
from typing import List
from urllib.parse import urlparse

from ...settings import get_settings
from ..trusted_extensions import split_file_scheme_path
from ..trusted_extensions import enforce_trusted_extensions


def add_trusted_extensions_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--trusted-extensions',
        nargs=1,
        metavar='POLICY',
        default=[],
        help=(
            'Path to a UTF-8 JSON policy file that lists the only local (file://) '
            'detector and filter extensions this command is allowed to load. Keys are '
            'absolute file paths (as normalized by os.path.abspath) and values are the '
            'expected SHA-256 digests of the extension source (64 lowercase hexadecimal '
            'characters). When supplied, every local extension enabled on the command '
            'line or by --baseline must be listed with a matching digest; dotted import '
            'path filters are restricted to filters shipped with detect-secrets. The '
            'verified sources are pinned before any extension code is loaded.'
        ),
    )


def parse_args(args: argparse.Namespace) -> None:
    """
    Post-processor that enforces the trusted-extensions policy. It is registered
    after baseline settings have been imported but before any local extension is
    imported by the plugin/filter post-processors.
    """
    policy = getattr(args, 'trusted_extensions', None)
    if not policy:
        return

    settings = get_settings()

    # Command-line extensions are not merged into settings until the plugin/
    # filter post-processors run (which is when their code would otherwise be
    # imported), so collect their paths explicitly here.
    extra_file_paths: List[str] = []
    extra_dotted_filters: List[str] = []

    for entry in getattr(args, 'plugin', None) or []:
        # Plugin paths are plain file-system paths at this point; they are
        # converted to file:// URLs when merged into settings later. The CLI
        # uses nargs=1 with action='append', so entries are one-item lists.
        extra_file_paths.extend(entry)

    for entry in getattr(args, 'filter', None) or []:
        for path in entry:
            file_path = split_file_scheme_path(path)
            if file_path is not None:
                extra_file_paths.append(file_path)
            elif not urlparse(path).scheme:
                extra_dotted_filters.append(path)

    enforce_trusted_extensions(
        policy_filename=policy[0],
        plugins=settings.plugins,
        filters=settings.filters,
        extra_file_paths=extra_file_paths,
        extra_dotted_filters=extra_dotted_filters,
    )
