import argparse

from .. import baseline
from ...exceptions import UnableToReadBaselineError
from ...review import is_review_mode_baseline
from .common import initialize_plugin_settings
from .common import valid_path


def add_baseline_option(parser: argparse.ArgumentParser, help: str) -> None:
    parser.add_argument(
        '--baseline',
        nargs=1,
        metavar='FILENAME',
        type=valid_path,
        help=help,
    )


def parse_args(args: argparse.Namespace) -> None:
    if not hasattr(args, 'baseline') or not args.baseline:
        return initialize_plugin_settings(args)

    baseline_filename = args.baseline[0]
    try:
        loaded_baseline = baseline.load_from_file(baseline_filename)
        args.baseline_require_review = is_review_mode_baseline(loaded_baseline)
    except UnableToReadBaselineError:
        raise argparse.ArgumentTypeError('Unable to read baseline.')

    try:
        args.baseline_filename = baseline_filename

        # Review-mode baselines may be rewritten concurrently (by a refresh or another
        # audit). Take a shared lock while reading, so we always load a complete file.
        if args.baseline_require_review:
            loaded_baseline = baseline.load_from_file_with_lock(baseline_filename)

        args.baseline_version = loaded_baseline['version']
        args.baseline = baseline.load(loaded_baseline, filename=baseline_filename)
    except KeyError:
        raise argparse.ArgumentTypeError('Invalid baseline.')
