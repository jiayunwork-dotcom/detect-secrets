import io
from contextlib import contextmanager
from enum import Enum
from typing import Any
from typing import Callable
from typing import Dict
from typing import Iterator
from typing import List
from typing import Tuple
from typing import cast

from ..constants import VerifiedResult
from ..core import baseline
from ..types import NamedIO
from ..util.path import convert_local_os_path
from .common import get_baseline_from_file
from .common import get_raw_secrets_from_file
from .common import LineGetter
from .common import open_file


class SecretClassToPrint(Enum):
    REAL_SECRET = 1
    FALSE_POSITIVE = 2

    @staticmethod
    def from_class(secret_class: VerifiedResult) -> 'SecretClassToPrint':
        if secret_class in [VerifiedResult.UNVERIFIED, VerifiedResult.VERIFIED_TRUE]:
            return SecretClassToPrint.REAL_SECRET
        else:
            return SecretClassToPrint.FALSE_POSITIVE


def generate_report(
    baseline_file: str,
    class_to_print: SecretClassToPrint = None,
    line_getter_factory: Callable[[str], 'LineGetter'] = open_file,
) -> Dict[str, List[Dict[str, Any]]]:
    """
    Rescans the files tracked by a baseline, and reports every occurrence of the
    secrets it knows about, together with the lines they are found on.

    :param baseline_file: path to the baseline file to report on.
    :param class_to_print: if supplied, only secrets of this class are reported.
    :param line_getter_factory: used to obtain a LineGetter for every file that
        needs to be rescanned. By default, files are read from disk, but a custom
        file source can be injected here (e.g. files that only exist in memory, or
        at a different revision). The factory is only called once per file and
        report, and the returned getter is only opened once: the whole report for
        that file (transformations, secret relocation and displayed lines) is
        derived from the content obtained through that single open, and the next
        report reads the content again.
    """
    secrets: Dict[Tuple[str, str], Any] = {}
    line_sources: Dict[Tuple[str, str], Dict[int, Tuple[VerifiedResult, int]]] = {}

    collection = get_baseline_from_file(baseline_file)
    record_positions = _get_baseline_record_positions(baseline_file)

    # Content of each file that needs to be rescanned, keyed by filename. Every
    # file is read at most once per report, no matter how many baseline records
    # point to it.
    file_contents: Dict[str, str] = {}
    for filename, secret in collection:
        verified_result = VerifiedResult.from_secret(secret)
        if (
            class_to_print is not None and
            SecretClassToPrint.from_class(verified_result) != class_to_print
        ):
            continue

        if filename not in file_contents:
            file_contents[filename] = _read_file_content(line_getter_factory, filename)

        # Removal of the stored line number is required to force the complete file
        # scanning to obtain all the secret occurrences.
        secret.line_number = 0

        # Every record is scanned with a line getter of its own, so that one record
        # falling back to eager transformers can neither affect the scan of another
        # record, nor the lines displayed for it.
        line_getter = _ContentLineGetter(filename, file_contents[filename])
        detections = get_raw_secrets_from_file(
            secret,
            line_getter_factory=lambda _: line_getter,
        )

        for detection in detections:
            key = (secret.secret_hash, filename)
            if key not in secrets:
                secrets[key] = {
                    'secrets': detection.secret_value,
                    'filename': filename,
                    'lines': {},
                    'types': [],
                    'category': verified_result.name,
                }
                line_sources[key] = {}

            _merge_line(
                lines=secrets[key]['lines'],
                line_sources=line_sources[key],
                line_number=detection.line_number,
                line=line_getter.lines[detection.line_number - 1],
                verified_result=verified_result,
                record_position=record_positions.get(
                    (filename, secret.type, secret.secret_hash),
                    len(record_positions),
                ),
            )

            if secret.type not in secrets[key]['types']:
                secrets[key]['types'].append(secret.type)

            secrets[key]['category'] = get_prioritized_verified_result(
                verified_result,
                VerifiedResult[secrets[key]['category']],
            ).name

    return {
        'results': list(secrets.values()),
    }


def get_prioritized_verified_result(
    result1: VerifiedResult,
    result2: VerifiedResult,
) -> VerifiedResult:
    if result1.value > result2.value:
        return result1
    else:
        return result2


def _read_file_content(
    line_getter_factory: Callable[[str], 'LineGetter'],
    filename: str,
) -> str:
    """
    Obtains the full content of a file, through the provided factory.

    The factory is only called once per file and report, and the returned getter is
    only opened once: everything derived from this file (transformations of either
    kind, secret relocation and displayed lines) comes from the content obtained
    through this single open. Errors raised while reading are propagated as is.
    """
    with line_getter_factory(filename).open_file() as f:
        return f.read()


def _get_baseline_record_positions(baseline_file: str) -> Dict[Tuple[str, str, str], int]:
    """
    Maps every record in the baseline (by file, secret type and hashed secret) to its
    position in the results array of that file, so that ties between records can be
    broken in favor of the one appearing first in the baseline file.
    """
    positions: Dict[Tuple[str, str, str], int] = {}
    for filename, results in baseline.load_from_file(baseline_file)['results'].items():
        for position, item in enumerate(results):
            key = (convert_local_os_path(filename), item['type'], item['hashed_secret'])
            positions.setdefault(key, position)

    return positions


def _merge_line(
    lines: Dict[int, str],
    line_sources: Dict[int, Tuple[VerifiedResult, int]],
    line_number: int,
    line: str,
    verified_result: VerifiedResult,
    record_position: int,
) -> None:
    """
    Chooses which text to display for a line number of a merged report entry.

    Two baseline records can be merged into a single report entry (same file, same
    secret), yet offer different texts for the same line number -- e.g. when each
    record was found through a different file transformation. In that case, the text
    belonging to the record with the highest priority category wins; ties are broken
    in favor of the record that appears first in the baseline's results for that file.
    """
    if line_number in line_sources:
        current_result, current_position = line_sources[line_number]
        if (
            verified_result.value < current_result.value
            or (
                verified_result.value == current_result.value
                and record_position >= current_position
            )
        ):
            return

    line_sources[line_number] = (verified_result, record_position)
    lines[line_number] = line


class _NamedStringIO(io.StringIO):
    """A StringIO that carries a filename, so that file transformers can identify it."""

    name: str

    def __init__(self, content: str, name: str) -> None:
        super().__init__(content)
        self.name = name


class _ContentLineGetter(LineGetter):
    """
    Serves a file's content from memory, rather than reading it from disk again.

    The report reads each file only once (through the caller-provided factory); this
    getter hands out that already-read content on every open, so that scanning with
    different transformation modes never hits the disk again, and the transformation
    mode stays local to the baseline record being scanned.
    """

    def __init__(self, filename: str, content: str) -> None:
        super().__init__(filename)
        self._content = content

    @contextmanager
    def open_file(self) -> Iterator[NamedIO]:
        yield cast(NamedIO, _NamedStringIO(self._content, self.filename))
