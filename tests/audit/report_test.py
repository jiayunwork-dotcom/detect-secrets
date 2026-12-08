import io
import json
import random
import string
import textwrap
from contextlib import contextmanager

import pytest

from detect_secrets import main as main_module
from detect_secrets.__version__ import VERSION
from detect_secrets.audit.common import LineGetter
from detect_secrets.audit.report import generate_report
from detect_secrets.audit.report import SecretClassToPrint
from detect_secrets.constants import VerifiedResult
from detect_secrets.core import baseline
from detect_secrets.core.potential_secret import PotentialSecret
from detect_secrets.core.secrets_collection import SecretsCollection
from detect_secrets.plugins.aws import AWSKeyDetector
from detect_secrets.plugins.basic_auth import BasicAuthDetector
from detect_secrets.plugins.high_entropy_strings import Base64HighEntropyString
from detect_secrets.plugins.jwt import JwtTokenDetector
from detect_secrets.plugins.square_oauth import SquareOAuthDetector
from detect_secrets.settings import transient_settings
from testing.mocks import mock_named_temporary_file


url_format = 'http://username:{}@www.example.com/auth'
first_secret = 'value1'
second_secret = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ'  # noqa: E501
random_secret = ''.join(random.choice(string.ascii_letters) for _ in range(8))
aws_secret = 'AKIAZZZZZZZZZZZZZZZZ'


@pytest.mark.parametrize(
    'class_to_print, expected_real, expected_false, expected_output',
    [
        (
            None, 4, 1,
            {
                'results': [
                    {
                        'category': 'VERIFIED_TRUE',
                        'lines': {
                            1: 'url = {}'.format(url_format.format(first_secret)),
                            3: 'link = {}'.format(url_format.format(first_secret)),
                        },
                        'secrets': first_secret,
                        'types': [
                            BasicAuthDetector.secret_type,
                        ],
                    },
                    {
                        'category': 'UNVERIFIED',
                        'lines': {
                            2: 'example = {}'.format(url_format.format(random_secret)),
                        },
                        'secrets': random_secret,
                        'types': [
                            BasicAuthDetector.secret_type,
                        ],
                    },
                    {
                        'category': 'VERIFIED_TRUE',
                        'lines': {
                            1: 'url = {}'.format(url_format.format(second_secret)),
                        },
                        'secrets': second_secret,
                        'types': [
                            BasicAuthDetector.secret_type,
                            JwtTokenDetector.secret_type,
                        ],
                    },
                    {
                        'category': 'VERIFIED_FALSE',
                        'lines': {
                            2: 'example = {}'.format(url_format.format(random_secret)),
                        },
                        'secrets': random_secret,
                        'types': [
                            BasicAuthDetector.secret_type,
                        ],
                    },
                    {
                        'category': 'VERIFIED_TRUE',
                        'lines': {
                            1: 'aws_access_key = {}'.format(aws_secret),
                        },
                        'secrets': aws_secret,
                        'types': [
                            AWSKeyDetector.secret_type,
                        ],
                    },
                ],
            },
        ),
        (
            SecretClassToPrint.REAL_SECRET, 4, 0,
            {
                'results': [
                    {
                        'category': 'VERIFIED_TRUE',
                        'lines': {
                            1: 'url = {}'.format(url_format.format(first_secret)),
                            3: 'link = {}'.format(url_format.format(first_secret)),
                        },
                        'secrets': first_secret,
                        'types': [
                            BasicAuthDetector.secret_type,
                        ],
                    },
                    {
                        'category': 'UNVERIFIED',
                        'lines': {
                            2: 'example = {}'.format(url_format.format(random_secret)),
                        },
                        'secrets': random_secret,
                        'types': [
                            BasicAuthDetector.secret_type,
                        ],
                    },
                    {
                        'category': 'VERIFIED_TRUE',
                        'lines': {
                            1: 'url = {}'.format(url_format.format(second_secret)),
                        },
                        'secrets': second_secret,
                        'types': [
                            JwtTokenDetector.secret_type,
                        ],
                    },
                    {
                        'category': 'VERIFIED_TRUE',
                        'lines': {
                            1: 'aws_access_key = {}'.format(aws_secret),
                        },
                        'secrets': aws_secret,
                        'types': [
                            AWSKeyDetector.secret_type,
                        ],
                    },
                ],
            },
        ),
        (
            SecretClassToPrint.FALSE_POSITIVE, 0, 2,
            {
                'results': [
                    {
                        'category': 'VERIFIED_FALSE',
                        'lines': {
                            1: 'url = {}'.format(url_format.format(second_secret)),
                        },
                        'secrets': second_secret,
                        'types': [
                            BasicAuthDetector.secret_type,
                        ],
                    },
                    {
                        'category': 'VERIFIED_FALSE',
                        'lines': {
                            2: 'example = {}'.format(url_format.format(random_secret)),
                        },
                        'secrets': random_secret,
                        'types': [
                            BasicAuthDetector.secret_type,
                        ],
                    },
                ],
            },
        ),
    ],
)
def test_generate_report(
    class_to_print,
    expected_real,
    expected_false,
    expected_output,
    baseline_file,
):
    output = generate_report(baseline_file, class_to_print)
    real, false = count_results(output)
    assert real == expected_real
    assert false == expected_false
    for expected in expected_output['results']:
        found = False
        for item in output['results']:
            if expected['secrets'] == item['secrets'] and expected['category'] == item['category']:
                for key in expected.keys():
                    assert item[key] == expected[key]
                found = True
        assert found


def count_results(data):
    real_secrets = 0
    false_secrets = 0
    for secret in data['results']:
        if SecretClassToPrint.from_class(VerifiedResult[secret['category']]) == SecretClassToPrint.REAL_SECRET:  # noqa: E501
            real_secrets += 1
        else:
            false_secrets += 1
    return real_secrets, false_secrets


@contextmanager
def create_file_with_content(content):
    with mock_named_temporary_file() as f:
        f.write(content.encode())
        f.seek(0)
        yield f.name


@pytest.fixture
def baseline_file():
    # Create our own SecretsCollection manually, so that we have fine-tuned control.
    first_content = textwrap.dedent(
        f"""
        url = {url_format.format(first_secret)}
        example = {url_format.format(random_secret)}
        link = {url_format.format(first_secret)}
    """,
    )[1:]
    second_content = textwrap.dedent(
        f"""
        url = {url_format.format(second_secret)}
        example = {url_format.format(random_secret)}
    """,
    )[1:]
    third_content = textwrap.dedent(
        f"""
        aws_access_key = {aws_secret}
    """,
    )[1:]

    with create_file_with_content(first_content) as first_file, \
            create_file_with_content(second_content) as second_file, \
            create_file_with_content(third_content) as third_file, \
            mock_named_temporary_file() as baseline_file, \
            transient_settings({
                'plugins_used': [
                    {'name': 'BasicAuthDetector'},
                    {'name': 'JwtTokenDetector'},
                    {'name': 'AWSKeyDetector'},

                ],
                'filters_used': [
                    {
                        'path':
                            'detect_secrets.filters.common.is_ignored_due_to_verification_policies',
                        'min_level': 2,
                    },
                ],
            }):
        secrets = SecretsCollection()
        secrets.scan_file(first_file)
        secrets.scan_file(second_file)
        secrets.scan_file(third_file)
        labels = {
            (first_file, BasicAuthDetector.secret_type, 1): True,
            (first_file, BasicAuthDetector.secret_type, 2): None,
            (first_file, BasicAuthDetector.secret_type, 3): True,
            (second_file, JwtTokenDetector.secret_type, 1): True,
            (second_file, BasicAuthDetector.secret_type, 1): False,
            (second_file, BasicAuthDetector.secret_type, 2): False,
            (third_file, AWSKeyDetector.secret_type, 1): True,
        }
        for item in secrets:
            _, secret = item
            secret.is_secret = labels[(secret.filename, secret.type, secret.line_number)]
        baseline.save_to_file(secrets, baseline_file.name)
        baseline_file.seek(0)
        yield baseline_file.name


# A secret that only eager file transformers can unearth (it is not quoted, so
# plugins need the `key = "value"` normalization to see it).
unquoted_secret = 'gX69YO4CvBsVjzAwYxdGyDd30t5+9ez31gKATtj4'
# A secret that normal transformers already expose (it is quoted in the raw file).
quoted_secret = 'zX8cV7bN6mQ5wE4rT3yU2iO1pA0sD9fG8hJ7kL6z'
# A secret that two different plugins can find, through different transformations.
square_secret = 'sq0csp-Ab3dEf6hIj9kLm2nOp5qRs8uVw1xYz4B7c0eG3hJk6m'


class StaticLineGetter(LineGetter):
    """
    Serves file content that was provided up-front, rather than reading from disk.

    This demonstrates how a custom file source is injected into `generate_report`:
    pass a `line_getter_factory` callable that accepts a filename and returns a
    LineGetter like this one, whose `open_file()` hands out the file's content.
    The factory is only called once per file and report, and the returned getter
    is only opened once.
    """

    def __init__(self, filename, content):
        super().__init__(filename)
        self._content = content

    @contextmanager
    def open_file(self):
        f = io.StringIO(self._content)
        f.name = self.filename
        yield f


def static_line_getter_factory(files):
    """Builds a `line_getter_factory` serving the given filename -> content mapping."""
    return lambda filename: StaticLineGetter(filename, files[filename])


def create_baseline_file(filename, records_by_file, plugin_names):
    """
    Writes a baseline file with the given records, preserving the order in which
    each file's records are provided (this order matters for tie-breaking).

    Each record is a dict with: `type`, `secret`, `line_number`, and an optional
    `is_secret` (when omitted, the record stays unlabelled).
    """
    results = {}
    for fname, records in records_by_file.items():
        results[fname] = []
        for record in records:
            item = {
                'type': record['type'],
                'filename': fname,
                'hashed_secret': PotentialSecret.hash_secret(record['secret']),
                'is_verified': False,
                'line_number': record['line_number'],
            }
            if record.get('is_secret') is not None:
                item['is_secret'] = record['is_secret']
            results[fname].append(item)

    with open(filename, 'w') as f:
        json.dump(
            {
                'version': VERSION,
                'plugins_used': [
                    {'name': name}
                    for name in plugin_names
                ],
                'filters_used': [],
                'results': results,
            },
            f,
        )


def test_generate_report_rescans_through_custom_line_getter_factory():
    """
    The custom file source is used both to rescan the files and to display the
    lines: the files referenced by the baseline don't even need to exist on disk.
    """
    files = {
        'first_file.txt': 'url = {}\n'.format(url_format.format(first_secret)),
        'second_file.txt': (
            'link = {}\n'.format(url_format.format(first_secret))
            + 'url = {}\n'.format(url_format.format(second_secret))
        ),
    }
    with mock_named_temporary_file() as baseline_file:
        create_baseline_file(
            baseline_file.name,
            {
                'first_file.txt': [
                    {
                        'type': BasicAuthDetector.secret_type,
                        'secret': first_secret,
                        'line_number': 1,
                        'is_secret': True,
                    },
                ],
                'second_file.txt': [
                    {
                        'type': BasicAuthDetector.secret_type,
                        'secret': first_secret,
                        'line_number': 1,
                        'is_secret': True,
                    },
                    {
                        'type': BasicAuthDetector.secret_type,
                        'secret': second_secret,
                        'line_number': 2,
                        'is_secret': True,
                    },
                    {
                        'type': JwtTokenDetector.secret_type,
                        'secret': second_secret,
                        'line_number': 2,
                        'is_secret': True,
                    },
                ],
            },
            ['BasicAuthDetector', 'JwtTokenDetector'],
        )

        output = generate_report(
            baseline_file.name,
            line_getter_factory=static_line_getter_factory(files),
        )

    assert output == {
        'results': [
            {
                'category': 'VERIFIED_TRUE',
                'filename': 'first_file.txt',
                'lines': {
                    1: 'url = {}'.format(url_format.format(first_secret)),
                },
                'secrets': first_secret,
                'types': [BasicAuthDetector.secret_type],
            },
            {
                'category': 'VERIFIED_TRUE',
                'filename': 'second_file.txt',
                'lines': {
                    1: 'link = {}'.format(url_format.format(first_secret)),
                },
                'secrets': first_secret,
                'types': [BasicAuthDetector.secret_type],
            },
            {
                'category': 'VERIFIED_TRUE',
                'filename': 'second_file.txt',
                'lines': {
                    2: 'url = {}'.format(url_format.format(second_secret)),
                },
                'secrets': second_secret,
                'types': [BasicAuthDetector.secret_type, JwtTokenDetector.secret_type],
            },
        ],
    }


def test_generate_report_reads_each_file_only_once(baseline_file):
    """Every file is requested from the factory once, and opened only once."""
    factory_calls = []
    open_counts = {}

    class TrackingLineGetter(LineGetter):
        @contextmanager
        def open_file(self):
            open_counts[self.filename] = open_counts.get(self.filename, 0) + 1
            with super().open_file() as f:
                yield f

    def tracking_factory(filename):
        factory_calls.append(filename)
        return TrackingLineGetter(filename)

    generate_report(baseline_file, line_getter_factory=tracking_factory)

    # The baseline fixture tracks several records per file, but each file is
    # only requested (and opened) once per report.
    assert len(factory_calls) == len(set(factory_calls))
    assert set(open_counts.values()) == {1}


def test_generate_report_only_reads_files_with_records_to_print(baseline_file):
    factory_calls = []

    def tracking_factory(filename):
        factory_calls.append(filename)
        return LineGetter(filename)

    generate_report(
        baseline_file,
        class_to_print=SecretClassToPrint.FALSE_POSITIVE,
        line_getter_factory=tracking_factory,
    )

    with open(baseline_file) as f:
        expected_files = {
            filename
            for filename, records in json.load(f)['results'].items()
            if any(record.get('is_secret') is False for record in records)
        }
    assert set(factory_calls) == expected_files


def test_generate_report_rereads_updated_files():
    """The default file source re-reads the content on every report."""
    old_content = 'url = {}\n'.format(url_format.format(first_secret))
    new_content = '# moved down a line\nlink = {}\n'.format(url_format.format(first_secret))

    with create_file_with_content(old_content) as secrets_file, \
            mock_named_temporary_file() as baseline_file:
        create_baseline_file(
            baseline_file.name,
            {
                secrets_file: [
                    {
                        'type': BasicAuthDetector.secret_type,
                        'secret': first_secret,
                        'line_number': 1,
                        'is_secret': True,
                    },
                ],
            },
            ['BasicAuthDetector'],
        )

        first_report = generate_report(baseline_file.name)
        assert first_report['results'][0]['lines'] == {1: old_content.strip()}

        with open(secrets_file, 'w') as f:
            f.write(new_content)

        second_report = generate_report(baseline_file.name)
        assert second_report['results'][0]['lines'] == {2: new_content.splitlines()[1]}


def test_generate_report_refetches_content_through_custom_factory():
    """A custom file source is also consulted again on the next report."""
    files = {
        'first_file.txt': 'url = {}\n'.format(url_format.format(first_secret)),
    }
    with mock_named_temporary_file() as baseline_file:
        create_baseline_file(
            baseline_file.name,
            {
                'first_file.txt': [
                    {
                        'type': BasicAuthDetector.secret_type,
                        'secret': first_secret,
                        'line_number': 1,
                        'is_secret': True,
                    },
                ],
            },
            ['BasicAuthDetector'],
        )

        factory = static_line_getter_factory(files)
        first_report = generate_report(baseline_file.name, line_getter_factory=factory)
        assert first_report['results'][0]['lines'] == {1: files['first_file.txt'].strip()}

        files['first_file.txt'] = '# moved down a line\nlink = {}\n'.format(
            url_format.format(first_secret),
        )
        second_report = generate_report(baseline_file.name, line_getter_factory=factory)
        assert second_report['results'][0]['lines'] == {
            2: 'link = {}'.format(url_format.format(first_secret)),
        }


def test_generate_report_eager_transformers_do_not_leak_across_records():
    """
    One record falling back to eager transformers must not change the lines that
    another record of the same file found (and displays).
    """
    content = (
        # Only found through eager transformers (the value is not quoted yet).
        'password={}\n'.format(unquoted_secret)
        # Found through normal transformers (the value is already quoted).
        + 'token: "{}"\n'.format(quoted_secret)
    )
    with create_file_with_content(content) as secrets_file, \
            mock_named_temporary_file() as baseline_file:
        create_baseline_file(
            baseline_file.name,
            {
                secrets_file: [
                    {
                        'type': Base64HighEntropyString.secret_type,
                        'secret': unquoted_secret,
                        'line_number': 1,
                        'is_secret': True,
                    },
                    {
                        'type': Base64HighEntropyString.secret_type,
                        'secret': quoted_secret,
                        'line_number': 2,
                        'is_secret': True,
                    },
                ],
            },
            ['Base64HighEntropyString'],
        )

        output = generate_report(baseline_file.name)

    assert output['results'] == [
        {
            'category': 'VERIFIED_TRUE',
            'filename': secrets_file,
            'lines': {
                1: 'password = "{}"'.format(unquoted_secret),
            },
            'secrets': unquoted_secret,
            'types': [Base64HighEntropyString.secret_type],
        },
        {
            'category': 'VERIFIED_TRUE',
            'filename': secrets_file,
            'lines': {
                2: 'token: "{}"'.format(quoted_secret),
            },
            'secrets': quoted_secret,
            'types': [Base64HighEntropyString.secret_type],
        },
    ]


def test_generate_report_with_eager_only_secret_in_repo_config_file():
    """`test_data/config.env` holds a secret that only eager transformers unearth."""
    with mock_named_temporary_file() as baseline_file:
        create_baseline_file(
            baseline_file.name,
            {
                'test_data/config.env': [
                    {
                        'type': Base64HighEntropyString.secret_type,
                        'secret': unquoted_secret,
                        'line_number': 1,
                        'is_secret': True,
                    },
                ],
            },
            ['Base64HighEntropyString'],
        )

        output = generate_report(baseline_file.name)

    assert output['results'] == [
        {
            'category': 'VERIFIED_TRUE',
            'filename': 'test_data/config.env',
            'lines': {
                1: 'mimi = "{}"'.format(unquoted_secret),
            },
            'secrets': unquoted_secret,
            'types': [Base64HighEntropyString.secret_type],
        },
    ]


@pytest.mark.parametrize(
    'square_is_secret, base64_is_secret, expected_line',
    [
        # The record with the highest priority category provides the display text,
        # no matter which transformation its text came from.
        (True, False, 'square={}'.format(square_secret)),
        (False, True, 'square = "{}"'.format(square_secret)),
    ],
)
def test_generate_report_conflicting_lines_follow_category_priority(
    square_is_secret,
    base64_is_secret,
    expected_line,
):
    content = 'square={}\n'.format(square_secret)
    with create_file_with_content(content) as secrets_file, \
            mock_named_temporary_file() as baseline_file:
        create_baseline_file(
            baseline_file.name,
            {
                secrets_file: [
                    {
                        'type': Base64HighEntropyString.secret_type,
                        'secret': square_secret,
                        'line_number': 1,
                        'is_secret': base64_is_secret,
                    },
                    {
                        'type': SquareOAuthDetector.secret_type,
                        'secret': square_secret,
                        'line_number': 1,
                        'is_secret': square_is_secret,
                    },
                ],
            },
            ['Base64HighEntropyString', 'SquareOAuthDetector'],
        )

        output = generate_report(baseline_file.name)

    assert output['results'] == [
        {
            'category': 'VERIFIED_TRUE',
            'filename': secrets_file,
            'lines': {
                1: expected_line,
            },
            'secrets': square_secret,
            'types': [Base64HighEntropyString.secret_type, SquareOAuthDetector.secret_type],
        },
    ]


@pytest.mark.parametrize('base64_record_first', [True, False])
def test_generate_report_conflicting_lines_follow_baseline_order_on_tie(base64_record_first):
    """
    On a category tie, the display text comes from the record that appears first
    in the baseline's results array for that file.
    """
    records = [
        {
            'type': Base64HighEntropyString.secret_type,
            'secret': square_secret,
            'line_number': 1,
        },
        {
            'type': SquareOAuthDetector.secret_type,
            'secret': square_secret,
            'line_number': 1,
        },
    ]
    if not base64_record_first:
        records.reverse()

    content = 'square={}\n'.format(square_secret)
    with create_file_with_content(content) as secrets_file, \
            mock_named_temporary_file() as baseline_file:
        create_baseline_file(
            baseline_file.name,
            {secrets_file: records},
            ['Base64HighEntropyString', 'SquareOAuthDetector'],
        )

        output = generate_report(baseline_file.name)

    expected_line = (
        'square = "{}"'.format(square_secret)
        if base64_record_first
        else 'square={}'.format(square_secret)
    )
    assert output['results'] == [
        {
            'category': 'UNVERIFIED',
            'filename': secrets_file,
            'lines': {
                1: expected_line,
            },
            'secrets': square_secret,
            'types': [Base64HighEntropyString.secret_type, SquareOAuthDetector.secret_type],
        },
    ]


def test_generate_report_excludes_secrets_not_found_in_file():
    content = 'url = {}\n'.format(url_format.format(first_secret))
    with create_file_with_content(content) as secrets_file, \
            mock_named_temporary_file() as baseline_file:
        create_baseline_file(
            baseline_file.name,
            {
                secrets_file: [
                    {
                        'type': BasicAuthDetector.secret_type,
                        'secret': first_secret,
                        'line_number': 1,
                        'is_secret': True,
                    },
                    {
                        # This secret is not in the file anymore.
                        'type': BasicAuthDetector.secret_type,
                        'secret': second_secret,
                        'line_number': 2,
                        'is_secret': True,
                    },
                ],
            },
            ['BasicAuthDetector'],
        )

        output = generate_report(baseline_file.name)

    assert [item['secrets'] for item in output['results']] == [first_secret]


def test_generate_report_raises_when_source_file_unreadable():
    with mock_named_temporary_file() as baseline_file:
        create_baseline_file(
            baseline_file.name,
            {
                'does/not/exist.txt': [
                    {
                        'type': BasicAuthDetector.secret_type,
                        'secret': first_secret,
                        'line_number': 1,
                        'is_secret': True,
                    },
                ],
            },
            ['BasicAuthDetector'],
        )

        with pytest.raises(FileNotFoundError):
            generate_report(baseline_file.name)


def test_audit_report_cli_outputs_same_fields(baseline_file, printer):
    """`detect-secrets audit --report BASE` outputs the same report as a direct call."""
    expected = generate_report(baseline_file)

    assert main_module.main(['audit', '--report', baseline_file]) == 0
    assert json.loads(printer.message) == json.loads(json.dumps(expected))
