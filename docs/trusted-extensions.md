# Trusted Extensions Policy

Custom detectors (`--plugin`) and custom filters (`--filter`) work by importing
Python files from disk, which means running `detect-secrets` executes arbitrary
code referenced by the command line or by a baseline. When you want to control
exactly which of those local extensions a given invocation is allowed to load,
use the `--trusted-extensions` option.

It is supported by both commands that load extensions:

```bash
$ detect-secrets scan --trusted-extensions POLICY PATH
$ detect-secrets-hook --trusted-extensions POLICY FILE...
```

Both commands also accept `--baseline BASE` alongside the policy. When
`--trusted-extensions` is omitted, everything behaves exactly as before.

## The policy file

`POLICY` is a UTF-8 JSON object. Each key is an absolute file path (normalized
the same way `os.path.abspath` normalizes paths), and each value is the SHA-256
digest of that file's source, written as 64 lowercase hexadecimal characters:

```json
{
    "/opt/security/detectors/my_detector.py":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "/opt/security/filters/my_filter.py":
        "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069"
}
```

An empty object (`{}`) is a valid policy: it simply allows no local extensions.
JSON objects with duplicate keys are rejected.

## What gets checked

The command-line arguments and the supplied baseline are merged, and every
enabled `file://` detector and filter is checked against the policy.

- Relative extension paths are resolved against the current working directory.
- For a filter such as `file://path/to/filter.py::function_name`, the
  `::function_name` suffix is not part of the file name; only
  `path/to/filter.py` is looked up in the policy.
- Files listed in the policy but not used by the command are not loaded.
- When a policy is in force, dotted import-path filters (for example
  `some_package.filters.customer_filter`) are only accepted when they refer to
  filters shipped as part of detect-secrets itself. Third-party dotted-path
  filters are refused.
- A baseline can never enable, disable, or otherwise specify the policy; the
  policy is supplied only through the command line.

## When the command refuses to run

With a policy present, the command prints an error to standard error and exits
with status code `2` if any of the following happen:

- the policy file cannot be read or does not satisfy the format above;
- an enabled local extension is not listed in the policy;
- an enabled extension file cannot be read;
- the SHA-256 of an enabled extension does not match the policy;
- a non-built-in dotted import-path filter is enabled.

In every such case no local extension is executed, no scan output is produced,
and any baseline passed with `--baseline` is left unmodified.

## Pinned sources and parallel scans

The policy is fixed and every enabled extension's source is read and verified
**before any extension code is loaded**. The verified bytes are then pinned for
the lifetime of that process. Once loading begins, replacing the policy file or
an extension file on disk can neither make the running command fail nor change
its findings; the next command re-verifies everything from scratch.

When the same normalized file path is used by both a detector and a filter, the
file's top-level code runs at most once per process.

On Linux, `detect-secrets -c 2 scan ...` distributes files across worker
processes. Both the main process and the workers use the same pinned, verified
sources, so a swapped extension file cannot affect a worker either.

## Example

```bash
# Build a policy for the extensions you want to permit.
$ sha256sum /opt/security/detectors/my_detector.py \
            /opt/security/filters/my_filter.py
# (write the absolute paths and digests into policy.json)

# Scan, allowing only the extensions named in the policy.
$ detect-secrets scan \
    --trusted-extensions policy.json \
    --plugin /opt/security/detectors/my_detector.py \
    --filter /opt/security/filters/my_filter.py::is_allowed \
    .

# The same policy gates a pre-commit hook, including extensions a baseline
# would otherwise load.
$ detect-secrets-hook \
    --trusted-extensions policy.json \
    --baseline .secrets.baseline \
    src/app.py
```
