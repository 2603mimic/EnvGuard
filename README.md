# EnvGuard

Check a local project for possible credentials before sharing it. EnvGuard reports file paths, line numbers and rule names. It never sends files to a service or prints matched lines.

## Quick start

Extract the source and open a terminal in its folder. Use Python 3.10+ with no extra packages. Windows users can substitute `py` for `python`.

```sh
python envguard.py .
python envguard.py /path/to/project --json
python envguard.py .env
```

A finding might look like `'.env':4  sensitive-assignment`. Inspect the line locally. If a real secret has already been shared, revoke or rotate it. Keep private values out of reports and issue descriptions. Paths are visible in output.

## Coverage

The scanner checks the current files, including hidden .env files, regardless of Git ignore rules. It looks for private key headers, GitHub token patterns, sk- tokens, AWS access key IDs and common single-line credential assignments with values of eight or more characters. It reports the first rule per line. An identifier alone may be public.

It skips symlinks, special files, files over 2 MiB, non-UTF-8 or NUL-containing files, and entries named .git, .venv, node_modules or __pycache__. It does not inspect Git history, expand archives or validate credentials. Both false alarms and missed secrets are possible.

## Automation

JSON output contains scanned and skipped counts, findings and unreadable paths in errors. A skipped directory counts once.

| Exit | Meaning |
| --- | --- |
| 0 | At least one file scanned and no matches |
| 1 | Possible credentials found |
| 2 | Read error, invalid arguments or no scannable files |

Run `python -m unittest -v` to test. See [Contributing](CONTRIBUTING.md) and the [MIT license](LICENSE).
