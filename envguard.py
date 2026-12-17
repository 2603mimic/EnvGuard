"""Look for suspect credentials in local project files without printing values."""
import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path

IGNORE = {".git", ".venv", "node_modules", "__pycache__"}
LIMIT = 2 * 1024 * 1024
RULES = {
    "private-key": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[\w]{30,}|github_pat_[\w]{40,})"),
    "api-token": re.compile(r"\bsk-(?:proj-)?[a-zA-Z0-9_-]{20,}"),
    "aws-key-id": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
}
ASSIGN = re.compile(
    r"""^\s*(?:export\s+)?["']?[\w.-]*?(?:api[_-]?key|token|password|secret|access_key_id)"""
    r"""["']?\s*[:=]\s*(?:"([^"]*)"|'([^']*)'|([^\s,#]+))""", re.I
)


def detect(line):
    for name, pattern in RULES.items():
        if pattern.search(line):
            return name
    match = ASSIGN.match(line)
    if match:
        value = next(group for group in match.groups() if group is not None)
        if (len(value) >= 8 and not value.startswith(("$", "process.env.", "os.getenv(", "re.compile("))
                and value.lower() not in {"changeme", "your_api_key", "replace_me"}):
            return "sensitive-assignment"
    return None


def scan(root):
    hits, errors = [], []
    scanned = skipped = 0

    def visit(path):
        nonlocal scanned, skipped
        try:
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                for child in sorted(path.iterdir()):
                    if child.name in IGNORE:
                        skipped += 1
                    else:
                        visit(child)
                return
            if not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT:
                skipped += 1
                return
            data = path.read_bytes()
            if b"\0" in data:
                skipped += 1
                return
            lines = data.decode("utf-8-sig").splitlines()
        except UnicodeError:
            skipped += 1
            return
        except (OSError, RecursionError):
            errors.append(str(path))
            return
        scanned += 1
        for number, line in enumerate(lines, 1):
            rule = detect(line)
            if rule:
                hits.append(dict(path=str(path), line=number, rule=rule))

    visit(root)
    return dict(scanned=scanned, skipped=skipped, findings=hits, errors=errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", type=Path, default=Path("."))
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    report = scan(args.path)
    if args.json:
        print(json.dumps(report))
    else:
        for hit in report["findings"]:
            print(f"{ascii(hit['path'])}:{hit['line']}  {hit['rule']}")
        for path in report["errors"]:
            print(f"Could not read {ascii(path)}", file=sys.stderr)
        print(f"Scanned {report['scanned']}, skipped {report['skipped']}, "
              f"findings {len(report['findings'])}")
    if report["errors"] or not report["scanned"]:
        return 2
    return int(bool(report["findings"]))


if __name__ == "__main__":
    sys.exit(main())
