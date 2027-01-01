#!/usr/bin/env python3
"""Fail a pull request that adds a sign-in or connect path without a test.

Comail's other repositories get this rule from a shared private check, which a
public repository cannot use.
"""
import argparse
from pathlib import PurePosixPath
import re
import subprocess
import sys

SOURCE = {".go", ".js", ".mjs", ".ts"}
TEST_FILE = re.compile(r"_test\.go$|\.test\.[cm]?[jt]s$|(?:^|/)(?:tests?|testdata)/")
# A quoted path, with or without an HTTP method in front.
ROUTE = re.compile(r"""["'`](?:(?:GET|POST|PUT|DELETE) )?(/[a-z0-9{][\w./{}-]*)""", re.I)
SIGN_IN = re.compile(r"(?:[a-z]+-)?(?:log-?in|sign-?in|sign-?up|authorize|callback|redeem|(?:re)?connect)")
LIVE_CHECK = re.compile(r"^\W*sign-in test\W*?:[ \t*_]*\w.{9,}", re.I | re.M)


def git(*args, ok=(0,)):
    result = subprocess.run(["git", *args], capture_output=True, text=True, errors="replace")
    if result.returncode not in ok:
        raise SystemExit(f"git {args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def sign_in_paths(line):
    """Return the sign-in and connect paths in a line, without a placeholder at the end."""
    paths = {re.sub(r"(?:/|/\{[^/]*)+$", "", path) for path in ROUTE.findall(line)}
    return {path for path in paths if any(SIGN_IN.fullmatch(part) for part in path.lower().split("/"))}


def files_naming(ref, path):
    """List the files at a commit that name this path. A `{placeholder}` stands for any name."""
    pattern = "/".join(r"[^/\s]+" if part.startswith("{") else re.escape(part) for part in path.split("/"))
    found = git("grep", "-lzP", rf"(?<![\w/-]){pattern}(?![\w-]|/\w)", ref, "--", ok=(0, 1))
    return [name.split(":", 1)[1] for name in found.split("\0") if name]


def added_paths(base, head):
    """Map each sign-in path that is new in this change to the file that adds it."""
    added = {}
    for name in git("diff", "--no-renames", "--diff-filter=AM", "--name-only", "-z", base, head).split("\0"):
        if PurePosixPath(name).suffix not in SOURCE or TEST_FILE.search(name):
            continue
        for line in git("diff", "--no-renames", "-U0", base, head, "--", name).splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                for path in sign_in_paths(line):
                    added.setdefault(path, name)
    return {path: name for path, name in added.items() if not files_naming(base, path)}


def check(base, head, body):
    # Compare with the merge base, so that work already on main is not blamed here.
    added = added_paths(git("merge-base", base, head).strip(), head)
    untested = {path for path in added if not any(map(TEST_FILE.search, files_naming(head, path)))}
    if not untested and (not added or LIVE_CHECK.search(body)):
        return 0
    print("This change adds a sign-in or connect path:", file=sys.stderr)
    for path, name in sorted(added.items()):
        print(f"  {path} in {name}{' (no test names it)' if path in untested else ''}", file=sys.stderr)
    print(
        "1. Add a test that uses the path.\n"
        "2. Add this line to the pull request text, then run this job again:\n"
        "   Sign-in test: <the live check that uses it after a release, or why none can>",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base")
    parser.add_argument("head")
    args = parser.parse_args()
    # The pull request text comes in on standard input.
    sys.exit(check(args.base, args.head, sys.stdin.read()))
