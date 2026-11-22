#!/usr/bin/env python3
"""Fail if a direct dependency is held below its newest release.

Usage: scripts/check_held_back.py

Runs `cargo update --dry-run --verbose` and reads the lines
`Unchanged <name> v<locked> (available: v<newer>)`, which cargo prints for a
package that a fresh resolution still cannot move forward. Only direct
dependencies of workspace crates count. Names listed in
`scripts/held_back_allow.txt` are reported but do not fail the check; an entry
there that is no longer held back fails it, so the list cannot go stale.
"""

import json
import pathlib
import re
import subprocess
import sys

ALLOW_FILE = pathlib.Path(__file__).with_name("held_back_allow.txt")
UNCHANGED = re.compile(r"^\s*Unchanged (\S+) v(\S+) \(available: v([^)]+)\)")


def parse_unchanged(text):
    """Map package name to (locked, available) from cargo's verbose output."""
    held = {}
    for line in text.splitlines():
        m = UNCHANGED.match(line)
        if m:
            held[m.group(1)] = (m.group(2), m.group(3))
    return held


def parse_allow(text):
    """Names from the allow file: one per line, `#` starts a comment."""
    names = set()
    for line in text.splitlines():
        name = line.split("#", 1)[0].strip()
        if name:
            names.add(name)
    return names


def direct_dependencies():
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return {
        dep["name"]
        for package in json.loads(out)["packages"]
        for dep in package["dependencies"]
        if dep.get("source") is not None
    }


def main():
    update = subprocess.run(
        ["cargo", "update", "--dry-run", "--verbose"],
        capture_output=True,
        text=True,
    )
    if update.returncode != 0:
        sys.stderr.write(update.stderr)
        return update.returncode

    direct = direct_dependencies()
    held = {n: v for n, v in parse_unchanged(update.stderr + update.stdout).items() if n in direct}
    allow = parse_allow(ALLOW_FILE.read_text()) if ALLOW_FILE.exists() else set()

    failed = False
    for name, (locked, available) in sorted(held.items()):
        if name in allow:
            print(f"allowed: {name} {locked} (available: {available})")
        else:
            print(f"held back: {name} {locked} (available: {available})")
            failed = True
    for name in sorted(allow - held.keys()):
        print(f"stale allow entry: {name} is not held back")
        failed = True

    if failed:
        print(f"Raise the requirement in Cargo.toml, or list the crate in {ALLOW_FILE.name} with a reason.")
        return 1
    print(f"{len(direct)} direct dependencies, none held back")
    return 0


if __name__ == "__main__":
    sys.exit(main())
