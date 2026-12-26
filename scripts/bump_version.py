#!/usr/bin/env python3
"""Bump the workspace version and date the changelog: bump_version.py major|minor|patch"""
import datetime
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LEVELS = ("major", "minor", "patch")


def replace(path, old, new, minimum=1):
    text = path.read_text(encoding="utf-8")
    if text.count(old) < minimum:
        sys.exit(f"{path.name}: {old!r} not found")
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in LEVELS:
        sys.exit(__doc__)
    manifest = ROOT / "Cargo.toml"
    found = re.search(
        r'\[workspace\.package\]\nversion = "(\d+)\.(\d+)\.(\d+)"',
        manifest.read_text(encoding="utf-8"),
    )
    if not found:
        sys.exit("workspace version not found")
    parts = [int(n) for n in found.groups()]
    old = ".".join(map(str, parts))
    index = LEVELS.index(sys.argv[1])
    parts = parts[:index] + [parts[index] + 1] + [0] * (2 - index)
    new = ".".join(map(str, parts))

    changelog = ROOT / "CHANGELOG.md"
    unreleased = changelog.read_text(encoding="utf-8").split("## Unreleased\n", 1)
    if len(unreleased) != 2 or not unreleased[1].split("\n## ", 1)[0].strip():
        sys.exit("CHANGELOG.md has nothing under 'Unreleased'")
    today = datetime.date.today().isoformat()
    replace(changelog, "## Unreleased\n", f"## Unreleased\n\n## {new} - {today}\n")

    # The workspace version, then the requirement of each internal crate.
    replace(manifest, f'[workspace.package]\nversion = "{old}"', f'[workspace.package]\nversion = "{new}"')
    text = manifest.read_text(encoding="utf-8")
    text = re.sub(rf'(path = "crates/[^"]+", version = )"{re.escape(old)}"', rf'\g<1>"{new}"', text)
    manifest.write_text(text, encoding="utf-8", newline="\n")

    # The desktop application is its own workspace, released with the same version.
    desktop = ROOT / "apps" / "desktop"
    replace(desktop / "package.json", f'"version": "{old}"', f'"version": "{new}"')
    replace(desktop / "src-tauri" / "Cargo.toml", f'\nversion = "{old}"\nedition', f'\nversion = "{new}"\nedition')
    lock = desktop / "package-lock.json"
    # The project itself is the only entry named "octetry-desktop": twice, at the top.
    entry = f'"name": "octetry-desktop",\n{{}}"version": "{old}"'
    for indent in ("  ", "      "):
        replace(lock, entry.format(indent), entry.format(indent).replace(old, new))
    for directory in (ROOT, ROOT / "fuzz", desktop / "src-tauri"):
        subprocess.run(["cargo", "update", "--workspace", "--quiet"], cwd=directory, check=True)
    print(new)


if __name__ == "__main__":
    main()
