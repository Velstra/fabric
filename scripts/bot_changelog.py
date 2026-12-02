#!/usr/bin/env python3
"""Cut the changelog for a release pull request (velstra[bot], docs/bot.md).

The same file lives in sentinel, fabric, wren and cloud; keep the copies
identical. It edits text only and never commits, tags or signs.

    python3 scripts/bot_changelog.py VERSION [--keep-unreleased] [--date YYYY-MM-DD]
                                             [--release-notes PRODUCT]

* With an `## [Unreleased]` section that has entries, that section becomes
  `## [VERSION]` (dated with --date). --keep-unreleased puts a fresh, empty
  `## [Unreleased]` above it.
* Without entries (or without the section), a `## [VERSION]` skeleton with
  empty Security/Fixed/Changed headings is inserted for the maintainer to fill.
* A version that already has its section is left alone (the job is
  idempotent); a version that is not newer than the newest one is refused.
* --release-notes PRODUCT (Sentinel only) also writes the operator-facing
  docs/src/release-notes-VERSION.md skeleton, links it from
  docs/src/SUMMARY.md and from the changelog section.
"""

import argparse
import datetime
from pathlib import Path
import re
import sys

VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-rc\.(0|[1-9][0-9]*))?$")
SECTION = re.compile(r"^## \[([^\]]+)\][^\n]*$", re.MULTILINE)
SKELETON = "### Security\n\n### Fixed\n\n### Changed\n"


def version_key(value: str) -> tuple:
    match = VERSION.fullmatch(value)
    if not match:
        raise ValueError(f"not a release version: {value!r}")
    major, minor, patch, rc = match.groups()
    # A final release sorts after every candidate of the same version.
    return int(major), int(minor), int(patch), int(rc) if rc is not None else float("inf")


def cut(text: str, version: str, *, keep_unreleased: bool = False, date: str | None = None,
        notes_link: str | None = None) -> str:
    version_key(version)
    sections = list(SECTION.finditer(text))
    names = [match.group(1) for match in sections]
    if version in names:
        return text
    released = [name for name in names if VERSION.fullmatch(name)]
    if released and version_key(version) <= max(version_key(name) for name in released):
        raise ValueError(f"{version} is not newer than {max(released, key=version_key)}")
    if names.count("Unreleased") > 1:
        raise ValueError("more than one [Unreleased] section")

    heading = f"## [{version}]" + (f" — {date}" if date else "")
    lead = f"{notes_link}\n\n" if notes_link else ""
    fresh = "## [Unreleased]\n\n" if keep_unreleased else ""

    if "Unreleased" in names:
        index = names.index("Unreleased")
        start = sections[index].start()
        body_start = sections[index].end()
        end = sections[index + 1].start() if index + 1 < len(sections) else len(text)
        body = text[body_start:end].strip("\n")
        content = (body + "\n") if body.strip() else SKELETON
        return text[:start] + fresh + heading + "\n\n" + lead + content + "\n" + text[end:].lstrip("\n")

    start = sections[0].start() if sections else len(text)
    prefix = text[:start].rstrip("\n") + "\n\n" if text[:start].strip() else ""
    rest = text[start:]
    return prefix + fresh + heading + "\n\n" + lead + SKELETON + ("\n" + rest if rest else "")


def notes_skeleton(product: str, version: str) -> str:
    return (
        f"# {product} {version} release notes\n\n"
        "<!-- velstra[bot] wrote this skeleton: replace every comment before the release. -->\n"
        "<!-- One paragraph: what kind of release this is and what it closes. -->\n\n"
        "Everything that changed is listed in the\n"
        f"[changelog](https://github.com/Velstra/{product.lower()}/blob/main/CHANGELOG.md); this page\n"
        "says what an operator has to know **before** upgrading.\n\n"
        "## Before you upgrade\n\n"
        "<!-- Steps an operator must take first, or state that there are none. -->\n\n"
        "## Known limitations\n\n"
        "<!-- What this release does not fix, with the planned release. -->\n"
    )


def add_release_notes(root: Path, product: str, version: str) -> str:
    """Create the notes page and its SUMMARY entry; return the changelog link line."""
    name = f"release-notes-{version}.md"
    page = root / "docs/src" / name
    if not page.exists():
        page.write_text(notes_skeleton(product, version))
    summary = root / "docs/src/SUMMARY.md"
    text = summary.read_text()
    entry = f"[Release notes {version}]({name})"
    if entry not in text:
        first = re.search(r"^\[Release notes [^\]]+\]\(release-notes-[^)]+\.md\)$", text, re.MULTILINE)
        if first:
            text = text[:first.start()] + entry + "\n" + text[first.start():]
        else:
            intro = re.search(r"^\[[^\]]+\]\([^)]+\.md\)$", text, re.MULTILINE)
            if not intro:
                raise ValueError("docs/src/SUMMARY.md has no prefix chapter to follow")
            text = text[:intro.end()] + "\n" + entry + text[intro.end():]
        summary.write_text(text)
    return (f"See the [{version} release notes](docs/src/{name}) for what to do before "
            "upgrading.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("version")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--keep-unreleased", action="store_true")
    parser.add_argument("--date", help="YYYY-MM-DD for the section heading")
    parser.add_argument("--release-notes", metavar="PRODUCT")
    args = parser.parse_args(argv)
    try:
        if args.date:
            datetime.date.fromisoformat(args.date)
        version_key(args.version)
        link = add_release_notes(args.root, args.release_notes, args.version) if args.release_notes else None
        changelog = args.root / "CHANGELOG.md"
        changelog.write_text(cut(changelog.read_text(), args.version, keep_unreleased=args.keep_unreleased,
                                 date=args.date, notes_link=link))
    except (OSError, ValueError) as error:
        print(f"changelog: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
