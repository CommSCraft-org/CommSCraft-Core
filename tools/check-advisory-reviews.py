#!/usr/bin/env python3
"""Every ignored RustSec advisory carries a date by which it is looked at again.

Shared with CommSCraft Connect (scripts/check_advisory_reviews.py there): keep both the same.

`deny.toml` (cargo deny) and, where present, `.cargo/audit.toml` (cargo audit) may ignore
advisories – so far only notices of unmaintained crates, each with its reason and the condition
under which the entry goes. Each entry also needs a line `# review by YYYY-MM-DD` in the comment
block before it (or on its own line), at most a year ahead; the check fails once that date has
passed, so an exception cannot stay without being looked at again.

Run: python3 -I tools/check-advisory-reviews.py
"""

import datetime
import pathlib
import re
import sys
import tomllib

FILES = [".cargo/audit.toml", "deny.toml"]
# An ignored advisory by its ID (either quote) or, in cargo deny, by its crate.
ADVISORY = re.compile(r"""["'](RUSTSEC-\d{4}-\d{4})["']|\bcrate\s*=\s*["']([^"']+)["']""")
REVIEW = re.compile(r"#\s*review by (\d{4}-\d{2}-\d{2})\b")
MAX_AHEAD = datetime.timedelta(days=366)


def check(path: pathlib.Path, today: datetime.date) -> tuple[list[str], int]:
    """The problems of one file (entries without a review date, past or too far ahead) and how
    many entries it has."""
    problems = []
    count = 0
    review = None
    after_entry = False
    section = None
    in_ignore = False
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        # Only the list `ignore = [ … ]` of the section `[advisories]` holds exceptions (bans,
        # skips and the like elsewhere name crates too).
        header = re.match(r"\s*\[([^\[\]]+)\]\s*(#.*)?$", line)
        if header:
            section, in_ignore = header.group(1).strip(), False
        if section == "advisories" and re.match(r"\s*ignore\s*=\s*\[", line):
            in_ignore = True
        # A date may also stand just before the list, in the section's comment.
        if section != "advisories":
            continue
        # A comment after entries starts the next block: it needs a date of its own.
        if after_entry and line.strip().startswith("#"):
            review, after_entry = None, False
        found = REVIEW.search(line)
        if found:
            try:
                review = datetime.date.fromisoformat(found.group(1))
            except ValueError:
                problems.append(f"{path}:{number}: not a date: {found.group(1)}")
                review = None
        # The entries of the line itself, also before a trailing review comment.
        for match in ADVISORY.finditer(line.split("#", 1)[0] if in_ignore else ""):
            advisory = match.group(1) or f"crate {match.group(2)}"
            count += 1
            after_entry = True
            if review is None:
                problems.append(f"{path}:{number}: {advisory} has no '# review by YYYY-MM-DD'")
            elif review < today:
                problems.append(f"{path}:{number}: {advisory}: review was due on {review}")
            elif review - today > MAX_AHEAD:
                problems.append(f"{path}:{number}: {advisory}: review {review} is more than a year ahead")
        # A date covers the entries up to the next blank line or the end of the list.
        if not line.strip() or line.strip().startswith("]"):
            review, after_entry = None, False
        # The list ends with the line whose code ends in its closing bracket.
        if line.split("#", 1)[0].rstrip().endswith("]"):
            in_ignore = False
    # Every entry the tools read must have been seen here, whatever its form.
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    listed = len(data.get("advisories", {}).get("ignore", []))
    if listed != count:
        problems.append(f"{path}: {listed} ignored advisories, but only {count} in a form this check reads")
    return problems, count


def main() -> int:
    today = datetime.date.today()
    problems = []
    count = 0
    for name in FILES:
        path = pathlib.Path(name)
        if path.exists():
            found, n = check(path, today)
            problems += found
            count += n
    for p in problems:
        print(p)
    if problems:
        return 1
    print(f"advisory exceptions: {count} with a review date ahead")
    return 0


if __name__ == "__main__":
    sys.exit(main())
