"""Print the CHANGELOG section for one version (used by the release workflow)."""

import re
import sys
from pathlib import Path


def notes_for(version: str, changelog: str) -> str:
    pattern = rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)"
    match = re.search(pattern, changelog, flags=re.MULTILINE | re.DOTALL)
    if not match:
        raise SystemExit(f"No CHANGELOG entry for version {version}")
    return match.group(1).strip() + "\n"


if __name__ == "__main__":
    text = Path("CHANGELOG.md").read_text(encoding="utf-8")
    sys.stdout.write(notes_for(sys.argv[1], text))
