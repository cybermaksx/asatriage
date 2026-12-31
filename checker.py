import json
from pathlib import Path

from parser import version_to_tuple

ADVISORIES_FILE = Path(__file__).parent / "advisories.json"
SPECIAL = ("migrate", "not affected", "hotfix")


def load_advisories():
    return json.loads(ADVISORIES_FILE.read_text(encoding="utf-8"))


def find_fixed(version, product, advisory):
    """Return the fixed version for this release, or None if there is no data."""
    fixed = advisory["fixed"][product]
    branch = f"{version[0]}.{version[1]}"
    if branch in fixed:
        return fixed[branch]

    # Cisco tables may have a row like "9.16 and earlier"
    oldest = advisory.get("and_earlier", {}).get(product)
    if oldest and version[:2] < version_to_tuple(oldest)[:2]:
        return fixed[oldest]
    return None


def newer_fixes(version, product, advisory):
    result = []
    for branch, fixed in advisory["fixed"][product].items():
        if fixed not in SPECIAL and version_to_tuple(branch)[:2] > version[:2]:
            result.append(fixed)
    return ", ".join(result) or "see details"


def is_affected_hotfix(version, product, advisory):
    # These builds have a higher number than the fixed version, but are still affected
    hotfixes = advisory.get("affected_hotfixes", {}).get(product, [])
    return version in [version_to_tuple(hotfix) for hotfix in hotfixes]


def check(device, advisory):
    version = device["version_tuple"]
    product = device["product"]
    branch = f"{version[0]}.{version[1]}"
    fixed = find_fixed(version, product, advisory)

    if fixed is None:
        return "UNKNOWN", f"No data for release {branch}, check manually"
    if fixed == "not affected":
        return "NOT AFFECTED", "No action needed for this CVE"

    if fixed == "migrate":
        action = f"No fix for release {branch}, migrate to one of: {newer_fixes(version, product, advisory)}"
    elif fixed == "hotfix":
        action = "Install the hotfix"
    elif version < version_to_tuple(fixed) or is_affected_hotfix(version, product, advisory):
        action = f"Upgrade to {fixed} or later to fix this CVE"
    else:
        return "FIXED", "No action needed for this CVE"

    note = advisory.get("notes", {}).get(product, {}).get(branch)
    if note:
        action += f". {note}"
    return "AFFECTED", action
