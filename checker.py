import json
from pathlib import Path

from parser import version_to_tuple

ADVISORIES_FILE = Path(__file__).parent / "advisories.json"


def load_advisories():
    return json.loads(ADVISORIES_FILE.read_text(encoding="utf-8"))


def check(device, advisory):
    version = device["version_tuple"]
    branch = f"{version[0]}.{version[1]}"
    fixed = advisory["fixed"][device["product"]].get(branch)

    if fixed is None:
        return "UNKNOWN", f"No data for release {branch}, check manually"
    if fixed == "not affected":
        return "NOT AFFECTED", "No action needed for this CVE"
    if fixed == "migrate":
        return "AFFECTED", f"No fix for release {branch}, migrate to a newer release"
    if version < version_to_tuple(fixed):
        return "AFFECTED", f"Upgrade to {fixed} or later to fix this CVE"
    return "FIXED", "No action needed for this CVE"
