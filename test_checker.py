import re

import pytest

from checker import check, load_advisories
from parser import version_to_tuple

ADVISORIES = {advisory["cve"]: advisory for advisory in load_advisories()}
RCE = "CVE-2025-20333"
ACCESS = "CVE-2025-20362"


def run_check(product, version, cve):
    device = {"product": product, "version_tuple": version_to_tuple(version)}
    return check(device, ADVISORIES[cve])


@pytest.mark.parametrize("product, version, cve, expected", [
    # One build before the fix, the fix itself, one build after
    ("ASA", "9.16(4)84", RCE, "AFFECTED"),
    ("ASA", "9.16(4)85", RCE, "FIXED"),
    ("ASA", "9.16(4)86", RCE, "FIXED"),
    ("FTD", "7.4.2.3", RCE, "AFFECTED"),
    ("FTD", "7.4.2.4", RCE, "FIXED"),
    # Same version, different answer for each CVE
    ("ASA", "9.18(4)50", RCE, "FIXED"),
    ("ASA", "9.18(4)50", ACCESS, "AFFECTED"),
    ("ASA", "9.23(1)3", RCE, "NOT AFFECTED"),
    ("ASA", "9.23(1)3", ACCESS, "AFFECTED"),
    # No fix in this release
    ("FTD", "7.1.0", RCE, "AFFECTED"),
    # Releases missing from the data must never look safe
    ("ASA", "9.8(4)10", RCE, "UNKNOWN"),
    ("ASA", "9.99(1)", RCE, "UNKNOWN"),
])
def test_status(product, version, cve, expected):
    status, action = run_check(product, version, cve)
    assert status == expected


def test_action_names_the_fixed_version():
    status, action = run_check("ASA", "9.16(3)19", RCE)
    assert action == "Upgrade to 9.16(4)85 or later to fix this CVE"


def test_action_when_there_is_no_fix():
    status, action = run_check("FTD", "7.1.0", RCE)
    assert "migrate" in action


def test_advisory_data_is_valid():
    for advisory in ADVISORIES.values():
        for product in ("ASA", "FTD"):
            for branch, fixed in advisory["fixed"][product].items():
                if fixed in ("migrate", "not affected"):
                    continue
                # Catches typos: "9.16" must point to a 9.16 version
                assert re.fullmatch(r"\d+\.\d+(\(\d+\)\d*|\.\d+(\.\d+)?)", fixed)
                assert version_to_tuple(fixed)[:2] == version_to_tuple(branch)[:2]
