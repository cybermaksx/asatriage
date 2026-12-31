import re

import pytest

from checker import SPECIAL, check, load_advisories, recommend
from parser import version_to_tuple

ADVISORIES = {advisory["cve"]: advisory for advisory in load_advisories()}
RCE = "CVE-2025-20333"
ACCESS = "CVE-2025-20362"
VPN_RCE = "CVE-2026-131524"
HARDENING = "CVE-2026-20329 to CVE-2026-20336"
SSL_VPN = "CVE-2026-131525, CVE-2026-131526, CVE-2026-131527, CVE-2026-131529"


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
    ("ASA", "9.17(1)", VPN_RCE, "UNKNOWN"),
    # Fixes from 2026
    ("ASA", "9.16(4)85", VPN_RCE, "AFFECTED"),
    ("ASA", "9.16(4)103", VPN_RCE, "FIXED"),
    ("ASA", "9.16(4)103", SSL_VPN, "AFFECTED"),
    ("FTD", "7.4.7", HARDENING, "AFFECTED"),
    ("FTD", "7.4.8", HARDENING, "FIXED"),
    ("FTD", "10.1.1", SSL_VPN, "AFFECTED"),
    # "9.16 and earlier"
    ("ASA", "8.4(1)", VPN_RCE, "AFFECTED"),
    ("FTD", "6.6.1", VPN_RCE, "AFFECTED"),
    # Affected hotfix has a higher number than the fixed version
    ("ASA", "9.18(4)94", VPN_RCE, "FIXED"),
    ("ASA", "9.18(4)135", VPN_RCE, "AFFECTED"),
    ("ASA", "9.20(4)235", SSL_VPN, "AFFECTED"),
])
def test_status(product, version, cve, expected):
    status, action = run_check(product, version, cve)
    assert status == expected


def test_action_names_the_fixed_version():
    status, action = run_check("ASA", "9.16(3)19", RCE)
    assert action == "Upgrade to 9.16(4)85 or later to fix this CVE"


def test_action_when_there_is_no_fix():
    status, action = run_check("ASA", "9.18(4)94", SSL_VPN)
    assert action == "No fix for release 9.18, migrate to one of: 9.20(4)54, 9.22(3)50, 9.24(10)3"


def test_action_has_hotfix_note():
    status, action = run_check("FTD", "7.4.8", SSL_VPN)
    assert "7.4.12-HZ-3" in action


def test_advisory_data_is_valid():
    for advisory in ADVISORIES.values():
        for product in ("ASA", "FTD"):
            for branch, fixed in advisory["fixed"][product].items():
                if fixed in SPECIAL:
                    continue
                # Catches typos: "9.16" must point to a 9.16 version
                assert re.fullmatch(r"\d+\.\d+(\(\d+\)\d*|\.\d+(\.\d+)?)", fixed)
                assert version_to_tuple(fixed)[:2] == version_to_tuple(branch)[:2]


@pytest.mark.parametrize("product, version, expected", [
    ("ASA", "9.16(3)19", "Upgrade to 9.20(4)54 (fixes all 5 advisories)"),
    ("ASA", "9.20(4)49", "Upgrade to 9.20(4)54 (fixes all 5 advisories)"),
    # Never recommend a downgrade
    ("ASA", "9.22(1)1", "Upgrade to 9.22(3)50 (fixes all 5 advisories)"),
    ("ASA", "9.20(4)54", "No upgrade needed for these advisories"),
    ("ASA", "9.24(10)3", "No known problems, but some advisories need a manual check"),
    ("FTD", "10.1.1", "No single version is confirmed for all advisories, see the actions below"),
])
def test_recommendation(product, version, expected):
    device = {"product": product, "version_tuple": version_to_tuple(version)}
    assert recommend(device, load_advisories()) == expected


def test_recommendation_says_when_version_is_not_released():
    device = {"product": "FTD", "version_tuple": version_to_tuple("7.1.0")}
    text = recommend(device, load_advisories())
    assert "7.4.13" in text
    assert "planned for January 2027" in text
