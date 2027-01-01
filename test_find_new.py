import json

import pytest

import find_new
import online
from online import OnlineError

KNOWN = [
    {"cve": "CVE-2026-1", "url": "https://example.com/cisco-sa-known"},
    {"cve": "CVE-2026-2, CVE-2026-3", "url": "https://example.com/other-page"},
]
ASA = "Cisco Adaptive Security Appliance (ASA) Software 9.16.1"


def advisory(**changes):
    data = {
        "advisoryId": "cisco-sa-new",
        "advisoryTitle": "Cisco Something Vulnerability",
        "cves": ["CVE-2026-99"],
        "cvssBaseScore": "8.6",
        "sir": "High",
        "productNames": [ASA],
    }
    return {**data, **changes}


def fake_pages(monkeypatch, pages):
    urls = []

    def fake_send_request(url, data=None, headers=None):
        urls.append(url)
        answer = pages[len(urls) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(online, "send_request", fake_send_request)
    return urls


@pytest.mark.parametrize("products, title, expected", [
    ([ASA], "Cisco Something", True),
    ("Cisco Secure Firewall Threat Defense (FTD) Software", "Cisco Something", True),
    (["Cisco IOS XE Software"], "Cisco Secure Firewall ASA Denial of Service", True),
    (["Cisco IOS XE Software"], "Cisco IOS XE Something", False),
    (["Cisco NASA Tool"], "Cisco Something", False),
])
def test_is_firewall(products, title, expected):
    assert find_new.is_firewall(advisory(productNames=products, advisoryTitle=title)) is expected


@pytest.mark.parametrize("changes, expected", [
    ({"advisoryId": "cisco-sa-known"}, True),
    ({"cves": ["CVE-2026-2", "CVE-2026-3"]}, True),
    ({"cves": ["CVE-2026-2", "CVE-2026-4"]}, False),
    ({"cves": ["CVE-2026-22"]}, False),
    ({"cves": []}, False),
    ({"cves": None, "advisoryId": None}, False),
])
def test_is_known(changes, expected):
    assert find_new.is_known(advisory(**changes), KNOWN) is expected


def test_select_new():
    high = advisory()
    critical = advisory(sir="Critical", cvssBaseScore="10.0")
    no_severity = advisory(sir=None)
    published = [
        high,
        critical,
        no_severity,
        advisory(sir="Medium"),
        advisory(advisoryId="cisco-sa-known"),
        advisory(productNames=["Cisco IOS XE Software"]),
    ]
    assert find_new.select_new(published, KNOWN) == ([no_severity, critical, high], 5)


def test_missing_product_names_is_an_error():
    with pytest.raises(OnlineError):
        find_new.select_new([advisory(productNames=None)], KNOWN)


def test_all_pages_are_read(monkeypatch):
    monkeypatch.setattr(online, "PAGE_SIZE", 2)
    urls = fake_pages(monkeypatch, [{"advisories": [1, 2]}, {"advisories": [3]}])
    assert find_new.get_published("token", 30) == [1, 2, 3]
    assert "pageIndex=1" in urls[0]
    assert "pageIndex=2" in urls[1]


def test_no_data_is_an_empty_list(monkeypatch):
    fake_pages(monkeypatch, [OnlineError('HTTP 404: {"errorCode": "NO_DATA_FOUND"}')])
    assert find_new.get_published("token", 30) == []


@pytest.mark.parametrize("answer", [OnlineError("HTTP 403: Developer Inactive"), {}, []])
def test_real_errors_are_not_hidden(monkeypatch, answer):
    fake_pages(monkeypatch, [answer])
    with pytest.raises(OnlineError):
        find_new.get_published("token", 30)


def test_issues_are_not_duplicated(monkeypatch):
    old = advisory(advisoryId="cisco-sa-old")
    calls = []

    def fake_gh(*args):
        calls.append(args)
        if args[:2] == ("issue", "list"):
            return json.dumps([{"body": find_new.issue_body(old)}])
        return "https://github.com/example/issues/1\n"

    monkeypatch.setattr(find_new, "run_gh", fake_gh)
    find_new.create_issues([old, advisory()])

    created = [call for call in calls if call[:2] == ("issue", "create")]
    assert len(created) == 1
    assert "cisco-sa-new" in created[0][-1]


def test_main_does_not_create_issues_by_default(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["find_new.py"])
    monkeypatch.setattr(online, "get_token", lambda: "token")
    monkeypatch.setattr(find_new, "get_published", lambda token, days: [advisory()])
    monkeypatch.setattr(find_new, "create_issues", lambda new: pytest.fail("must not run"))
    assert find_new.main() == 0
    assert "New Critical and High: 1" in capsys.readouterr().out


def test_main_reports_an_error(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["find_new.py"])
    monkeypatch.delenv("CISCO_CLIENT_ID", raising=False)
    assert find_new.main() == 1
    assert "CISCO_CLIENT_ID" in capsys.readouterr().err
