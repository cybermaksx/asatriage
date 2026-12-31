import main
from online import sort_key


def advisory(severity, score, cves):
    return {
        "sir": severity,
        "cvssBaseScore": score,
        "cves": cves,
        "advisoryTitle": "Test title",
        "publicationUrl": "https://example.com",
    }


CRITICAL = advisory("Critical", "10.0", ["CVE-1"])
HIGH = advisory("High", "6.0", ["CVE-2", "CVE-3", "CVE-4", "CVE-5"])
MEDIUM = advisory("Medium", "6.8", ["CVE-6"])
UNKNOWN = advisory(None, None, ["CVE-7"])


def test_severity_is_more_important_than_cvss():
    result = sorted([MEDIUM, HIGH, CRITICAL, UNKNOWN], key=sort_key)
    assert result == [UNKNOWN, CRITICAL, HIGH, MEDIUM]


def test_short_report_hides_only_less_urgent(capsys):
    main.print_online_report([UNKNOWN, CRITICAL, HIGH, MEDIUM], show_all=False)
    output = capsys.readouterr().out
    assert "Advisories: 4 (Unknown: 1, Critical: 1, High: 1, Medium: 1)" in output
    assert "CVE-1" in output
    assert "CVE-2, CVE-3, CVE-4 (+1 more)" in output
    assert "CVE-7" in output
    assert "CVE-6" not in output
    assert "Hidden: 1" in output


def test_all_shows_everything(capsys):
    main.print_online_report([CRITICAL, MEDIUM], show_all=True)
    output = capsys.readouterr().out
    assert "CVE-6" in output
    assert "Hidden" not in output


def test_offline_note_names_checked_cves(capsys):
    main.print_offline_note([{"cve": "CVE-1"}, {"cve": "CVE-2"}])
    output = capsys.readouterr().out
    assert "only 2 advisories" in output
    assert "CVE-1" in output
    assert "CVE-2" in output
    assert "other vulnerabilities" in output
