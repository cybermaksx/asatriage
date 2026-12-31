import pytest

import online
from online import OnlineError, get_advisories, get_token, version_for_api

DEVICE = {"product": "ASA", "version": "9.16(3)19"}


def fake_answer(monkeypatch, answer):
    calls = []

    def fake_send_request(url, data=None, headers=None):
        calls.append({"url": url, "data": data, "headers": headers})
        return answer

    monkeypatch.setattr(online, "send_request", fake_send_request)
    return calls


def test_version_uses_dots():
    assert version_for_api("9.16(3)19") == "9.16.3.19"
    assert version_for_api("8.4(1)") == "8.4.1"
    assert version_for_api("7.4.2.4") == "7.4.2.4"


def test_request_and_sorting(monkeypatch):
    low = {"cves": ["CVE-1"], "cvssBaseScore": "5.3"}
    high = {"cves": ["CVE-2"], "cvssBaseScore": "10.0"}
    calls = fake_answer(monkeypatch, {"advisories": [low, high]})

    assert get_advisories(DEVICE, "secret-token") == [high, low]
    assert "/OSType/asa?version=9.16.3.19&" in calls[0]["url"]
    assert calls[0]["headers"]["Authorization"] == "Bearer secret-token"


@pytest.mark.parametrize("answer", [
    {},
    [],
    {"errorCode": "NO_DATA_FOUND", "errorMessage": "No data found"},
    {"advisories": None},
])
def test_bad_answer_is_an_error(monkeypatch, answer):
    fake_answer(monkeypatch, answer)
    with pytest.raises(OnlineError):
        get_advisories(DEVICE, "token")


def test_token_needs_credentials(monkeypatch):
    monkeypatch.delenv("CISCO_CLIENT_ID", raising=False)
    monkeypatch.delenv("CISCO_CLIENT_SECRET", raising=False)
    with pytest.raises(OnlineError):
        get_token()


def test_secret_is_not_in_url(monkeypatch):
    monkeypatch.setenv("CISCO_CLIENT_ID", "my-id")
    monkeypatch.setenv("CISCO_CLIENT_SECRET", "my-secret")
    calls = fake_answer(monkeypatch, {"access_token": "abc"})

    assert get_token() == "abc"
    assert "my-secret" not in calls[0]["url"]
    assert b"my-secret" in calls[0]["data"]
