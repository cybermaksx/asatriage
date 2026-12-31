import pytest

import online
from online import (
    OnlineError,
    get_advisories,
    get_for_device,
    get_platform,
    get_token,
    version_for_api,
)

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


@pytest.mark.parametrize("model, platform", [
    ("ASAv", "ASAV"),
    ("ISA-3000-2C2F", "ISA3000"),
    ("ASA5520", "ASA5500"),
    ("ASA5516", "ASA5500X"),
    ("ASA5555", "ASA5500X"),
    ("FPR4K-SM-12", "FPR4100"),
    ("FPR9K-SM-24", "FPR9000"),
    ("Cisco Firepower 2110", "FPR2100"),
    # No such platform in Cisco API, so there is no filter
    ("Cisco Firepower 4215", None),
    ("Cisco Firepower", None),
    (None, None),
])
def test_platform(model, platform):
    assert get_platform(model) == platform


FIRST = {"advisoryId": "cisco-sa-1"}
SECOND = {"advisoryId": "cisco-sa-2"}
NO_ID = {"advisoryTitle": "Advisory without id"}
ISA = {"product": "ASA", "version": "9.16(3)19", "model": "ISA-3000-2C2F"}


def fake_filter(monkeypatch, filtered_answer):
    def fake_send_request(url, data=None, headers=None):
        if "platformAlias=ISA3000" in url:
            if isinstance(filtered_answer, Exception):
                raise filtered_answer
            return filtered_answer
        return {"advisories": [FIRST, SECOND, NO_ID]}

    monkeypatch.setattr(online, "send_request", fake_send_request)


def test_filtered_out_advisories_are_not_lost(monkeypatch):
    fake_filter(monkeypatch, {"advisories": [FIRST]})
    assert get_for_device(ISA, "token") == ([FIRST], [SECOND, NO_ID], "ISA3000")


@pytest.mark.parametrize("filtered_answer", [{"advisories": []}, OnlineError("HTTP 404")])
def test_everything_is_shown_when_filter_fails(monkeypatch, filtered_answer):
    fake_filter(monkeypatch, filtered_answer)
    assert get_for_device(ISA, "token") == ([FIRST, SECOND, NO_ID], [], None)


def test_unknown_model_has_no_filter(monkeypatch):
    fake_filter(monkeypatch, {"advisories": [FIRST]})
    device = {**ISA, "model": "Cisco Firepower 4215"}
    assert get_for_device(device, "token") == ([FIRST, SECOND, NO_ID], [], None)


def test_pause_between_requests(monkeypatch):
    pauses = []
    clock = iter([100.0, 100.3, 101.1, 110.0, 110.0])
    monkeypatch.setattr(online, "last_request", None)
    monkeypatch.setattr(online.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(online.time, "sleep", pauses.append)

    online.wait_for_limit()  # first request: no pause
    online.wait_for_limit()  # 0.3 seconds later: must wait
    online.wait_for_limit()  # much later: no pause
    assert pauses == [pytest.approx(0.8)]
