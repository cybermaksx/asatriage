import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
API_URL = "https://apix.cisco.com/security/advisories/v2/OSType"
PAGE_SIZE = 100
SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]


class OnlineError(Exception):
    pass


def send_request(url, data=None, headers=None):
    request = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        details = error.read().decode("utf-8", errors="replace")[:200]
        raise OnlineError(f"Cisco API returned HTTP {error.code}: {details}")
    except OSError as error:
        raise OnlineError(f"Cannot connect to Cisco API: {error}")
    except ValueError:
        raise OnlineError("Cisco API returned an invalid response")


def get_token():
    client_id = os.environ.get("CISCO_CLIENT_ID")
    client_secret = os.environ.get("CISCO_CLIENT_SECRET")
    if not client_id or not client_secret:
        raise OnlineError("Set CISCO_CLIENT_ID and CISCO_CLIENT_SECRET first")

    form = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }).encode()
    answer = send_request(TOKEN_URL, data=form)
    if "access_token" not in answer:
        raise OnlineError("Cisco API did not return a token")
    return answer["access_token"]


def version_for_api(version):
    # Cisco API uses dots: 9.16(3)19 -> 9.16.3.19
    return ".".join(re.findall(r"\d+", version))


def get_advisories(device, token):
    query = urllib.parse.urlencode({
        "version": version_for_api(device["version"]),
        "pageSize": PAGE_SIZE,
    })
    url = f"{API_URL}/{device['product'].lower()}?{query}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    answer = send_request(url, headers=headers)

    # An error or an unexpected answer must never look like "no problems"
    if not isinstance(answer, dict) or not isinstance(answer.get("advisories"), list):
        raise OnlineError(f"No advisory list in the answer: {str(answer)[:200]}")
    return sorted(answer["advisories"], key=sort_key)


def sort_key(advisory):
    # Most severe first, then highest CVSS. Unknown severity goes to the top
    severity = advisory.get("sir")
    rank = SEVERITIES.index(severity) if severity in SEVERITIES else -1
    return rank, -get_score(advisory)


def get_score(advisory):
    try:
        return float(advisory.get("cvssBaseScore"))
    except (TypeError, ValueError):
        return 0.0
