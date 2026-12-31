import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
API_URL = "https://apix.cisco.com/security/advisories/v2/OSType"
PAGE_SIZE = 100
# Cisco limit: 5 requests per second and 60 per minute
REQUEST_INTERVAL = 1.1
last_request = None
SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]

# Model pattern -> platform name in Cisco API
PLATFORMS = [
    (r"ASAv", "ASAV"),
    (r"ISA-?3000", "ISA3000"),
    (r"ASA55(05|10|20|40|50|80)", "ASA5500"),
    (r"ASA55(06|08|12|15|16|25|45|55|85)", "ASA5500X"),
    (r"(FPR-|Firepower )1\d{3}", "FPR1000"),
    (r"(FPR-|Firepower )21\d\d", "FPR2100"),
    (r"(FPR-|Firepower )31\d\d|Secure Firewall 31\d\d", "FWL3100"),
    (r"FPR4K|(FPR-|Firepower )41\d\d", "FPR4100"),
    (r"FPR9K|(FPR-|Firepower )93\d\d", "FPR9000"),
]


class OnlineError(Exception):
    pass


def wait_for_limit():
    global last_request
    if last_request is not None:
        passed = time.monotonic() - last_request
        if passed < REQUEST_INTERVAL:
            time.sleep(REQUEST_INTERVAL - passed)
    last_request = time.monotonic()


def send_request(url, data=None, headers=None):
    wait_for_limit()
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


def get_platform(model):
    for pattern, platform in PLATFORMS:
        if re.search(pattern, model or ""):
            return platform
    return None


def get_for_device(device, token):
    """Return (advisories for this model, all other advisories, platform)."""
    everything = get_advisories(device, token)
    platform = get_platform(device["model"])
    if platform is None:
        return everything, [], None

    try:
        matched = get_advisories(device, token, platform)
    except OnlineError:
        matched = []
    if not matched:
        return everything, [], None

    # The Cisco filter can miss advisories, so the rest is returned too
    ids = {advisory.get("advisoryId") for advisory in matched} - {None}
    others = [advisory for advisory in everything if advisory.get("advisoryId") not in ids]
    return matched, others, platform


def get_advisories(device, token, platform=None):
    params = {
        "version": version_for_api(device["version"]),
        "pageSize": PAGE_SIZE,
    }
    if platform:
        params["platformAlias"] = platform
    query = urllib.parse.urlencode(params)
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
