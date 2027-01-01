import argparse
import json
import re
import subprocess
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone

import online
from checker import load_advisories

API_URL = "https://apix.cisco.com/security/advisories/v2/all/firstpublished"
PRODUCTS = r"Adaptive Security Appliance|Threat Defense|\bASA\b|\bFTD\b"
SEVERITIES = ["Critical", "High"]
LABEL = "new-advisory"


def get_published(token, days):
    """Return all Cisco advisories first published in the last days."""
    today = datetime.now(timezone.utc).date()
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    advisories = []
    page = 1
    while True:
        query = urllib.parse.urlencode({
            "startDate": today - timedelta(days=days),
            "endDate": today,
            "productNames": "true",
            "pageIndex": page,
            "pageSize": online.PAGE_SIZE,
        })
        try:
            answer = online.send_request(f"{API_URL}?{query}", headers=headers)
        except online.OnlineError as error:
            # Cisco answers with an error when there is nothing to show
            if "NO_DATA_FOUND" in str(error):
                return advisories
            if page > 1 and "INVALID_PAGEINDEX" in str(error):
                return advisories
            raise

        if not isinstance(answer, dict) or not isinstance(answer.get("advisories"), list):
            raise online.OnlineError(f"No advisory list in the answer: {str(answer)[:200]}")
        advisories += answer["advisories"]
        if len(answer["advisories"]) < online.PAGE_SIZE:
            return advisories
        page += 1


def is_firewall(advisory):
    text = f"{advisory.get('productNames')} {advisory.get('advisoryTitle')}"
    return re.search(PRODUCTS, text) is not None


def is_known(advisory, known):
    """Check if advisories.json already has this advisory."""
    advisory_id = advisory.get("advisoryId")
    if advisory_id and any(advisory_id in item["url"] for item in known):
        return True
    known_cves = set()
    for item in known:
        known_cves.update(re.findall(r"CVE-\d+-\d+", item["cve"]))
    cves = set(advisory.get("cves") or [])
    return bool(cves) and cves <= known_cves


def select_new(published, known):
    """Return (new Critical and High advisories, number of ASA/FTD advisories)."""
    # Without product names every advisory would be skipped silently
    if published and not any(advisory.get("productNames") for advisory in published):
        raise online.OnlineError("Cisco API did not return product names")

    firewall = [advisory for advisory in published if is_firewall(advisory)]
    new = [
        advisory for advisory in firewall
        # Unknown severity is kept, it must not be lost
        if (advisory.get("sir") in SEVERITIES or advisory.get("sir") not in online.SEVERITIES)
        and not is_known(advisory, known)
    ]
    return sorted(new, key=online.sort_key), len(firewall)


def issue_title(advisory):
    return f"[{advisory.get('sir') or 'Unknown'}] {advisory.get('advisoryTitle') or advisory.get('advisoryId')}"


def issue_body(advisory):
    return f"""Cisco published a new ASA/FTD advisory that is not in `advisories.json`.

- **Advisory:** {advisory.get('advisoryId')}
- **CVE:** {', '.join(advisory.get('cves') or []) or 'not assigned'}
- **Severity:** {advisory.get('sir')}, CVSS {advisory.get('cvssBaseScore')}
- **First published:** {advisory.get('firstPublished')}
- **Link:** {advisory.get('publicationUrl')}

### To do

- [ ] Read the advisory and check that it affects ASA or FTD
- [ ] Add the fixed versions to `advisories.json`
- [ ] Check if it is exploited: advisory text and the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [ ] Add the commands that check the configuration
- [ ] Run the tests and update the table in `README.md`
"""


def run_gh(*args):
    result = subprocess.run(["gh", *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise online.OnlineError(f"gh failed: {result.stderr.strip()}")
    return result.stdout


def create_issues(advisories):
    run_gh("label", "create", LABEL, "--force", "--color", "d73a4a",
           "--description", "New Cisco advisory to add")
    # Closed issues count too, so a closed one is not opened again
    issues = json.loads(run_gh("issue", "list", "--label", LABEL, "--state", "all",
                               "--limit", "1000", "--json", "body"))
    bodies = "\n".join(issue["body"] for issue in issues)

    for advisory in advisories:
        if f"{advisory.get('advisoryId')}\n" in bodies.replace("\r\n", "\n"):
            print(f"Issue already exists: {advisory.get('advisoryId')}")
            continue
        url = run_gh("issue", "create", "--label", LABEL,
                     "--title", issue_title(advisory), "--body", issue_body(advisory))
        print(f"Issue created: {url.strip()}")


def main():
    arguments = argparse.ArgumentParser(
        description="Find new Critical and High ASA/FTD advisories that are not in advisories.json")
    arguments.add_argument("--days", type=int, default=30, help="how many days to look back")
    arguments.add_argument("--create-issues", action="store_true", help="open GitHub issues")
    options = arguments.parse_args()

    try:
        published = get_published(online.get_token(), options.days)
        new, firewall_count = select_new(published, load_advisories())
        print(f"Cisco advisories in the last {options.days} days: {len(published)}")
        print(f"For ASA or FTD: {firewall_count}")
        print(f"New Critical and High: {len(new)}")
        for advisory in new:
            print(f"\n{issue_title(advisory)}")
            print(f"  {', '.join(advisory.get('cves') or []) or 'no CVE'}, CVSS {advisory.get('cvssBaseScore')}")
            print(f"  {advisory.get('publicationUrl')}")
        if options.create_issues and new:
            print()
            create_issues(new)
    except online.OnlineError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
