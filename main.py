import argparse
from collections import Counter
from pathlib import Path

from checker import check, load_advisories, recommend
from online import PAGE_SIZE, OnlineError, get_for_device, get_score, get_token
from parser import parse_show_version

LESS_URGENT = ("Medium", "Low", "Informational")


def get_files(path):
    if path.is_dir():
        return sorted(path.glob("*.txt"))
    return [path]


def print_device(name, device):
    print(f"\n=== {name} ===")
    print(f"{device['product']} {device['version']}, model: {device['model']}, serial: {device['serial']}")


def as_list(value):
    # Cisco API may return a list, a single string or nothing
    if isinstance(value, list):
        return value
    return [value] if value else []


def short_cves(advisory):
    cves = as_list(advisory.get("cves"))
    text = ", ".join(cves[:3]) or "no CVE"
    if len(cves) > 3:
        text += f" (+{len(cves) - 3} more)"
    return text


def print_online_report(advisories, show_all, title="Advisories"):
    counts = Counter(advisory.get("sir") or "Unknown" for advisory in advisories)
    summary = ", ".join(f"{severity}: {count}" for severity, count in counts.items())
    print(f"\n  {title}: {len(advisories)}" + (f" ({summary})" if summary else ""))
    if len(advisories) >= PAGE_SIZE:
        print("  WARNING: the list may be incomplete")

    hidden = 0
    for advisory in advisories:
        if advisory.get("sir") in LESS_URGENT and not show_all:
            hidden += 1
            continue
        print(f"\n  [{advisory.get('sir')}] CVSS {get_score(advisory)}  {short_cves(advisory)}")
        print(f"    {advisory.get('advisoryTitle')}")
        fixed = as_list(advisory.get("firstFixed"))
        if fixed:
            print(f"    Fixed in: {', '.join(fixed)}")
        print(f"    {advisory.get('publicationUrl')}")

    if hidden:
        print(f"\n  Hidden: {hidden} less urgent. Use --all to show them")


def print_offline_note(advisories):
    print(f"\nNOTE: offline mode checks only {len(advisories)} advisories:")
    for advisory in advisories:
        print(f"  {advisory['cve']}")
    print("Before an upgrade, check that your model supports the new version")
    print("The device may have other vulnerabilities. Use --online for more")


def print_online_note():
    print("\nNOTE: results are based on the software version and the model filter, if it is on")
    print("Some advisories may not apply to this configuration")
    print("Cisco API has only advisories published since January 2022")
    print("If there is no 'Fixed in' line, open the link to find the fixed version")


def print_report(device, advisories):
    print(f"\n  RECOMMENDED: {recommend(device, advisories)}")
    for advisory in advisories:
        status, action = check(device, advisory)
        print(f"\n  [{status}] {advisory['cve']} ({advisory['severity']}, CVSS {advisory['cvss']})")
        print(f"  Action: {action}")

        if status == "AFFECTED":
            if advisory["exploited"]:
                print("  Urgent: exploited in real attacks")
            if advisory["config_check"]:
                print("  Check the configuration:")
                for command in advisory["config_check"]:
                    print(f"    {command}")
            else:
                print("  Affected regardless of the configuration")
            print(f"  Details: {advisory['url']}")


def main():
    args = argparse.ArgumentParser(description="Check Cisco ASA/FTD devices for known CVEs")
    args.add_argument("path", type=Path, help="show version file, or a folder with .txt files")
    args.add_argument("--online", action="store_true", help="get all advisories from Cisco openVuln API")
    args.add_argument("--all", action="store_true", help="with --online: also show less urgent advisories")
    options = args.parse_args()
    path = options.path

    if not path.exists():
        args.error(f"not found: {path}")
    files = get_files(path)
    if not files:
        args.error(f"no .txt files in folder: {path}")

    advisories = load_advisories()
    if options.online:
        try:
            token = get_token()
        except OnlineError as error:
            args.error(str(error))

    for file in files:
        try:
            device = parse_show_version(file.read_text(encoding="utf-8"))
        except ValueError as error:
            print(f"\n=== {file.name} ===\n  [ERROR] {error}")
            continue

        print_device(file.name, device)
        if options.online:
            try:
                advisories, others, platform = get_for_device(device, token)
                print(f"  Model filter: {platform or 'off'}")
                print_online_report(advisories, options.all)
                if others:
                    print_online_report(others, options.all, "Not confirmed for this model, check manually")
            except OnlineError as error:
                print(f"  [ERROR] {error}")
        else:
            print_report(device, advisories)

    if options.online:
        print_online_note()
    else:
        print_offline_note(advisories)


if __name__ == "__main__":
    main()
