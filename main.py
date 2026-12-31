import argparse
from pathlib import Path

from checker import check, load_advisories
from online import PAGE_SIZE, OnlineError, get_advisories, get_score, get_token
from parser import parse_show_version


def get_files(path):
    if path.is_dir():
        return sorted(path.glob("*.txt"))
    return [path]


def print_device(name, device):
    print(f"\n=== {name} ===")
    print(f"{device['product']} {device['version']}, model: {device['model']}, serial: {device['serial']}")


def as_text(value):
    # Cisco API may return a list or a single string
    if isinstance(value, list):
        return ", ".join(value)
    return value


def print_online_report(advisories):
    print(f"\n  Advisories from Cisco: {len(advisories)}")
    if not advisories:
        print("  Cisco API covers only advisories published since January 2022")
    if len(advisories) >= PAGE_SIZE:
        print("  WARNING: the list may be incomplete")

    for advisory in advisories:
        print(f"\n  [{advisory.get('sir')}] {as_text(advisory.get('cves'))} (CVSS {get_score(advisory)})")
        print(f"  {advisory.get('advisoryTitle')}")
        print(f"  Fixed in: {as_text(advisory.get('firstFixed')) or 'see details'}")
        print(f"  Details: {advisory.get('publicationUrl')}")


def print_report(device, advisories):
    for advisory in advisories:
        status, action = check(device, advisory)
        print(f"\n  [{status}] {advisory['cve']} ({advisory['severity']}, CVSS {advisory['cvss']})")
        print(f"  Action: {action}")

        if status == "AFFECTED":
            if advisory["exploited"]:
                print("  Urgent: exploited in real attacks")
            print("  Check if VPN is enabled:")
            for command in advisory["config_check"]:
                print(f"    {command}")
            print(f"  Details: {advisory['url']}")


def main():
    args = argparse.ArgumentParser(description="Check Cisco ASA/FTD devices for known CVEs")
    args.add_argument("path", type=Path, help="show version file, or a folder with .txt files")
    args.add_argument("--online", action="store_true", help="get all advisories from Cisco openVuln API")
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
                print_online_report(get_advisories(device, token))
            except OnlineError as error:
                print(f"  [ERROR] {error}")
        else:
            print_report(device, advisories)


if __name__ == "__main__":
    main()
