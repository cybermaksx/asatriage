import argparse
from pathlib import Path

from checker import check, load_advisories
from parser import parse_show_version


def get_files(path):
    if path.is_dir():
        return sorted(path.glob("*.txt"))
    return [path]


def print_report(name, device, advisories):
    print(f"\n=== {name} ===")
    print(f"{device['product']} {device['version']}, model: {device['model']}, serial: {device['serial']}")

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
    path = args.parse_args().path

    if not path.exists():
        args.error(f"not found: {path}")
    files = get_files(path)
    if not files:
        args.error(f"no .txt files in folder: {path}")

    advisories = load_advisories()
    for file in files:
        try:
            device = parse_show_version(file.read_text(encoding="utf-8"))
        except ValueError as error:
            print(f"\n=== {file.name} ===\n  [ERROR] {error}")
            continue
        print_report(file.name, device, advisories)


if __name__ == "__main__":
    main()
