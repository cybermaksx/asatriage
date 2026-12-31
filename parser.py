import re

SERIAL_PATTERN = r"^Serial Number:\s*(\S+)"
VERSION_PATTERN = r"^Cisco Adaptive Security Appliance Software Version\s+(\S+)"


def find(pattern, text):
    match = re.search(pattern, text, re.MULTILINE)
    if match:
        return match.group(1)
    return None


def parse_show_version(text):
    return {
        "version": find(VERSION_PATTERN, text),
        "serial": find(SERIAL_PATTERN, text),
    }
