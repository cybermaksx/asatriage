import re

SERIAL_PATTERN = r"^Serial Number:\s*(\S+)"
VERSION_PATTERN = r"^Cisco Adaptive Security Appliance Software Version\s+(\S+)"
HARDWARE_PATTERN = r"^Hardware:\s*([^,\s]+)"
FTD_VERSION_PATTERN = r"Threat Defense.*?\(\d+\) Version\s+(\S+)"
FTD_MODEL_PATTERN = r"^Model\s*:\s*(.+?) Threat Defense"



def find(pattern, text):
    match = re.search(pattern, text, re.MULTILINE)
    if match:
        return match.group(1)
    return None


def version_to_tuple(version):
    if version is None:
        return None
    numbers = []
    for part in re.findall(r"\d+", version):
        numbers.append(int(part))
    while len(numbers) < 4:
        numbers.append(0)
    return tuple(numbers)


def parse_show_version(text):
    product = detect_product(text)

    if product == "FTD":
        version = find(FTD_VERSION_PATTERN, text)
        model = find(FTD_MODEL_PATTERN, text)
    else:
        version = find(VERSION_PATTERN, text)
        model = find(HARDWARE_PATTERN, text)

    if product is None or version is None:
        raise ValueError("Not a recognized ASA or FTD show version output")

    return {
        "product": product,
        "version": version,
        "version_tuple": version_to_tuple(version),
        "serial": find(SERIAL_PATTERN, text),
        "model": model,
    }


def detect_product(text):
    # FTD first: its output can also contain the ASA (Lina) version line
    if "Threat Defense" in text:
        return "FTD"
    if "Adaptive Security Appliance" in text:
        return "ASA"
    return None
