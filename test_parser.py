from pathlib import Path

import pytest

from parser import parse_show_version, version_to_tuple

SAMPLES = Path(__file__).parent / "samples"

# file name, product, version, version_tuple, model, serial
EXPECTED = [
    ("asa_8-4-1.txt", "ASA", "8.4(1)", (8, 4, 1, 0), "ASA5520", "JMX0938K0C0"),
    ("asa_9-5-2-204.txt", "ASA", "9.5(2)204", (9, 5, 2, 204), "ASAv", "9AT1L9EX0DF"),
    ("asa_9-8-3-21.txt", "ASA", "9.8(3)21", (9, 8, 3, 21), "FPR4K-SM-12", None),
    ("asa_9-8-4-10.txt", "ASA", "9.8(4)10", (9, 8, 4, 10), "ASAv", "9A5BHB00D2D"),
    ("asa_9-9-2-32.txt", "ASA", "9.9(2)32", (9, 9, 2, 32), "ASA5516", "JAD222605K8"),
    ("asa_9-10-1-11.txt", "ASA", "9.10(1)11", (9, 10, 1, 11), "ASAv", "9AWFX1S46VQ"),
    ("asa_9-14-2-14.txt", "ASA", "9.14(2)14", (9, 14, 2, 14), "ASA5555", "A0000000000"),
    ("asa_9-14-2-15.txt", "ASA", "9.14(2)15", (9, 14, 2, 15), "FPR9K-SM-24", None),
    ("asa_9-16-3-19.txt", "ASA", "9.16(3)19", (9, 16, 3, 19), "ISA-3000-2C2F", "9AT1L9EX0DF"),
    # Also contains the ASA (Lina) version 9.17(1), which must not be reported
    ("ftd_7-1-0-build-90_fpr2110_restapi.txt", "FTD", "7.1.0", (7, 1, 0, 0), "Cisco Firepower 2110", "JAD213508B6"),
    ("ftd_7-1-0-build-90_fpr2110_troubleshoot.txt", "FTD", "7.1.0", (7, 1, 0, 0), "Cisco Firepower 2110", None),
    ("ftd_7-1-0-build-90_fpr2120.txt", "FTD", "7.1.0", (7, 1, 0, 0), "Cisco Firepower 2120", None),
    ("ftd_7-4-2-4.txt", "FTD", "7.4.2.4", (7, 4, 2, 4), "Cisco Firepower 4215", None),
]


@pytest.mark.parametrize("name, product, version, version_tuple, model, serial", EXPECTED)
def test_sample(name, product, version, version_tuple, model, serial):
    text = (SAMPLES / name).read_text(encoding="utf-8")
    assert parse_show_version(text) == {
        "product": product,
        "version": version,
        "version_tuple": version_tuple,
        "serial": serial,
        "model": model,
    }


def test_every_sample_is_covered():
    files = {path.name for path in SAMPLES.glob("*.txt")}
    assert files == {row[0] for row in EXPECTED}


def test_virtual_ftd_version():
    text = "Model : Cisco Firepower Threat Defense for VMware (75) Version 7.2.0 (Build 18)"
    assert parse_show_version(text)["version"] == "7.2.0"


def test_versions_compare_as_numbers():
    assert version_to_tuple("9.10(1)11") > version_to_tuple("9.8(4)10")


@pytest.mark.parametrize("text", ["", "hello", "Cisco Firepower 2110 Threat Defense"])
def test_unknown_input_is_rejected(text):
    with pytest.raises(ValueError):
        parse_show_version(text)
