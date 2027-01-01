<div align="center">

# 🎄 ASA Triage 🎄

**Find out if a Cisco ASA or FTD firewall needs an urgent update, using only its `show version` output.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Works offline](https://img.shields.io/badge/works-offline-success)
[![Tests](https://github.com/cybermaksx/asatriage/actions/workflows/tests.yml/badge.svg)](https://github.com/cybermaksx/asatriage/actions/workflows/tests.yml)
[![License](https://img.shields.io/badge/license-GPLv3-blue)](LICENSE)

### 🎁 A New Year gift for defenders

*To everyone who patches firewalls while others celebrate.*
*May your logs be quiet and your change windows short. Happy New Year 2027!*

</div>

---

## What it does

Give it a file, or a folder with many files. For each device it tells you:

- what the device is: ASA or FTD, version, model, serial number
- which known vulnerabilities affect this version
- which of them are **already used in real attacks**
- **one recommended version** to upgrade to
- which commands to run to check if the vulnerable feature is enabled

It never connects to your firewall. It only reads text files.

## Quick start

You need Python 3.10 or newer. There is nothing else to install.

```bash
git clone https://github.com/cybermaksx/asatriage.git
cd asatriage
python main.py samples/asa_9-16-3-19.txt
```

No internet on the server? Copy the project folder there. Offline mode works without a network.

To check your own device, run `show version` on it, save the output to a `.txt` file, and pass that file to the program.

## Example

```text
=== asa_9-16-3-19.txt ===
ASA 9.16(3)19, model: ISA-3000-2C2F, serial: 9AT1L9EX0DF

  RECOMMENDED: Upgrade to 9.20(4)54 (fixes all 5 advisories)

  [AFFECTED] CVE-2026-131524 (Critical, CVSS 10.0)
  Action: Upgrade to 9.16(4)103 or later to fix this CVE
  Urgent: exploited in real attacks
  Check the configuration:
    show running-config webvpn  (look for: enable <interface>)
    show running-config crypto ikev2  (look for: client-services)
  Details: https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-vpn-rce-r4rHZ4QV
```

## How it works

```mermaid
flowchart LR
    A["show version<br/>.txt file"] --> B["parser.py<br/>product, version, model"]
    B --> C{"Mode"}
    C -->|offline| D["checker.py"]
    J[("advisories.json")] --> D
    C -->|online| E["online.py"]
    K[("Cisco openVuln API")] --> E
    D --> F["Report"]
    E --> F
```

### How offline mode decides

```mermaid
flowchart TD
    A["Device version"] --> B{"Is there data<br/>for this release?"}
    B -->|no| U["UNKNOWN<br/>check manually"]
    B -->|yes| N{"Is this release<br/>not affected?"}
    N -->|yes| NA["NOT AFFECTED"]
    N -->|no| M{"Does this release<br/>have a fix?"}
    M -->|no| G["AFFECTED<br/>migrate or install a hotfix"]
    M -->|yes| V{"Older than the fix, or<br/>a known affected hotfix?"}
    V -->|yes| P["AFFECTED<br/>upgrade"]
    V -->|no| F["FIXED"]
```

| Status | Meaning |
|---|---|
| `AFFECTED` | This version is vulnerable. Check the configuration and upgrade |
| `FIXED` | This version already has the fix |
| `NOT AFFECTED` | This release never had the problem |
| `UNKNOWN` | No data for this release. **It does not mean the device is safe** |

## Two modes

| | Offline | Online |
|---|---|---|
| Internet | not needed | needed |
| Cisco API key | not needed | needed (free) |
| Advisories | 5 selected | all in the Cisco API, published since January 2022 |
| Recommended version | yes | no, open the advisory link |
| Shows exploited vulnerabilities | yes | no |
| Data date | December 31, 2026 | live |

```bash
python main.py samples                       # offline, whole folder
python main.py device.txt --online           # Critical and High advisories
python main.py device.txt --online --all     # Medium and Low too
```

### Why old firewalls need attention

Online result for one real version, ASA 9.16(3)19 on an ISA 3000, on December 31, 2026:

```mermaid
pie showData
    title 54 Cisco advisories for ASA 9.16(3)19
    "Critical" : 3
    "High" : 27
    "Medium" : 24
```

Six more advisories were not confirmed for this model. The program shows them separately and does not hide them, because the Cisco model filter can miss important ones.

## Online mode setup

1. Sign in to the [Cisco API Console](https://apiconsole.cisco.com/).
2. Open **My Apps & Keys** and click **Register a New App**.
3. Choose application type **Service**, grant type **Client Credentials**, and **Cisco PSIRT openVuln API**.
4. Put the key and the secret into environment variables:

<details>
<summary><b>bash</b></summary>

```bash
read -r CISCO_CLIENT_ID
read -rs CISCO_CLIENT_SECRET
export CISCO_CLIENT_ID CISCO_CLIENT_SECRET
```

</details>

<details>
<summary><b>fish</b></summary>

```fish
read -gx CISCO_CLIENT_ID
read -sgx CISCO_CLIENT_SECRET
```

</details>

Never save the secret in the project folder. If you see `Developer Inactive` right after registration, wait a little and try again.

**Privacy:** only the product, version and hardware platform are sent to Cisco. The serial number and hostname are not sent.

## Offline advisories

| CVE | Severity | CVSS | Exploited |
|---|---|---|---|
| CVE-2026-131524 | Critical | 10.0 | 🔴 yes |
| CVE-2026-20329 to CVE-2026-20336 | Critical | up to 9.9 | not reported for ASA/FTD |
| CVE-2025-20333 | Critical | 9.9 | 🔴 yes |
| CVE-2026-131525, 131526, 131527, 131529 | High | up to 7.4 | not reported |
| CVE-2025-20362 | Medium | 6.5 | 🔴 yes |

All fixed versions come from Cisco advisories. To add a new one, add an entry to `advisories.json` and run the tests.

A GitHub Actions workflow looks for new Critical and High ASA/FTD advisories every day and opens an issue for each one that is missing here. A person then reads the advisory and adds the fixed versions. Nothing is added automatically, because a wrong fixed version could make a vulnerable firewall look safe.

## Limitations

Please read this before you trust the result.

- **It checks the version, not the configuration.** `AFFECTED` means the version is vulnerable. Many of these bugs work only when VPN is enabled.
- **It does not detect a compromise.** A patched device could have been attacked before the update.
- **Offline data gets old.** It does not update itself. Use `--online` for current advisories.
- **It does not check hardware support.** Older models may not support the recommended version.
- **Installed FTD hotfixes are not detected.** A device with a hotfix can still be shown as `AFFECTED`.

Always confirm the result with the [Cisco Software Checker](https://sec.cloudapps.cisco.com/security/center/softwarechecker.x) before an upgrade.

## Project structure

```text
main.py           command line and reports
parser.py         reads show version
checker.py        offline check and recommendation
online.py         Cisco openVuln API client
find_new.py       finds new advisories for advisories.json
advisories.json   offline advisory data
samples/          13 sample outputs, sources are in samples/index.md
test_*.py         tests
LICENSE           GNU GPL v3
```

## Tests

```bash
pip install pytest
python -m pytest
```

## License

The code is licensed under the [GNU General Public License v3.0](LICENSE). You can use, change and share it. If you distribute a modified version, you must share its source code under the same license.

The files in `samples/` come from other projects and Cisco documentation. They belong to their owners and are not covered by this license. See [samples/index.md](samples/index.md) for the sources.

## Disclaimer

This is an independent project. It is not affiliated with or endorsed by Cisco. Cisco, ASA and Firepower are trademarks of Cisco Systems, Inc. The tool is provided as is, without any warranty.

---

<div align="center">

🎄 **Patch early, sleep well. Happy New Year, defenders!** 🎄

</div>
