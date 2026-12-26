# ASA / FTD `show version` sample corpus

Collected 2026-12-27. Each file holds the output exactly as published at its source. GitHub links point to a specific commit so the content can't change under you.

**Legend:** ✅ the file is a byte-for-byte copy of the source (checked with `cmp`) · ⚠️ **VERIFY**: see the note

## Cisco ASA

| File | Platform / model | Version (as shown) | Source | Notes |
|---|---|---|---|---|
| `asa_8-4-1.txt` | ASA 5520 | `8.4(1)` | [genieparser golden_output2](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/asa/tests/ShowVersion/cli/equal/golden_output2_output.txt) | ✅ ⚠️ The compile date reads `Thu 20-Jan-12`, which is about a year after 8.4(1) shipped. The test author may have edited this file. |
| `asa_9-5-2-204.txt` | ASAv (ASAv10) | `9.5(2)204` | [ntc-templates cisco_asa_show_version1.raw](https://github.com/networktocode/ntc-templates/blob/cc508290884a61720d0220decbe6bf0613406237/tests/cisco_asa/show_version/cisco_asa_show_version1.raw) | ✅ |
| `asa_9-8-3-21.txt` | Firepower 4100 security module (FPR4K-SM-12), multi-context | `9.8(3)21 <context>` | [ntc-templates cisco_asa_show_version2.raw](https://github.com/networktocode/ntc-templates/blob/cc508290884a61720d0220decbe6bf0613406237/tests/cisco_asa/show_version/cisco_asa_show_version2.raw) | ✅ The version line has a `<context>` suffix. There are no image-file or serial lines (normal for a context). |
| `asa_9-8-4-10.txt` | ASAv (ASAv10) | `9.8(4)10` | [genieparser golden_output1](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/asa/tests/ShowVersion/cli/equal/golden_output1_output.txt) | ✅ Starts with the prompt line `NETLAB-ASA-01# sho version` and a blank line. |
| `asa_9-9-2-32.txt` | ASA 5516 | `9.9(2)32` | [ntc-templates cisco_asa_show_version3.raw](https://github.com/networktocode/ntc-templates/blob/cc508290884a61720d0220decbe6bf0613406237/tests/cisco_asa/show_version/cisco_asa_show_version3.raw) | ✅ The version line ends with a trailing space. |
| `asa_9-10-1-11.txt` | ASAv (ASAv10, AWS) | `9.10(1)11` | [ansible-collections/cisco.asa asa_facts_show_version](https://github.com/ansible-collections/cisco.asa/blob/c467f33a84d0f7247396406e0648721bd6979ac5/tests/unit/modules/network/asa/fixtures/asa_facts_show_version) | ✅ Starts with a blank line. |
| `asa_9-14-2-14.txt` | ASA 5555 | `9.14(2)14` | [genieparser golden_output4](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/asa/tests/ShowVersion/cli/equal/golden_output4_output.txt) | ✅ ⚠️ The serial was masked to `A0000000000`. |
| `asa_9-14-2-15.txt` | Firepower 9300 security module (FPR9K-SM-24), multi-context | `9.14(2)15 <context>` | [genieparser golden_output3](https://github.com/CiscoTestAutomation/genieparser/blob/909afaccc19c9bcfd02de49d6fafd2e831a9631f/src/genie/libs/parser/asa/tests/ShowVersion/cli/equal/golden_output3_output.txt) | ✅ Context output, so there is no serial line. |
| `asa_9-16-3-19.txt` | ISA 3000 (ISA-3000-2C2F) | `9.16(3)19` | [ntc-templates cisco_asa_show_version4.raw](https://github.com/networktocode/ntc-templates/blob/cc508290884a61720d0220decbe6bf0613406237/tests/cisco_asa/show_version/cisco_asa_show_version4.raw) | ✅ ⚠️ The MAC addresses look randomized (sanitized by the contributor). The version and model lines look untouched. |

## Cisco FTD

| File | Platform / model | Version (as shown) | Source | Notes |
|---|---|---|---|---|
| `ftd_7-1-0-build-90_fpr2120.txt` | Firepower 2120 | `Version 7.1.0 (Build 90)` | [Cisco doc 217884, "Verify Firepower Software Versions"](https://www.cisco.com/c/en/us/support/docs/security/firepower-ngfw/217884-verify-firepower-software-versions.html), section *FTD Software Version → FTD CLI* | ⚠️ Not a byte copy: cisco.com blocks direct download, so this was transcribed by a fetch tool from the HTML. All values match the official PDF of the same doc. The column spacing comes from the HTML text and should be spot-checked. |
| `ftd_7-1-0-build-90_fpr2110_troubleshoot.txt` | Firepower 2110 | `Version 7.1.0 (Build 90)` | Same doc, section *FTD Troubleshoot file* | ⚠️ Same caveat as above. This is the `show version` output saved inside an FTD troubleshoot bundle, and it includes the doc's `# cat ...` line. |
| `ftd_7-1-0-build-90_fpr2110_restapi.txt` | Firepower 2110 (FTD header, then the ASA "Lina" block `9.17(1)`, `FPR-2110`, serial) | `Version 7.1.0 (Build 90)`, plus Lina `9.17(1)` | Same doc, section *FTD Software Version → FMC REST API* (the `commandOutput` JSON field) | ⚠️ **VERIFY.** The source is a JSON string. I decoded `\n` to newlines and `\"` to `"`, and changed nothing else. The PDF version of the doc cuts this block off, so only the fetched HTML text backs the full content. Useful because it is the only sample with the full FTD output: the FTD header plus the Lina part with hardware, uptime and serial. |
| `ftd_7-4-2-4.txt` | Firepower 4215 (as shown) | `Version 7.4.2.4 (Build 9)` | [ChartinoLabs/Muninn tests/parsers/cisco_ftd/show_version/001_basic/input.txt](https://github.com/ChartinoLabs/Muninn/blob/8261e0bf4fc3d12bd4e7f13fff731bf495173027/tests/parsers/cisco_ftd/show_version/001_basic/input.txt) | ✅ ⚠️ **VERIFY, uncertain source.** The repo doesn't say where this output came from, and the UUID `87654321-dcba-4321-fe65-fedcba654321` is plainly a placeholder. It may be a sanitized real capture or partly hand-written. |

## Coverage and gaps

- ASA versions run from 8.4(1) to 9.17(1) (the 9.17 output is inside the FTD REST sample). There are **no** 7.x, 8.0–8.3, 9.0–9.4, 9.12 or ≥ 9.18 samples, and **no** FTD 6.x samples.
- The FTD CLI `show version` (the `>` prompt) shows only the model, version and build, UUID, and LSP/rules and VDB versions. It has no uptime or serial: that is the real format, not missing data. Uptime and serial appear only in the Lina (`system support diagnostic-cli`) part, which is in the REST API sample.
- Rejected: `achavezl911/ConfigParser tests/netcap/samples/inputs/01_ftd_lab-ftd-01.txt` (looks synthetic: placeholder UUID `1a2b3c4d-0000-4111-8222-333344445555`, lab IPs). Also rejected: Muninn's `cisco_asa/show_version/*` files, which are copies of the ntc-templates and genieparser fixtures above.
- Not retrieved: Cisco doc 221035 (needs a login), several community.cisco.com threads (Cloudflare 403), and a community-attached PDF called `asa5560_sho_ver_6-29-17.pdf`. Opening these by hand should give older and newer versions.
