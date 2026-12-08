# Results summary (auto-generated)

Generated 2026-11-11 14:06 UTC by `python -m src.report_results`.

## Data

| source                   | fetched_at           |   records | note                                            |
|:-------------------------|:---------------------|----------:|:------------------------------------------------|
| CISA CSAF ICS advisories | 2026-11-11 14:03 UTC |      9139 | advisories since 2023; github.com/cisagov/CSAF  |
| CISA KEV                 | 2026-11-11 14:03 UTC |      1779 | catalog 2026.11.10                              |
| FIRST EPSS               | 2026-11-11 14:03 UTC |         0 | score date n/a; 497 CVEs without a score        |
| NVD CVSS fill-in         | 2026-11-11 14:03 UTC |        23 | 23 CVEs lacked CVSS from CSAF/KEV               |
| Asset inventory          | 2026-11-11 14:03 UTC |        39 | data/assets.csv (simulated plant AutoParts Ltd) |

## Baseline register

- 39 assets, 29 with at least one risk
- 571 risks: 27 Critical, 73 High, 428 Medium, 43 Low
- 26 asset-CVE pairs are listed in CISA KEV

## CVSS-only vs context-aware ranking

- CVE pairs compared: 563; rated High/Critical by CVSS (>= 7.0): 63%
- Top-10 overlap: 4 of 10
- Spearman rank correlation (CVSS vs our score): 0.38

## What-if scenarios (cumulative)

| scenario                        | controls                                                                   |   risk_points |   reduction_pct |   Critical |   High |   Medium |   Low |
|:--------------------------------|:---------------------------------------------------------------------------|--------------:|----------------:|-----------:|-------:|---------:|------:|
| Baseline                        | none                                                                       |          4599 |             0   |         27 |     73 |      428 |    43 |
| Quick wins                      | unique_creds, jump_mfa                                                     |          4537 |             1.3 |         26 |     69 |      430 |    43 |
| Quick wins + Segmentation       | unique_creds, jump_mfa, segment, data_diode                                |          4418 |             3.9 |         23 |     58 |      441 |    43 |
| + Monitoring and hardening      | unique_creds, jump_mfa, segment, data_diode, allowlisting, ids, ips        |          2339 |            49.1 |         22 |      1 |       87 |   453 |
| Full programme (incl. patching) | unique_creds, jump_mfa, segment, data_diode, allowlisting, ids, ips, patch |           205 |            95.5 |          0 |      0 |       17 |    35 |

## Weight sensitivity (each weight shifted by ±0.10)

| changed   |    wT |    wE |    wX |   top10_kept |   jaccard |   critical |   high |
|:----------|------:|------:|------:|-------------:|----------:|-----------:|-------:|
| T -0.10   | 0.35  | 0.414 | 0.236 |           10 |         1 |         27 |     77 |
| T +0.10   | 0.55  | 0.286 | 0.164 |           10 |         1 |         24 |     58 |
| E -0.10   | 0.519 | 0.25  | 0.231 |           10 |         1 |         24 |     69 |
| E +0.10   | 0.381 | 0.45  | 0.169 |           10 |         1 |         27 |     91 |
| X -0.10   | 0.506 | 0.394 | 0.1   |           10 |         1 |         24 |     18 |
| X +0.10   | 0.394 | 0.306 | 0.3   |           10 |         1 |         27 |     87 |

## Top 10 risks

|   rank | asset_id   | asset_name                | zone   | kind   | ref            | title                                                                              |   in_kev |   cvss_score |   T |   E |   X |   C |   L |   I |   score | band     |
|-------:|:-----------|:--------------------------|:-------|:-------|:---------------|:-----------------------------------------------------------------------------------|---------:|-------------:|----:|----:|----:|----:|----:|----:|--------:|:---------|
|      1 | FW-01      | IT/OT boundary firewall   | Z4     | CVE    | CVE-2024-3400  | Palo Alto Networks PAN-OS Command Injection Vulnerability                          |        1 |         10   |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
|      2 | ERP-01     | ERP system                | Z5     | CVE    | CVE-2025-31324 | SAP NetWeaver Unrestricted File Upload Vulnerability                               |        1 |         10   |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
|      3 | VPN-01     | Remote access VPN gateway | Z4     | CVE    | CVE-2024-55591 | Fortinet FortiOS and FortiProxy Authentication Bypass Vulnerability                |        1 |          9.8 |   5 |   5 |   5 |   0 |   5 |   4 |      20 | Critical |
|      4 | VPN-01     | Remote access VPN gateway | Z4     | CVE    | CVE-2024-21762 | Fortinet FortiOS Out-of-Bound Write Vulnerability                                  |        1 |          9.8 |   5 |   5 |   5 |   0 |   5 |   4 |      20 | Critical |
|      5 | VPN-01     | Remote access VPN gateway | Z4     | CVE    | CVE-2023-27997 | Fortinet FortiOS and FortiProxy SSL-VPN Heap-Based Buffer Overflow Vulnerability   |        1 |          9.8 |   5 |   5 |   5 |   0 |   5 |   4 |      20 | Critical |
|      6 | FW-01      | IT/OT boundary firewall   | Z4     | CVE    | CVE-2026-0300  | Palo Alto Networks PAN-OS Out-of-bounds Write Vulnerability                        |        1 |          9.8 |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
|      7 | FW-01      | IT/OT boundary firewall   | Z4     | CVE    | CVE-2024-0012  | Palo Alto Networks PAN-OS Management Interface Authentication Bypass Vulnerability |        1 |          9.8 |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
|      8 | MAIL-01    | Corporate email server    | Z5     | CVE    | CVE-2024-21410 | Microsoft Exchange Server Privilege Escalation Vulnerability                       |        1 |          9.8 |   5 |   5 |   5 |   0 |   5 |   4 |      20 | Critical |
|      9 | FW-01      | IT/OT boundary firewall   | Z4     | CVE    | CVE-2026-0257  | Palo Alto Networks PAN-OS Authentication Bypass Vulnerability                      |        1 |          9.1 |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
|     10 | FW-01      | IT/OT boundary firewall   | Z4     | CVE    | CVE-2025-0108  | Palo Alto Networks PAN-OS Authentication Bypass Vulnerability                      |        1 |          9.1 |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
