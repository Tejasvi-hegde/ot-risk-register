# Results summary (auto-generated)

Generated 2026-12-12 12:04 UTC by `python -m src.report_results`.

## Data

| source                   | fetched_at           |   records | note                                            |
|:-------------------------|:---------------------|----------:|:------------------------------------------------|
| CISA CSAF ICS advisories | 2026-12-12 12:00 UTC |      9320 | advisories since 2023; github.com/cisagov/CSAF  |
| CISA KEV                 | 2026-12-12 12:00 UTC |      1826 | catalog 2026.12.11                              |
| FIRST EPSS               | 2026-12-12 12:00 UTC |       518 | score date 2026-12-11; 2 CVEs without a score   |
| NVD CVSS fill-in         | 2026-12-12 12:00 UTC |        26 | 26 CVEs lacked CVSS from CSAF/KEV               |
| Asset inventory          | 2026-12-12 12:00 UTC |        39 | data/assets.csv (simulated plant AutoParts Ltd) |

## Baseline register

- 39 assets, 29 with at least one risk
- 595 risks: 33 Critical, 137 High, 382 Medium, 43 Low
- 31 asset-CVE pairs are listed in CISA KEV

## CVSS-only vs context-aware ranking

- CVE pairs compared: 587; rated High/Critical by CVSS (>= 7.0): 62%
- Top-10 overlap: 4 of 10
- Spearman rank correlation (CVSS vs our score): 0.42

## What-if scenarios (cumulative)

| scenario                        | controls                                                                   |   risk_points |   reduction_pct |   Critical |   High |   Medium |   Low |
|:--------------------------------|:---------------------------------------------------------------------------|--------------:|----------------:|-----------:|-------:|---------:|------:|
| Baseline                        | none                                                                       |          5285 |             0   |         33 |    137 |      382 |    43 |
| Quick wins                      | unique_creds, jump_mfa                                                     |          5231 |             1   |         32 |    135 |      382 |    43 |
| Quick wins + Segmentation       | unique_creds, jump_mfa, segment, data_diode                                |          5107 |             3.4 |         28 |    126 |      392 |    43 |
| + Monitoring and hardening      | unique_creds, jump_mfa, segment, data_diode, allowlisting, ids, ips        |          2946 |            44.3 |         24 |     16 |      182 |   365 |
| Full programme (incl. patching) | unique_creds, jump_mfa, segment, data_diode, allowlisting, ids, ips, patch |           247 |            95.3 |          0 |      4 |       17 |    33 |

## Weight sensitivity (each weight shifted by ±0.10)

| changed   |    wT |    wE |    wX |   top10_kept |   jaccard |   critical |   high |
|:----------|------:|------:|------:|-------------:|----------:|-----------:|-------:|
| T -0.10   | 0.35  | 0.414 | 0.236 |           10 |         1 |         34 |    127 |
| T +0.10   | 0.55  | 0.286 | 0.164 |           10 |         1 |         30 |    125 |
| E -0.10   | 0.519 | 0.25  | 0.231 |           10 |         1 |         30 |    135 |
| E +0.10   | 0.381 | 0.45  | 0.169 |           10 |         1 |         33 |    132 |
| X -0.10   | 0.506 | 0.394 | 0.1   |           10 |         1 |         28 |     78 |
| X +0.10   | 0.394 | 0.306 | 0.3   |           10 |         1 |         36 |    206 |

## Top 10 risks

|   rank | asset_id   | asset_name                | zone   | kind   | ref             | title                                                                                                                      |   in_kev |   cvss_score |   T |   E |   X |   C |   L |   I |   score | band     |
|-------:|:-----------|:--------------------------|:-------|:-------|:----------------|:---------------------------------------------------------------------------------------------------------------------------|---------:|-------------:|----:|----:|----:|----:|----:|----:|--------:|:---------|
|      1 | FW-01      | IT/OT boundary firewall   | Z4     | CVE    | CVE-2024-3400   | Palo Alto Networks PAN-OS Command Injection Vulnerability                                                                  |        1 |         10   |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
|      2 | ERP-01     | ERP system                | Z5     | CVE    | CVE-2025-31324  | SAP NetWeaver Unrestricted File Upload Vulnerability                                                                       |        1 |         10   |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
|      3 | HMI-02     | Press line operator HMI   | Z2     | CVE    | CVE-2026-111497 | Siemens Industrial Automation Software Products                                                                            |        1 |          9.8 |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
|      4 | VPN-01     | Remote access VPN gateway | Z4     | CVE    | CVE-2024-55591  | Fortinet FortiOS and FortiProxy Authentication Bypass Vulnerability                                                        |        1 |          9.8 |   5 |   5 |   5 |   0 |   5 |   4 |      20 | Critical |
|      5 | VPN-01     | Remote access VPN gateway | Z4     | CVE    | CVE-2024-21762  | Fortinet FortiOS Out-of-Bound Write Vulnerability                                                                          |        1 |          9.8 |   5 |   5 |   5 |   0 |   5 |   4 |      20 | Critical |
|      6 | VPN-01     | Remote access VPN gateway | Z4     | CVE    | CVE-2023-27997  | Fortinet FortiOS and FortiProxy SSL-VPN Heap-Based Buffer Overflow Vulnerability                                           |        1 |          9.8 |   5 |   5 |   5 |   0 |   5 |   4 |      20 | Critical |
|      7 | FW-01      | IT/OT boundary firewall   | Z4     | CVE    | CVE-2026-0300   | Palo Alto Networks PAN-OS Out-of-bounds Write Vulnerability                                                                |        1 |          9.8 |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
|      8 | FW-01      | IT/OT boundary firewall   | Z4     | CVE    | CVE-2024-0012   | Palo Alto Networks PAN-OS Management Interface Authentication Bypass Vulnerability                                         |        1 |          9.8 |   5 |   4 |   5 |   0 |   5 |   4 |      20 | Critical |
|      9 | MAIL-01    | Corporate email server    | Z5     | CVE    | CVE-2024-21410  | Microsoft Exchange Server Privilege Escalation Vulnerability                                                               |        1 |          9.8 |   5 |   5 |   5 |   0 |   5 |   4 |      20 | Critical |
|     10 | MAIL-01    | Corporate email server    | Z5     | CVE    | CVE-2026-145693 | Microsoft Exchange Server Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) Vulnerability |        1 |          9.3 |   5 |   5 |   4 |   0 |   5 |   4 |      20 | Critical |

## Attack paths

Expected number of critical assets compromised at baseline: 2.25 of 6. These are model scores, not measured probabilities.

| target   | asset                            |   model_chance |
|:---------|:---------------------------------|---------------:|
| PLC-01   | Press line PLC                   |          0.564 |
| PLC-02   | Paint shop PLC                   |          0.491 |
| SIS-01   | Press safety PLC                 |          0.475 |
| PLC-04   | Assembly line PLC                |          0.474 |
| RTU-01   | Plant substation RTU             |          0.15  |
| IED-01   | Incoming feeder protection relay |          0.1   |

### Most likely route to each target

| target   |   route_chance | path                                                                    |
|:---------|---------------:|:------------------------------------------------------------------------|
| PLC-01   |         0.4582 | INTERNET -> GW-01 -> PLC-01                                             |
| PLC-02   |         0.3102 | INTERNET -> GW-01 -> SW-01 -> PLC-02                                    |
| SIS-01   |         0.3102 | INTERNET -> GW-01 -> PLC-01 -> SIS-01                                   |
| PLC-04   |         0.3102 | INTERNET -> GW-01 -> SW-01 -> PLC-04                                    |
| RTU-01   |         0.0879 | INTERNET -> MAIL-01 -> ERP-01 -> MES-01 -> SCADA-01 -> RTU-01           |
| IED-01   |         0.0595 | INTERNET -> MAIL-01 -> ERP-01 -> MES-01 -> SCADA-01 -> RTU-01 -> IED-01 |

### Choke points (exposure removed if this one asset could not be broken into)

| asset_id   | asset_name                       |   exposure_removed |   share |
|:-----------|:---------------------------------|-------------------:|--------:|
| GW-01      | Vendor support cellular router   |              0.734 |   0.326 |
| VPN-01     | Remote access VPN gateway        |              0.524 |   0.232 |
| EWS-01     | Controls engineering workstation |              0.406 |   0.18  |
| SW-01      | Cell/area industrial switch      |              0.343 |   0.152 |
| SCADA-01   | Assembly SCADA server            |              0.261 |   0.116 |
| MES-01     | Manufacturing execution system   |              0.135 |   0.06  |
| JMP-01     | IDMZ jump host                   |              0.074 |   0.033 |
| MAIL-01    | Corporate email server           |              0.074 |   0.033 |
| FW-01      | IT/OT boundary firewall          |              0.056 |   0.025 |
| ERP-01     | ERP system                       |              0.052 |   0.023 |

## Maintenance-window comparison

Exposure cut is what the planner optimises, so it is expected to lead on that column. Risk points are the register's own measure and are shown as an independent check.

|   hours |   budget | strategy            |   exposure_cut_pct |   risk_points_cut_pct |   hours_used |   cost_used |
|--------:|---------:|:--------------------|-------------------:|----------------------:|-------------:|------------:|
|       2 |        8 | CVSS order          |               11.1 |                   6.8 |            2 |           6 |
|       2 |        8 | Risk-score order    |               11.1 |                   6.8 |            2 |           6 |
|       2 |        8 | Attack-path planner |               70   |                   2.3 |            2 |           8 |
|       4 |       12 | CVSS order          |               11.7 |                   9.9 |            4 |           8 |
|       4 |       12 | Risk-score order    |               11.8 |                  12   |            4 |          11 |
|       4 |       12 | Attack-path planner |               94.9 |                   6.2 |            4 |          12 |
|       8 |       20 | CVSS order          |               11.7 |                  10.2 |            7 |          10 |
|       8 |       20 | Risk-score order    |               93.8 |                  15.3 |            8 |          18 |
|       8 |       20 | Attack-path planner |               97.8 |                  15.7 |            8 |          19 |
|      16 |       40 | CVSS order          |               11.8 |                  27.4 |           16 |          18 |
|      16 |       40 | Risk-score order    |               97.8 |                  18   |           15 |          32 |
|      16 |       40 | Attack-path planner |               98.6 |                  53.3 |           16 |          39 |

### Planner steps for 8 h and 20 cost points

|   step | asset_id   | asset_name                       | actions   |   hours |   cost |   exposure_after |   points_after |
|-------:|:-----------|:---------------------------------|:----------|--------:|-------:|-----------------:|---------------:|
|      1 | GW-01      | Vendor support cellular router   | jump_mfa  |       1 |      3 |            1.52  |           5265 |
|      2 | VPN-01     | Remote access VPN gateway        | patch     |       2 |      2 |            0.631 |           5129 |
|      3 | MAIL-01    | Corporate email server           | patch     |       0 |      2 |            0.287 |           5029 |
|      4 | ERP-01     | ERP system                       | patch     |       0 |      2 |            0.212 |           4958 |
|      5 | EWS-01     | Controls engineering workstation | jump_mfa  |       1 |      3 |            0.115 |           4958 |
|      6 | FW-01      | IT/OT boundary firewall          | patch     |       2 |      2 |            0.071 |           4770 |
|      7 | SW-01      | Cell/area industrial switch      | patch     |       2 |      2 |            0.05  |           4705 |
|      8 | NMS-01     | OT network management system     | ids       |       0 |      3 |            0.05  |           4453 |

### Robustness: exposure cut (%) under other probability assumptions

| assumption                |   hours |   CVSS order |   Risk-score order |   Attack-path planner |
|:--------------------------|--------:|-------------:|-------------------:|----------------------:|
| default                   |       2 |         11.1 |               11.1 |                  70   |
| default                   |       8 |         11.7 |               93.8 |                  97.8 |
| flatter hop probabilities |       2 |         14.6 |               14.6 |                  74.2 |
| flatter hop probabilities |       8 |         15.2 |               89.7 |                  96.4 |
| steeper hop probabilities |       2 |          8.3 |                8.3 |                  71.2 |
| steeper hop probabilities |       8 |          8.8 |               95.2 |                  98   |
| floor 0.02                |       2 |         12.4 |               12.4 |                  81.6 |
| floor 0.02                |       8 |         12.4 |               99   |                  99.5 |
| floor 0.30                |       2 |          9.1 |                9.1 |                  39   |
| floor 0.30                |       8 |         10.7 |               68.4 |                  75.7 |
