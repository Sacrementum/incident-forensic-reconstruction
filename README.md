# Incident Forensic Reconstruction & Timeline Analysis

This repository demonstrates a reproducible, offline forensic reconstruction workflow. It correlates disparate web server (`access.log`) and Linux authentication (`auth.log`) artifacts into a unified UTC timeline, maps findings to MITRE ATT&CK techniques, and verifies conclusions directly against raw log evidence.

## Incident Summary
On **November 14, 2026**, anomalous activity originating from `185.220.101.42` targeted `web-srv-01`. Forensic correlation revealed a multi-stage intrusion progressing from initial web reconnaissance and Local File Inclusion (LFI) to web shell deployment, SSH lateral access, credential dumping, persistence via cron, and outbound C2 beaconing.

## Reconstructed Attack Timeline (UTC)

| Timestamp (UTC) | Source | MITRE ATT&CK | Evidence / Finding |
| :--- | :--- | :--- | :--- |
| `2026-11-14T08:15:45+00:00` | `access.log:3` | T1190 (SQLi) | Automated SQLi probe (`sqlmap/1.7`) against `/login.php` (HTTP 500). |
| `2026-11-14T08:16:22+00:00` | `access.log:4` | T1083 (LFI) | Successful path traversal reading `/etc/passwd` (HTTP 200). |
| `2026-11-14T08:19:10+00:00` | `access.log:6` | T1505.003 (Web Shell) | Remote command execution (`cmd=id`) via uploaded `/uploads/shell.php`. |
| `2026-11-14T08:21:15+00:00` | `auth.log:3` | T1078 (Valid Accounts) | Unauthorized SSH key authentication for `www-data` from `185.220.101.42`. |
| `2026-11-14T08:22:30+00:00` | `auth.log:4` | T1003.008 (Cred Dump) | Privileged read of `/etc/shadow` via `sudo`. |
| `2026-11-14T08:24:12+00:00` | `auth.log:5` | T1053.003 (Persistence) | Crontab modification under `www-data`. |
| `2026-11-14T08:25:00+00:00` | `access.log:7` | T1105 (C2 / Ingress) | Outbound payload fetch (`http://45.133.1.99/beacon.sh`) via web shell. |

## Verification & Reproducibility
No third-party dependencies are required. To independently verify the timeline and regenerate `timeline_report.csv` offline:

```bash
python3 reconstruct_timeline.py
