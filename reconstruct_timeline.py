#!/usr/bin/env python3
"""
Forensic Timeline Reconstruction Tool
Parses Apache/Nginx access logs and Linux auth logs, normalizes timestamps to UTC,
tags suspicious indicators (IOCs), and outputs a unified, reproducible incident timeline.
"""

import csv
import re
from datetime import datetime, timezone
from pathlib import Path

ACCESS_LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] "(?P<request>[^"]+)" (?P<status>\d{3})'
)
AUTH_LOG_PATTERN = re.compile(
    r'(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<service>[^:]+): (?P<message>.+)'
)

IOC_RULES = [
    (re.compile(r"(?i)(union\s+select|or\s+'1'='1|sqlmap)"), "HIGH", "T1190 - SQL Injection Attempt"),
    (re.compile(r"(?i)(\.\./\.\./|/etc/passwd)"), "HIGH", "T1083 - Local File Inclusion / Path Traversal"),
    (re.compile(r"(?i)(shell\.php|cmd=|beacon\.sh)"), "CRITICAL", "T1505.003 - Web Shell / C2 Execution"),
    (re.compile(r"(?i)(failed password)"), "MEDIUM", "T1110 - Brute Force Attempt"),
    (re.compile(r"(?i)(accepted publickey|accepted password)"), "HIGH", "T1078 - Valid Account Login"),
    (re.compile(r"(?i)(sudo:.+/etc/shadow)"), "CRITICAL", "T1003.008 - Credential Dumping"),
    (re.compile(r"(?i)(crontab.+REPLACE)"), "HIGH", "T1053.003 - Persistence via Cron"),
]


def classify_event(text: str) -> tuple[str, str]:
    for pattern, severity, tag in IOC_RULES:
        if pattern.search(text):
            return severity, tag
    return "INFO", "Normal Activity"


def parse_access_log(filepath: Path) -> list[dict]:
    events = []
    with filepath.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            match = ACCESS_LOG_PATTERN.search(line)
            if not match:
                continue
            dt = datetime.strptime(match.group("timestamp"), "%d/%b/%Y:%H:%M:%S %z")
            utc_ts = dt.astimezone(timezone.utc).isoformat()
            req = match.group("request")
            severity, tag = classify_event(line)
            events.append({
                "timestamp_utc": utc_ts,
                "source": f"{filepath.name}:{line_num}",
                "actor": match.group("ip"),
                "severity": severity,
                "mitre_tag": tag,
                "details": f"{req} [HTTP {match.group('status')}]",
            })
    return events


def parse_auth_log(filepath: Path, year: int = 2026) -> list[dict]:
    events = []
    with filepath.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, 1):
            match = AUTH_LOG_PATTERN.search(line)
            if not match:
                continue
            dt = datetime.strptime(f"{year} {match.group('timestamp')}", "%Y %b %d %H:%M:%S")
            utc_ts = dt.replace(tzinfo=timezone.utc).isoformat()
            msg = match.group("message").strip()
            severity, tag = classify_event(msg)
            events.append({
                "timestamp_utc": utc_ts,
                "source": f"{filepath.name}:{line_num}",
                "actor": match.group("host"),
                "severity": severity,
                "mitre_tag": tag,
                "details": f"{match.group('service')}: {msg}",
            })
    return events


def main():
    base_dir = Path(__file__).parent
    access_log = base_dir / "sample_logs" / "access.log"
    auth_log = base_dir / "sample_logs" / "auth.log"
    output_csv = base_dir / "timeline_report.csv"

    timeline = []
    if access_log.exists():
        timeline.extend(parse_access_log(access_log))
    if auth_log.exists():
        timeline.extend(parse_auth_log(auth_log))

    timeline.sort(key=lambda x: x["timestamp_utc"])

    fieldnames = ["timestamp_utc", "severity", "mitre_tag", "source", "actor", "details"]
    with output_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(timeline)

    print(f"[+] Reconstructed {len(timeline)} events into {output_csv.name}\n")
    for ev in timeline:
        if ev["severity"] != "INFO":
            print(f"[{ev['timestamp_utc']}] [{ev['severity']:8}] {ev['mitre_tag']} | {ev['source']} -> {ev['details']}")


if __name__ == "__main__":
    main()
