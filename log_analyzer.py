#!/usr/bin/env python3
"""
Log Analyzer
Reads a Linux SSH login log (auth.log) and reports suspicious activity.
Each finding is linked to a MITRE ATT&CK technique.
"""

import argparse
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

# Matches lines such as:
# Mar 10 02:14:01 web01 sshd[811]: Failed password for invalid user bob from 203.0.113.5 port 4242 ssh2
LOGIN_LINE = re.compile(
    r"^(?P<time>\w{3}\s+\d+ \d{2}:\d{2}:\d{2}) .*sshd.*?: "
    r"(?:message repeated (?P<count>\d+) times: \[ )?"
    r"(?P<result>Failed|Accepted) (?:password|publickey) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)


def parse_log(lines, year):
    """Turn log lines into a list of login events, oldest first."""
    events = []
    for line in lines:
        match = LOGIN_LINE.search(line)
        if not match:
            continue  # not a login attempt
        # The log has no year, so we add it ourselves.
        time = datetime.strptime(f"{year} {match['time']}", "%Y %b %d %H:%M:%S")
        event = {
            "time": time,
            "user": match["user"],
            "ip": match["ip"],
            "success": match["result"] == "Accepted",
        }
        # The system shortens repeated lines to "message repeated 3 times".
        events.extend([event] * int(match["count"] or 1))
    return sorted(events, key=lambda e: e["time"])


def group_by_ip(events):
    groups = defaultdict(list)
    for event in events:
        groups[event["ip"]].append(event)
    return groups


def busiest_window(items, window, score):
    """Slide a time window over the items and return the highest-scoring group."""
    best, start = [], 0
    for end in range(len(items)):
        while items[end]["time"] - items[start]["time"] > window:
            start += 1
        current = items[start:end + 1]
        if score(current) > score(best):
            best = current
    return best


def count_users(items):
    return len({e["user"] for e in items})


def finding(severity, name, technique, ip, time, detail):
    return {"severity": severity, "name": name, "technique": technique,
            "ip": ip, "time": time, "detail": detail}


def analyze(events, threshold=5, minutes=10, night=(0, 5)):
    """Run every detection rule and return the findings, most serious first."""
    window = timedelta(minutes=minutes)
    findings = []

    for ip, ip_events in group_by_ip(events).items():
        failures = [e for e in ip_events if not e["success"]]

        # Rule 1: many different usernames from one IP = password spraying.
        spray = busiest_window(failures, window, count_users)
        # Rule 2: many failures from one IP = brute force.
        brute = busiest_window(failures, window, len)
        if count_users(spray) >= threshold:
            findings.append(finding(
                "MEDIUM", "Password spraying", "T1110.003", ip, spray[0]["time"],
                f"{count_users(spray)} different usernames tried within {minutes} minutes"))
        elif len(brute) >= threshold:
            findings.append(finding(
                "MEDIUM", "Brute force", "T1110", ip, brute[0]["time"],
                f"{len(brute)} failed logins within {minutes} minutes"))

        # Rule 3: a success right after many failures = possible break-in.
        for event in ip_events:
            if not event["success"]:
                continue
            before = [f for f in failures
                      if timedelta(0) <= event["time"] - f["time"] <= window]
            if len(before) >= threshold:
                findings.append(finding(
                    "HIGH", "Possible break-in", "T1078", ip, event["time"],
                    f"'{event['user']}' logged in after {len(before)} failed attempts"))
                break  # one alert per IP is enough

    # Rule 4: successful logins at unusual hours.
    for event in events:
        if event["success"] and night[0] <= event["time"].hour < night[1]:
            findings.append(finding(
                "LOW", "Login at unusual hour", "T1078", event["ip"], event["time"],
                f"'{event['user']}' logged in at {event['time']:%H:%M}"))

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    return sorted(findings, key=lambda f: (order[f["severity"]], f["time"]))


def build_report(events, findings):
    failed = sum(not e["success"] for e in events)
    lines = [
        "LOG ANALYSIS REPORT",
        "=" * 60,
        f"Login attempts: {len(events)}   Failed: {failed}   Successful: {len(events) - failed}",
        f"Findings: {len(findings)}",
        "",
    ]
    for f in findings:
        lines += [
            f"[{f['severity']}] {f['name']} ({f['technique']})",
            f"    IP:     {f['ip']}",
            f"    Time:   {f['time']:%Y-%m-%d %H:%M:%S}",
            f"    Detail: {f['detail']}",
            "",
        ]
    if not findings:
        lines.append("Nothing suspicious found.")
    return "\n".join(lines).rstrip() + "\n"


def main():
    parser = argparse.ArgumentParser(description="Find suspicious logins in an SSH log")
    parser.add_argument("logfile", help="path to the log file, e.g. sample_auth.log")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                        help="year of the log (default: this year)")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failures or usernames needed for an alert (default: 5)")
    parser.add_argument("--minutes", type=int, default=10,
                        help="time window in minutes (default: 10)")
    parser.add_argument("--output", help="also save the report to this file")
    args = parser.parse_args()
    if args.threshold < 1 or args.minutes < 1:
        parser.error("--threshold and --minutes must be 1 or more")

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            events = parse_log(f, args.year)
    except OSError as error:
        sys.exit(f"Could not read the log: {error}")

    report = build_report(events, analyze(events, args.threshold, args.minutes))
    print(report)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"Saved to {args.output}")


if __name__ == "__main__":
    main()
