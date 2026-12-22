#!/usr/bin/env python3
"""Find SSH brute force, password spraying and suspicious logins in auth logs."""
import argparse
import json
import re
import sys
from collections import defaultdict, deque
from datetime import datetime

LINE = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d)\s+\S+\s+sshd(?:-session)?\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted) (?P<method>password|publickey) for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)


def parse_time(text, year):
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(tzinfo=None)
    return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")


def parse(lines, year=None):
    year = year or datetime.now().year
    for line in lines:
        m = LINE.match(line)
        if m:
            yield {"time": parse_time(m["time"], year), "ok": m["result"] == "Accepted",
                   "user": m["user"], "ip": m["ip"]}


def analyse(events, window=300, max_failures=5, spray_users=4):
    """Return alerts. Events must be in chronological order."""
    failures = defaultdict(deque)  # ip -> (time, user)
    alerts, reported = [], set()

    def alert(kind, severity, technique, event, detail):
        key = (kind, event["ip"])
        if key not in reported:
            reported.add(key)
            alerts.append({"time": event["time"].isoformat(), "severity": severity, "type": kind,
                           "mitre": technique, "ip": event["ip"], "detail": detail})

    for event in events:
        recent = failures[event["ip"]]
        while recent and (event["time"] - recent[0][0]).total_seconds() > window:
            recent.popleft()
        if event["ok"]:
            if len(recent) >= max_failures:
                alert("login_after_failures", "critical", "T1078", event,
                      f"'{event['user']}' logged in after {len(recent)} recent failures: check this account")
            continue
        recent.append((event["time"], event["user"]))
        users = {user for _, user in recent}
        if len(users) >= spray_users:
            alert("password_spraying", "high", "T1110.003", event,
                  f"{len(users)} different accounts tried within {window}s")
        if len(recent) >= max_failures:
            alert("brute_force", "medium", "T1110.001", event, f"{len(recent)} failed logins within {window}s")
    return alerts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", help="auth.log, or - for standard input")
    parser.add_argument("--window", type=int, default=300, help="time window in seconds")
    parser.add_argument("--max-failures", type=int, default=5)
    parser.add_argument("--spray-users", type=int, default=4)
    parser.add_argument("--year", type=int, help="year for classic syslog timestamps (default: this year)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        stream = sys.stdin if args.logfile == "-" else open(args.logfile, encoding="utf-8", errors="replace")
        with stream:
            alerts = analyse(parse(stream, args.year), args.window, args.max_failures, args.spray_users)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(alerts, indent=2))
    elif not alerts:
        print("No alerts.")
    else:
        for a in alerts:
            print(f"[{a['severity'].upper():8}] {a['time']} {a['ip']:15} {a['type']} ({a['mitre']}): {a['detail']}")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
