"""Offline Windows/Wazuh event triage for analysts. Standard library only."""
import argparse, csv, json, sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

EVENTS = {
    4625: ("authentication_failure", "review"),
    4740: ("account_lockout", "review"),
    1102: ("audit_log_cleared", "high"),
    4720: ("account_created", "review"),
    4732: ("local_group_member_added", "review"),
    4728: ("global_group_member_added", "review"),
}

def first(*values):
    return next((x for x in values if x is not None and x != ""), None)

def nested(row, *keys):
    for k in keys:
        if not isinstance(row, dict):
            return None
        row = row.get(k)
    return row

def dt(value):
    if not isinstance(value, str):
        return None
    try:
        x = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return x.astimezone(timezone.utc) if x.tzinfo else None
    except ValueError:
        return None

def normalize(row):
    raw_id = first(row.get("event_id"), row.get("EventID"),
                   nested(row, "data", "win", "system", "eventID"))
    try:
        event_id = int(raw_id)
    except (TypeError, ValueError):
        event_id = None
    timestamp = dt(first(row.get("timestamp"), row.get("TimeCreated"),
                         nested(row, "data", "win", "system", "systemTime")))
    host = first(row.get("host"), row.get("Computer"),
                 nested(row, "agent", "name"), nested(row, "data", "win", "system", "computer"))
    user = first(row.get("user"), row.get("TargetUserName"),
                 nested(row, "data", "win", "eventdata", "targetUserName"))
    source = first(row.get("source_ip"), row.get("IpAddress"),
                   nested(row, "data", "win", "eventdata", "ipAddress"))
    return {"event_id": event_id, "timestamp": timestamp, "host": str(host or "unknown"),
            "user": str(user or "unknown"), "source_ip": str(source or "unknown")}

def read_events(path, fmt):
    with path.open(encoding="utf-8-sig", newline="") as f:
        if fmt == "csv":
            for line, item in enumerate(csv.DictReader(f), 2):
                yield line, item
        else:
            for line, text in enumerate(f, 1):
                if text.strip():
                    try:
                        item = json.loads(text)
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"Invalid JSON on line {line}") from exc
                    if not isinstance(item, dict):
                        raise ValueError(f"Expected JSON object on line {line}")
                    yield line, item

def triage(events, threshold=5, window=300):
    """Return review leads, not a determination of malicious behavior."""
    counts, hosts, bursts = Counter(), Counter(), defaultdict(list)
    findings, total, untimed = [], 0, 0
    for row in events:
        e = normalize(row)
        total += 1
        counts[str(e["event_id"] or "unknown")] += 1
        hosts[e["host"]] += 1
        if e["timestamp"] is None:
            untimed += 1
        if e["event_id"] in EVENTS:
            category, severity = EVENTS[e["event_id"]]
            if e["event_id"] != 4625:
                findings.append({"type": category, "priority": severity, "host": e["host"],
                                 "user": e["user"], "event_id": e["event_id"],
                                 "timestamp": e["timestamp"].isoformat() if e["timestamp"] else None})
        if e["event_id"] == 4625 and e["timestamp"] and e["host"] != "unknown" and e["user"] != "unknown":
            bursts[(e["host"], e["user"])].append(e["timestamp"])
    for (host, user), times in sorted(bursts.items()):
        times.sort()
        left = 0
        best = (0, None, None)
        for right, stamp in enumerate(times):
            while (stamp - times[left]).total_seconds() > window:
                left += 1
            count = right - left + 1
            if count > best[0]:
                best = (count, times[left], stamp)
        if best[0] >= threshold:
            findings.append({"type": "repeated_authentication_failures", "priority": "review",
                             "host": host, "user": user, "count": best[0],
                             "window_seconds": window, "start": best[1].isoformat(),
                             "end": best[2].isoformat(), "event_id": 4625})
    return {"total_events": total, "events_without_valid_timezone": untimed,
            "event_counts": dict(counts.most_common()), "hosts": dict(hosts.most_common()),
            "findings": findings, "note": "Findings are triage leads and require analyst validation."}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", type=Path, help="Local JSONL or CSV export")
    p.add_argument("--format", choices=["jsonl", "csv"], default=None)
    p.add_argument("--threshold", type=int, default=5)
    p.add_argument("--window", type=int, default=300, help="Seconds in correlation window")
    p.add_argument("--output", type=Path, help="Write JSON report; defaults to stdout")
    a = p.parse_args()
    if a.threshold < 1 or a.window < 1:
        p.error("threshold and window must be positive")
    fmt = a.format or ("csv" if a.input.suffix.lower() == ".csv" else "jsonl")
    if a.output and a.input.resolve() == a.output.resolve():
        p.error("output must differ from input")
    try:
        report = triage((row for _, row in read_events(a.input, fmt)), a.threshold, a.window)
        result = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if a.output:
            with a.output.open("x", encoding="utf-8") as f:
                f.write(result)
        else:
            sys.stdout.write(result)
    except (OSError, ValueError, UnicodeError) as exc:
        p.exit(2, f"Error: {exc}\n")
if __name__ == "__main__":
    main()
