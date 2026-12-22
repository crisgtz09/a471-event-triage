from collections import defaultdict, deque
from ipaddress import ip_address

from events import first, nested

RULE = "success-after-failures"
FAILURE = 4625
SUCCESS = 4624


def identity(value):
    text = str(value or "").strip().casefold()
    return text if text not in ("", "-", "unknown") else None


def source_ip(value):
    try:
        address = ip_address(value.strip())
    except (AttributeError, ValueError):
        return None
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    return None if address.is_unspecified else str(address)


def to_logon(raw, event):
    if event["event_id"] not in (FAILURE, SUCCESS) or event["timestamp"] is None:
        return None
    windows = nested(raw, "data", "win")
    host = identity(nested(windows, "system", "computer")) or identity(raw.get("Computer"))
    if host is None and not isinstance(windows, dict):
        host = identity(raw.get("host"))
    user = event["user"]
    domain = first(raw.get("domain"), raw.get("TargetDomainName"),
                   nested(raw, "data", "win", "eventdata", "targetDomainName"))
    account = (host, identity(user), identity(domain))
    if not all(account[:2]):
        return None
    return account, event["timestamp"], event["event_id"], source_ip(event["source_ip"])


def finding(account, failures, success_at, success_ip, window):
    host, user, domain = account
    known = {address for _, address in failures if address is not None}
    if not success_ip or not known:
        relation = "unknown"
    elif success_ip in known:
        relation = "match"
    else:
        relation = "not_seen_in_known_failures"
    return {
        "type": "success_after_failures", "priority": "review", "event_id": SUCCESS,
        "host": host, "user": user, "domain": domain, "failed_count": len(failures),
        "window_seconds": window, "first_failure_at": failures[0][0].isoformat(),
        "last_failure_at": failures[-1][0].isoformat(), "success_at": success_at.isoformat(),
        "failure_source_ips": sorted(known),
        "failures_without_source_ip": sum(address is None for _, address in failures),
        "success_source_ip": success_ip, "source_ip_relation": relation,
    }


def correlate(logons, threshold, window):
    by_account = defaultdict(list)
    for account, stamp, event_id, address in logons:
        by_account[account].append((stamp, event_id, address))

    findings = []
    for account, events in by_account.items():
        failures = deque()
        for stamp, event_id, address in sorted(events, key=lambda e: (e[0], e[1])):
            while failures and (stamp - failures[0][0]).total_seconds() > window:
                failures.popleft()
            if event_id == FAILURE:
                failures.append((stamp, address))
            else:
                if len(failures) >= threshold:
                    findings.append(finding(account, failures, stamp, address, window))
                failures.clear()
    return sorted(findings, key=lambda f: (f["success_at"], f["host"], f["user"], f["domain"] or ""))
