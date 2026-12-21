from datetime import datetime, timezone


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
