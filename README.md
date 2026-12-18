# A471 Event Triage
Offline Python command-line utility for initial analysis of Windows security events and Wazuh exports.

## What it does
- Normalizes Windows-style CSV/JSONL fields and common Wazuh Windows event fields.
- Summarizes event IDs and hosts.
- Flags account lockouts, audit-log clearing, account creation, group membership additions, and repeated authentication failures within a configurable time window.
- Outputs a local JSON report without sending logs over the network.

## Quick start
Python 3.10+ (no third-party requirements).
```bash
python triage.py examples/events.jsonl
python triage.py examples/events.jsonl --threshold 5 --window 300 --output report.json
python -m unittest discover -s tests -v
```
Input timestamps must contain an explicit timezone for temporal correlation. JSONL accepts one object per line; CSV accepts headers such as event_id, timestamp, host, user, source_ip. Wazuh support is limited to the documented nested Windows fields.

## Limitations
These are triage leads, not confirmed incidents. Missing host/user or timestamp prevents burst correlation; the report counts invalid/missing timezones. The tool does not parse raw EVTX, implement a full SIEM, or alter source logs. Reports may contain identifying host/user names; keep them within the authorized environment. Synthetic fixtures contain no real customer or infrastructure data.

## Portfolio evidence
Demonstration of SIEM event normalization, detection logic and incident triage, corresponding to the SOC and incident response cases in the [portfolio](https://crisgtz09.github.io/#proyectos). This is a standalone lab implementation, not a production export or evidence of a specific customer incident.
