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

## Successful logon after repeated failures

Enable the optional rule to correlate Windows event 4624 (successful authentication)
after at least five events 4625 (failed authentication) within 300 seconds by default.
The rule matches the originating computer, account and domain (when provided).
Events must have timezone-aware timestamps; failures at the exact success time
are excluded. A successful logon resets the pending failures for that identity.

Run the synthetic examples from the repository root:

```bash
python triage.py examples/logon-match.jsonl --rule success-after-failures
python triage.py examples/logon-different-account.csv --rule success-after-failures
```

The first example produces one `success_after_failures` finding in addition to the
existing repeated-failure finding. The relevant fields are:

```json
{
  "type": "success_after_failures",
  "priority": "review",
  "host": "lab-01",
  "user": "demo",
  "domain": "lab",
  "failed_count": 5,
  "window_seconds": 300,
  "failure_source_ips": ["192.0.2.10", "192.0.2.20"],
  "failures_without_source_ip": 1,
  "success_source_ip": "192.0.2.10",
  "source_ip_relation": "match",
  "first_failure_at": "2026-01-01T00:00:00+00:00",
  "last_failure_at": "2026-01-01T00:04:00+00:00",
  "success_at": "2026-01-01T00:05:00+00:00"
}
```

The second example has the same five failures on the same computer, but the
success belongs to another account. It still reports repeated authentication
failures, with no `success_after_failures` finding.

Source IPs help prioritize review; a match does not establish compromise.
Unknown IPs stay unknown. For Wazuh Windows events, the rule uses the originating
Windows computer rather than a collector name and skips events without a
known originating computer. Use `--threshold` and `--window` to tune the rule.
Without `--rule`, the original report remains unchanged.

## Limitations
These are triage leads, not confirmed incidents. Missing host/user or timestamp prevents burst correlation; the report counts invalid/missing timezones. The tool does not parse raw EVTX, implement a full SIEM, or alter source logs. Reports may contain identifying host/user names; keep them within the authorized environment. Synthetic fixtures contain no real customer or infrastructure data.

## Portfolio evidence
Demonstration of SIEM event normalization, detection logic and incident triage, corresponding to the SOC and incident response cases in the [portfolio](https://crisgtz09.github.io/#proyectos). This is a standalone lab implementation, not a production export or evidence of a specific customer incident.
