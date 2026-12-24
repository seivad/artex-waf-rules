"""Read-only Cloudflare security event summaries. See verification.md."""
import argparse
import collections
import datetime as dt
import http.client
import json
import os
import re
import sys

LIMIT = 1000
QUERY = """
query Events($zone: string, $filter: FirewallEventsAdaptiveGroupsFilter_InputObject) {
  viewer {
    zones(filter: {zoneTag: $zone}) {
      firewallEventsAdaptiveGroups(filter: $filter, limit: 1000, orderBy: [count_DESC]) {
        count
        dimensions { source ruleId rulesetId description action clientRequestHttpHost }
      }
    }
  }
}
"""
SERVICES = {"firewallcustom": "Custom rules", "firewallmanaged": "Managed rules",
            "ratelimit": "Rate limiting", "bic": "Browser Integrity Check"}


def utc(time):
    return time.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch(zone, token, start, end, host):
    filters = {"datetime_geq": utc(start), "datetime_lt": utc(end)}
    if host:
        filters["clientRequestHttpHost"] = host
    body = json.dumps({"query": QUERY, "variables": {"zone": zone, "filter": filters}})
    conn = http.client.HTTPSConnection("api.cloudflare.com", timeout=30)
    try:
        conn.request("POST", "/client/v4/graphql", body, {
            "Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Cloudflare HTTP %d. Check permissions and limits." % response.status)
        return json.load(response)
    finally:
        conn.close()


def groups(payload):
    if payload.get("errors"):
        raise ValueError("GraphQL error. " + clean(payload["errors"][0].get("message")))
    zones = payload["data"]["viewer"]["zones"]
    if len(zones) != 1:
        raise ValueError("Expected one accessible zone. Check CF_ZONE_ID and token scope.")
    rows = zones[0]["firewallEventsAdaptiveGroups"]
    if len(rows) >= LIMIT:
        raise ValueError("Group limit reached. Shorten the window or specify --host.")
    return [(row["dimensions"], row["count"]) for row in rows]


def read_events(path):
    with open(path, encoding="utf-8-sig") as f:
        data = f.read()
    try:
        events = json.loads(data)
    except json.JSONDecodeError:
        events = [json.loads(line) for line in data.splitlines() if line.strip()]
    if isinstance(events, dict):
        events = [events]
    if not isinstance(events, list) or not events:
        raise ValueError("Expected one or more Firewall Events records.")
    return [(event, 1) for event in events]


def clean(value):
    return "".join(c if c.isprintable() else " " for c in str(value or "")).strip()


def report(rows, host=None):
    by_rule = collections.defaultdict(collections.Counter)
    actions = collections.Counter()
    for row, count in rows:
        if not isinstance(row, dict) or not isinstance(count, int) or count < 0:
            raise ValueError("Invalid event or count.")
        fields = {key.lower(): clean(value) for key, value in row.items()}
        source = fields.get("source")
        action = fields.get("action")
        if not source or not action:
            raise ValueError("Need event-level source and action. Chart summaries cannot link rules to actions.")
        hostname = (fields.get("clientrequesthttphost") or fields.get("clientrequesthost")
                    or "unknown host").lower()
        if host and hostname != host:
            if hostname == "unknown host":
                raise ValueError("Cannot filter a record missing the hostname.")
            continue
        key = (SERVICES.get(source.lower(), source), hostname,
               fields.get("description") or "Unnamed rule",
               fields.get("ruleid") or "unavailable", fields.get("rulesetid") or "")
        by_rule[key][action] += count
        actions[action] += count

    def counts(counter):
        return ", ".join(f"{n:,} {a}" for a, n in counter.most_common())

    if not actions:
        return "No matching events returned. Check scope, period and deployment."
    lines = [f"{sum(actions.values()):,} events across returned services · " + counts(actions)]
    for (source, hostname, name, rule, ruleset), matches in sorted(
            by_rule.items(), key=lambda item: (-sum(item[1].values()), item[0])):
        ids = "Rule " + rule + (" · Ruleset " + ruleset if ruleset else "")
        lines.extend(["", f"{source} · {hostname} · {name}", ids, counts(matches)])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", help="Local event JSON or NDJSON. No network access.")
    parser.add_argument("--host", help="Exact hostname")
    parser.add_argument("--minutes", type=int, help="Live window in minutes, default 60")
    parser.add_argument("--end", help="Exclusive UTC end, e.g. 2026-01-01T12:00:00Z")
    args = parser.parse_args()
    host = args.host.lower() if args.host else None
    if args.file:
        if args.end or args.minutes is not None:
            parser.error("File mode covers the supplied records. Omit --end and --minutes.")
        rows = read_events(args.file)
        title = "Local records only · may be sampled or incomplete"
    else:
        token = os.environ.get("CF_ANALYTICS_TOKEN", "")
        zone = os.environ.get("CF_ZONE_ID", "")
        if not token or not re.fullmatch("[a-fA-F0-9]{32}", zone):
            parser.error("Set CF_ANALYTICS_TOKEN and CF_ZONE_ID, or use --file.")
        minutes = args.minutes if args.minutes is not None else 60
        if not 1 <= minutes <= 1440:
            parser.error("Choose 1 to 1440 minutes.")
        end = (dt.datetime.strptime(args.end, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
               if args.end else dt.datetime.now(dt.timezone.utc).replace(second=0, microsecond=0))
        start = end - dt.timedelta(minutes=minutes)
        rows = groups(fetch(zone, token, start, end, host))
        title = f"{utc(start)} to {utc(end)} (exclusive) · zone …{zone[-6:]} · adaptive estimates"
    result = report(rows, host)
    print(title + (" · " + clean(host) if host else ""))
    print("Security events can overlap. Counts are not unique requests.")
    print(result)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, OSError, http.client.HTTPException) as exc:
        sys.exit("Report failed. " + clean(exc))
