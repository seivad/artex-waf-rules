# Which rule acted on a request?

Use [Security Events](https://developers.cloudflare.com/waf/analytics/security-events/) to connect the hostname, product, rule and action on the **same event**. A single request may produce multiple events. The [request outcome](https://developers.cloudflare.com/waf/analytics/security-analytics/) counts blocked or challenged requests as mitigated. Log, Skip and Allow are separate decisions.

## In the dashboard

1. Open [Security → Analytics](https://dash.cloudflare.com/?to=/:account/:zone/security/analytics) and select **Events**. Enterprise can start at [account Events](https://dash.cloudflare.com/?to=/:account/security-center/events). Filter to one zone, one hostname and a fixed UTC interval around the change. For a spike start with 15 minutes. Avoid the incomplete last interval.
2. Select **Custom rules** under **Events by service**. In **Top events by source**, filter on the specific custom rule. Review **Events summary** for its action breakdown. Repeat with **Managed rules** and the managed rule ID. Compare like periods with the site online.
3. Under **Sampled logs**, select **Edit columns**. Include time, service, action, hostname and rule details where offered. Expand an event for the exact rule ID, description, path and Ray ID. Select a field value to filter or exclude it. Keep the ID even if several deployments have the same name.
4. Check **Block** and **Managed Challenge** separately. Inspect **Log** for observation-only rules and **Skip** for exception coverage. A challenge issued does not prove failure. Review challenge outcomes and successful user journeys before tightening enforcement.
5. For a specific incident, select **Export event JSON** on an expanded event. Keep exports private. On supported plans report exports have a 500-event cap and may be sampled. Separate top lists of actions, rules and clients cannot establish which one matched which.

## Read-only text report

[tools/waf_report.py](tools/waf_report.py) uses Python 3 (3.9 or later) with no additional packages. Run from the repository root. It never changes security settings.

**Local files** need no token or network. Use a single flat event, a JSON array or newline-delimited [Firewall Events](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/firewall_events/) records with Source, Action, RuleID, Description and ClientRequestHost. Include RulesetID if available. The tool accepts both Logpush and GraphQL capitalisation. Use one zone and time range per file. It counts supplied rows without deduplication or sampling adjustments. Chart downloads such as custom-rules totals lack the required event fields.

```sh
python3 tools/waf_report.py --file events.json
python3 tools/waf_report.py --file firewall.ndjson --host www.example.com
```

**Live report** uses the [GraphQL Analytics API](https://developers.cloudflare.com/analytics/graphql-api/tutorials/querying-firewall-events/) for one zone per run. The grouped dataset requires [plan access](https://developers.cloudflare.com/analytics/graphql-api/errors/). Use a scoped [Account → Account Analytics → Read token](https://developers.cloudflare.com/analytics/graphql-api/getting-started/authentication/api-token-auth/) restricted to the resources you need. Set CF_ANALYTICS_TOKEN privately via your secret manager or a hidden prompt. Never put tokens in the command line, repository or support tickets.

For example, in Bash, with your own zone ID and hostname, run

```bash
export CF_ZONE_ID='replace-with-your-zone-id'
read -rsp 'Cloudflare Analytics token: ' CF_ANALYTICS_TOKEN
echo
export CF_ANALYTICS_TOKEN
python3 tools/waf_report.py --minutes 360
python3 tools/waf_report.py --host www.example.com --minutes 15
unset CF_ANALYTICS_TOKEN
```

Add `--end 2026-01-01T12:00:00Z` with a **recent** UTC timestamp inside your retention period to reproduce an incident. Start is inclusive and end is exclusive. The default is the last 60 minutes through the last complete minute. Allow for ingestion delays. Cloudflare may estimate counts using adaptive sampling. Shorten the window if the API reports a limit or the tool reaches 1,000 groups.

Example output with fictional data

```text
Custom rules · www.example.com · UA-02 Scanner identifiers
Rule example-02
126 block, 4 log

Managed rules · www.example.com · Example managed rule
Rule example-03
9 managedChallenge
```

The report keeps each action code distinct, including challenge outcomes. An unnamed rule can still be looked up by ID. It omits visitor IPs, query strings and request bodies. Hostnames and rule descriptions may still be confidential.

## Decide whether protection improved

- Compare the same hours, hostname and paths with similar traffic. Exclude maintenance blocks. Review changes in successful sign-ins, API errors, verified crawler access, origin requests and 5xx responses. Higher block counts alone do not measure effectiveness.
- If a managed rule looks quiet, check deployment, [exceptions](https://developers.cloudflare.com/waf/managed-rules/waf-exceptions/) and [phase order](https://developers.cloudflare.com/waf/reference/phases/). An earlier custom block can prevent a later rule from running. No matches alone cannot establish whether the rule ran.
- To investigate a scanner, filter the **same event records** by rule, hostname and User-Agent and check the action. Confirm authorised testing. A label shared by generic scanners and framework indicators cannot identify the framework.
- For continuous reporting, keep [HTTP Requests logs](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/http_requests/) with SecurityAction and SecurityRuleID for the terminating decision. Use corresponding positions in SecurityActions, SecurityRuleIDs and SecuritySources for other matches. Correlate with Firewall Events using zone, timestamp and Ray ID. Treat exported records as sensitive.

[Incident response](incident-response.md) · [Back to README](README.md)
