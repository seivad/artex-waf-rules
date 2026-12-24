# Which rule acted on a request?

Use [Security Events](https://developers.cloudflare.com/waf/analytics/security-events/) to connect the hostname, product, rule and action on the **same event**. A single request may produce multiple events. The [request outcome](https://developers.cloudflare.com/waf/analytics/security-analytics/) counts blocked or challenged requests as mitigated. Log, Skip and Allow are separate decisions.

## In the dashboard

1. Open [Security → Analytics](https://dash.cloudflare.com/?to=/:account/:zone/security/analytics) and select **Events**. Enterprise can start at [account Events](https://dash.cloudflare.com/?to=/:account/security-center/events). Filter to one zone, one hostname and a fixed UTC interval around the change. For a spike start with 15 minutes. Avoid the incomplete last interval.
2. Select **Custom rules** under **Events by service**. In **Top events by source**, filter on the specific custom rule. Review **Events summary** for its action breakdown. Repeat with **Managed rules** and the managed rule ID. Compare like periods with the site online.
3. Under **Sampled logs**, select **Edit columns**. Include time, service, action, hostname and rule details where offered. Expand an event for the exact rule ID, description, path and Ray ID. Select a field value to filter or exclude it. Keep the ID even if several deployments have the same name.
4. Check **Block** and **Managed Challenge** separately. Inspect **Log** for observation-only rules and **Skip** for exception coverage. A challenge issued does not prove failure. Review challenge outcomes and successful user journeys before tightening enforcement.
5. For a specific incident, select **Export event JSON** on an expanded event. Keep exports private. On supported plans report exports have a 500-event cap and may be sampled. Separate top lists of actions, rules and clients cannot establish which one matched which.

## Read-only Worker report

[Set up the WAF reporting Worker](worker/README.md) and follow the [Access-first deployment guide](worker/ACCESS.md). The page and API share a single Access application. The Worker validates the signed application token on every request.

Use **Live analytics** to group [Firewall Events](https://developers.cloudflare.com/analytics/graphql-api/tutorials/querying-firewall-events/) by product, rule, hostname and action within one configured zone. Select **Local export** for [Firewall Events JSON or NDJSON](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/firewall_events/). Files stay in the browser. Save a plain text report for the selected product. Counts may be sampled. Keep hostnames and rule descriptions private.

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
