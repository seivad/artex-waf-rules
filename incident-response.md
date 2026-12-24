# Respond to an HTTP traffic spike

## Find the impact

[Review individual rules and their actions](verification.md) in one time window before changing enforcement.

1. Record the affected hostname, path, method, status, UTC window and a sample Ray ID. Compare traffic with a similar healthy period. Separate browsers, native apps, APIs and monitoring.
2. Use **Analytics** for overall traffic and **Events** for requests that matched security controls. Dashboard data can be sampled. Compare with CDN, load balancer and application logs to identify which layer returned the error.
3. Review recent deployments and [Audit Logs](https://dash.cloudflare.com/?to=/:account/audit-log). Check [DNS proxy status](https://dash.cloudflare.com/?to=/:account/:zone/dns/records) and the [origin configuration](origin.md) if application traffic is missing from the expected Cloudflare path.

| Scope | Investigate | Review controls |
| --- | --- | --- |
| One zone | [Security Analytics and Events](https://dash.cloudflare.com/?to=/:account/:zone/security/analytics) | [Security rules](https://dash.cloudflare.com/?to=/:account/:zone/security/security-rules) · [Settings](https://dash.cloudflare.com/?to=/:account/:zone/security/settings) |
| Account, where entitled | [Analytics](https://dash.cloudflare.com/?to=/:account/security-center/analytics) · [Events](https://dash.cloudflare.com/?to=/:account/security-center/events) · [Logpush](https://dash.cloudflare.com/?to=/:account/logs) | [Account WAF](https://dash.cloudflare.com/?to=/:account/application-security/waf) · [Lists](https://dash.cloudflare.com/?to=/:account/configurations) · [Security Insights](https://dash.cloudflare.com/?to=/:account/security-center) |

## Limit disruption

- Compare suspicious activity with [ThreatDefence’s reported IPs](reported-ips.md). Check the review date and corroborate the match in your own logs before acting.
- Save the working configuration, rule order, scope and action. Assign an owner, review time and rollback criteria. Change one control at a time.
- For a confirmed pattern, target only the affected host and routes with a [custom rule](zone-rules.md). For bursts on one path, consider a [zone rate limit](zone-rules.md#login-rate-limit). For repeated errors across paths, review [Enterprise counters](enterprise.md#rate-limits). Use Log first where available. Keep browser challenges away from machine clients.
- For severe HTTP DDoS incidents only, consider [Under Attack mode](https://developers.cloudflare.com/fundamentals/reference/under-attack-mode/) as a last resort. For selected pages, use [Rules overview](https://dash.cloudflare.com/?to=/:account/:zone/rules/overview) → **Configuration Rules → I'm Under Attack**. The zone-wide switch is in **Overview → Quick Actions**. The interstitial can disrupt APIs, webhooks and single-page apps. Set a removal time.

## Verify and recover

- Compare successful sign-ins, recovery, payments, API calls, challenge completions, 429s, 5xx errors and origin load with the baseline. Confirm legitimate users can complete each flow.
- If impact increases, restore the prior scope, return the affected rule to Log where available or disable the new deployment. Correct an account block at the account level. Remove temporary Under Attack settings and repeat the same checks.
- Review [Security Insights](https://developers.cloudflare.com/security/security-insights/review-insights/), log coverage and outstanding exceptions. Retire expired IP indicators and temporary rules. Record owners for remaining work.

Keep incident notes private. Redact cookies, tokens, request bodies and personal data.

| UTC time | Owner | Scope and rule ID | Change and reason | Evidence and outcome | Review or rollback time |
| --- | --- | --- | --- | --- | --- |
| — | — | — | — | — | — |

[WAF, bots and AI](security-settings.md) · [Back to README](README.md)
