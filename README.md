# ARTEX WAF rules

Cloudflare WAF rules and setup guides to help limit attacks from ARTEX and other AI frameworks.

**Recommended TLS baseline** · In **SSL/TLS → Edge Certificates**, enable [TLS 1.3](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/tls-13/). Set [Minimum TLS Version](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/) to **1.3** after confirming all required browsers, apps and API clients support it. Keep **1.2** as the minimum if older clients still need access.

## Start with your plan

| Plan | Rules to try |
| --- | --- |
| Free and above | [Two starter rules](zone-rules.md#install) use **2 of 5 Free custom rule slots**. Choose [one separate rate limit](zone-rules.md#login-rate-limit) for login, WordPress or recovery. |
| Pro and above | [Cloudflare Managed Ruleset and OWASP](security-settings.md#managed-waf) |
| Business and above | [WAF attack score](zone-rules.md#waf-attack-score-class) and [extended scanner signatures](zone-rules.md#extended-artex-and-scanner-signatures) |
| Enterprise | [IP intelligence](enterprise.md#ip-intelligence), [Bot Management detections](enterprise.md#bot-management) and [advanced rate limits](enterprise.md#rate-limits). Check [add-on requirements](enterprise.md#requirements). |

In [Security rules](https://dash.cloudflare.com/?to=/:account/:zone/security/security-rules), choose **Custom rules** or **Rate limiting rules** as directed. Replace example hosts and paths before deploying.

**Rules can block legitimate traffic.** Test one change at a time. Review Security Events and check sign-ins, payments and integrations before expanding coverage.

## See which rules fired

[Verify WAF actions](verification.md) in the dashboard or use the [private WAF reporting Worker](worker/README.md). See each hostname, security product, rule name, ID and action together. Separate [framework and scanner observations](enterprise.md#separate-framework-and-scanner-observations) when individual labels matter.

[Start with Cloudflare Access](worker/ACCESS.md) before publishing the reporting hostname. The [Wrangler template](worker/wrangler.jsonc) starts with no public routes. Review live Analytics or process local exports in the browser.

## Security guides

- [Scope a verified search crawler exception](zone-rules.md#optional-exception-for-verified-search-crawlers) to one geographic challenge.
- [Protect the origin](origin.md) with Cloudflare Tunnel or Authenticated Origin Pulls (AOP) and firewall restrictions.
- [Configure managed WAF and bot controls](security-settings.md), including OWASP, Precursor, AI Labyrinth and AI crawler policies.
- [Protect admin panels with Access](access.md) using email codes for up to 50 users free.
- [Review IPs reported by ThreatDefence](reported-ips.md) with confidence levels, sources and review dates.
- [Respond to an incident](incident-response.md) and roll back temporary changes.

Personal project. No affiliation with Cloudflare. No warranty. Use at your own risk.

Includes [ThreatDefence signatures](https://github.com/ThreatDefence/agentic-attack-detections/tree/1f295154592ecee34869c9cb448fdea12b5ba3bd/waf/cloudflare) under the [MIT licence](LICENSE).
