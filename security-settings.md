# WAF, bots and AI crawlers

Start with one proxied hostname. Record the current settings and test a normal sign-in, checkout and API call before changing anything. Review each change in [Security Analytics](https://dash.cloudflare.com/?to=/:account/:zone/security/analytics) and your application logs.

## Managed WAF

| Plan | What to check in [Security rules](https://dash.cloudflare.com/?to=/:account/:zone/security/security-rules) |
| --- | --- |
| Free | Cloudflare deploys the [Free Managed Ruleset](https://developers.cloudflare.com/waf/get-started/) automatically. Add the [two starter rules](zone-rules.md) if they fit your traffic. |
| Pro and above | Verify the [Cloudflare Managed Ruleset](https://developers.cloudflare.com/waf/managed-rules/reference/cloudflare-managed-ruleset/) is deployed and review exceptions. Pilot the [OWASP Core Ruleset](https://developers.cloudflare.com/waf/managed-rules/reference/owasp-core-ruleset/) separately. It can add false positives with limited extra coverage. |
| Business and above | Consider the [attack score class example](zone-rules.md#waf-attack-score-class) for a sensitive browser page. |
| Enterprise | Inspect [account WAF](https://dash.cloudflare.com/?to=/:account/application-security/waf) before adding zone rules. Check [managed deployments](https://developers.cloudflare.com/waf/account/managed-rulesets/deploy-dashboard/), overrides, exceptions and duplicate coverage. Scope [custom rules](enterprise.md) to a pilot host first. |

If a managed rule interrupts legitimate traffic, identify the rule ID in Security Events. Scope any exception to that rule and the affected requests. Check [evaluation order](https://developers.cloudflare.com/waf/reference/phases/) because a zone exception cannot undo an earlier account block.

## Bot controls

Open [Security → Settings](https://dash.cloudflare.com/?to=/:account/:zone/security/settings) and filter by **Bot traffic**. Choose the product available on the zone. Check monitoring, webhooks, mobile clients and other authorised automation before challenging traffic.

| Product | Starting point |
| --- | --- |
| Free · [Bot Fight Mode](https://developers.cloudflare.com/bots/get-started/free/) | Zone-wide. WAF Skip rules cannot exempt clients. Leave it off if critical integrations need exceptions. |
| Pro, Business and eligible Enterprise · [Super Bot Fight Mode](https://developers.cloudflare.com/bots/get-started/pro/) | Review verified bots and start with definitely automated traffic. If necessary, use a narrowly scoped Skip for this product only. |
| Enterprise with [Bot Management](https://developers.cloudflare.com/bots/plans/) | Start with the [Log examples](enterprise.md#bot-management). A [bot score](https://developers.cloudflare.com/bots/concepts/bot-score/) of 0 means unscored, 1 means automated and 2–29 means likely automated. Exclude verified bots and static assets from browser challenges. |

## Precursor

[Precursor](https://developers.cloudflare.com/cloudflare-challenges/precursor/) uses JavaScript to assess behaviour throughout a session. Check availability in **Security → Settings** as it rolls out across plans.

1. Choose **Monitor**. Open the Precursor settings and set **Show Interstitial** to **Off**. Review existing Interstitial Rules too. The interstitial can still run in Monitor mode.
2. Check **Security → Analytics → Sessions**. Test your content security policy, sign-in, checkout, background requests and mobile clients. Monitor signals leave bot score and challenge clearance unchanged.
3. Choose **Arm** only after reviewing the pilot. Signals can now affect bot score and challenge clearance. If you need an interstitial, scope it to specific browser pages. Keep APIs, webhooks and background requests out.
4. To roll back, remove the pilot interstitial rules, turn off the default interstitial and return to Monitor or Off.

## AI Labyrinth and crawler access

[AI Labyrinth](https://developers.cloudflare.com/bots/additional-configurations/ai-labyrinth/) is available [even on Free](https://developers.cloudflare.com/bots/plans/free/). Enable it in **Security → Settings** on public HTML sites to divert crawlers that follow invisible `nofollow` links. Compare **AI Labyrinth Served** with **AI Labyrinth Crawls**. These metrics measure delivery and crawler behaviour. Neither establishes that a request was blocked. Links may remain briefly after disabling the feature.

For explicit allow or block decisions, review [AI crawler and agent policies](https://developers.cloudflare.com/bots/additional-configurations/block-ai-bots/) separately for search, user-directed agents and training. Consider search visibility and authorised access before changing them. Keep application authentication, [rate limits](zone-rules.md#login-rate-limit) and [origin protection](origin.md) in place.

[Incident response](incident-response.md) · [Back to README](README.md)
