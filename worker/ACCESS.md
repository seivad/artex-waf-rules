# Deploy behind Cloudflare Access from the first request

Use a new Worker name and a dedicated, unused hostname in an active Cloudflare zone. Examples use `waf-report.example.com`. Replace it everywhere. Never repurpose a production route. Run commands from `worker/` after the [setup steps](README.md#setup).

## 1. Protect the hostname before publishing it

1. Open [Cloudflare Zero Trust](https://one.dash.cloudflare.com/). Configure your organisation's identity provider. Prefer MFA through that provider. Note the team domain, for example `your-team.cloudflareaccess.com`.
2. In **Access controls → Policies**, create a reusable **Allow** policy for the reporting group. Use **Include → Emails** with exact approved addresses for a pilot, or an approved identity provider group. Use **Require** for additional checks such as device posture. Verify MFA enforcement with the identity provider. Avoid Everyone, Bypass, broad email domains and extra Allow policies.
3. In **Access controls → Applications → Create new application → Self-hosted and private**, select **Add public hostname**. Enter the dedicated hostname. **Leave the path blank** to cover the page and `/api/report`. Do not add a wildcard. Attach the policy and select only the intended login provider. Set a short session duration, for example one hour, and save.
4. Check for overlapping or more specific applications and policy exceptions. Copy the application's **Application Audience (AUD) Tag**. Use a separate app for each team or data boundary. Do not reuse another application's AUD or the application UUID.

[Self-hosted applications](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/) · [Access policies](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/) · [Access token validation](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)

## 2. Fill in the local configuration

Edit only `wrangler.local.jsonc` from the setup steps.

- Set `name` to a fresh Worker name. Verify the target account before deployment.
- Set `APP_HOST` to the exact lowercase reporting hostname, without a scheme, port or path.
- Set `TEAM_DOMAIN` to the lowercase Access team domain ending in `.cloudflareaccess.com`, without a scheme or trailing slash.
- Set `ACCESS_AUD` to the application's 64-character hexadecimal audience tag.
- Set `CF_ZONE_ID` to the 32-character zone ID for the website being investigated. It can differ from the zone hosting the report. For local files only, leave this placeholder and omit the Analytics secret.
- Keep `routes` empty and both `workers_dev` and `preview_urls` false. Do not configure branch previews, alternate domains, a separate public assets service or a cache override.

The Worker checks HTTPS, the exact host and the signed `Cf-Access-Jwt-Assertion` header on **every path**. It checks the team signing keys, issuer, application audience, expiry and human identity claims. It rejects missing assertions, incorrect settings, service identities and key lookup failures. It does not trust a standalone email header. Access controls who is allowed. Worker verification provides a second check if traffic reaches it directly.

## 3. Stage with no public entry point

Use a deployment identity with appropriate [Workers permissions](https://developers.cloudflare.com/workers/authorization/workers/) and custom domain permissions for the target zone. Authenticate Wrangler separately from the read-only reporting token. If you already use a deployment identity, skip the interactive login. Confirm the account with `whoami`.

```sh
npx wrangler login
npx wrangler whoami
npx wrangler deploy --dry-run --config wrangler.local.jsonc
npm run deploy
```

In [Workers & Pages](https://dash.cloudflare.com/?to=/:account/workers-and-pages), open the new Worker and check **Settings → Domains & Routes**. Confirm no hostname, workers.dev endpoint or preview URL is active before adding any secret. If anything is unexpected, stop and remove that exposure first.

## 4. Add the read-only secret for live reports

Skip this step for a file-only installation. Create a separate [Analytics API token](https://developers.cloudflare.com/analytics/graphql-api/getting-started/authentication/api-token-auth/) with **Account → Account Analytics → Read**. Restrict it to the required account and zone resources wherever available. The Worker has a fixed zone ID. Do not use a global API key, a deployment token or an Access service token. Confirm your plan supports [the grouped analytics dataset](https://developers.cloudflare.com/analytics/graphql-api/errors/).

```sh
npx wrangler secret put CF_ANALYTICS_TOKEN --config wrangler.local.jsonc
```

Enter the token at the hidden prompt. [Updating a Worker secret](https://developers.cloudflare.com/workers/configuration/secrets/) deploys a new version. Keep routes empty during this first setup. Never send the token to the browser or commit it.

## 5. Publish only the protected hostname

Recheck the Access app and policy from step 1. In the local config, replace the empty routes array with a single [custom domain](https://developers.cloudflare.com/workers/configuration/routing/custom-domains/). The pattern must match APP_HOST and the Access hostname exactly.

```jsonc
"routes": [
  { "pattern": "waf-report.example.com", "custom_domain": true }
],
```

```sh
npx wrangler deploy --dry-run --config wrangler.local.jsonc
npm run deploy
```

Wait for the certificate and DNS to be ready. Confirm that this is the only public hostname and both developer URL options remain disabled. Keep using the same local config for subsequent deployments.

## 6. Verify the boundary

- In a fresh private session, open the reporting hostname and then `/api/report`. Access should prompt or deny before showing the page or API. No report data should appear. A bare Worker 403 protects data but indicates that the Access login flow needs checking.
- Sign in with a user outside the policy. Confirm denial. If using posture requirements, verify a noncompliant device is denied too. Review [Access authentication logs](https://developers.cloudflare.com/cloudflare-one/insights/logs/dashboard-logs/access-authentication-logs/).
- Sign in as an allowed analyst. Try the local sample in the README. With a live token, run a 15-minute report and compare one rule against Security Events using the same zone, hostname and UTC interval.
- Repeated 403 responses after login usually warrant checking APP_HOST, team domain, AUD and identity claims. A missing live secret returns 503. Check Analytics permissions, plan and retention for upstream errors. The application sets no-store headers. Do not override those with cache rules. Review Workers log and trace retention and restrict access to operators.

## Disable or roll back

Remove the custom domain from the Worker first. Return the local routes setting to an empty array to prevent accidental republication. Keep Access in place until the hostname is no longer reachable. Revoke the Analytics API token if exposure is suspected and review access logs. Redeploy a known-good, Access-verified version while unbound and repeat the checks before restoring the domain.
