# Protect an admin panel with Cloudflare Access

For the WAF reporting Worker, follow the [dedicated Access and deployment guide](worker/ACCESS.md). It protects the whole hostname including the API.

Protect a dashboard you host at `admin.example.com`. Visitors must enter a **six-digit code** sent to their `@example.com` inbox before they reach the dashboard login. Replace both examples with your own domain.

[Cloudflare Zero Trust Free](https://www.cloudflare.com/plans/zero-trust-services/) includes **up to 50 seats** across your organisation. [One user takes one seat](https://developers.cloudflare.com/cloudflare-one/team-and-resources/users/seat-management/), even across several protected apps.

## 1. Enable email codes

Open [Cloudflare Zero Trust](https://one.dash.cloudflare.com/). If prompted, choose a team name and the Free plan. Under **Integrations → Identity providers**, add [One-time PIN](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/) if it is missing.

## 2. Add the dashboard

1. Go to **Access controls → Applications → Create new application → Self-hosted and private**.
2. Name it **Admin dashboard**. Choose **Add public hostname**, select your active domain and enter `admin` as the subdomain. Leave the path blank to cover the whole hostname.
3. Under **Access policies**, create a policy using the example below.

## 3. Allow staff by email domain

Name the policy **Staff dashboard** and set the action to **Allow**.

| Rule | Selector | Value |
| --- | --- | --- |
| Include | Emails ending in | `@example.com` |
| Require | Login methods | One-time PIN |

**Every mailbox on the chosen domain qualifies.** Use a domain you control. For a small admin team, replace the domain row with **Include → Emails** and list individual addresses.

Keep the PIN under **Require**. [Include rules use OR](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/common-policies/). Adding the PIN as another Include could admit people outside your domain.

Attach the policy. Select **One-time PIN** as the app’s only identity provider, choose a session duration (for example, eight hours) and save. Check for other Allow or Bypass policies that could grant wider access.

## 4. Connect and test

- Route the hostname through Cloudflare. For a new dashboard, create the Access app before publishing the route. With Cloudflare Tunnel, enable **Protect with Access** for this app. For an existing proxied site, [validate the Access token at the origin](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/) and [restrict direct access to the origin](origin.md).
- Keep an authorised recovery session open. In a private window, visit your dashboard, enter an allowed email and select **Send login code**. Enter the newest six-digit PIN within **10 minutes**. You should reach the dashboard login.
- In a separate private session, confirm an address outside your domain cannot enter. Keep the dashboard’s own authentication and MFA enabled. Email PIN alone is a single factor.

**Sharing a hostname with a public site?** Protect `example.com/admin` and check any separate login and admin API paths. [A wildcard such as `/admin/*` misses `/admin` itself](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/app-paths/). Confirm public pages still work.
