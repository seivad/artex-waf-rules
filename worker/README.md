# Private WAF event review

One Cloudflare Worker serves the reporting page and its read-only API under a single Cloudflare Access application. Use one deployment per zone and analyst group. Everyone admitted can read the configured zone's report across **all** its hosts. The host filter is for analysis only.

- **Live analytics** groups Cloudflare security events by service, hostname, rule ID, ruleset ID, description and action. Choose the last 1–1,440 minutes or a fixed UTC end time. The default is 60 minutes ending at the last complete minute. Results may be sampled.
- **Local export** reads flat Firewall Events JSON or NDJSON in your browser. No file goes to the Worker. You can run this mode without any Analytics token.
- Select a product to isolate managed WAF, custom rules or rate limits. **Save text report** downloads the current view. Treat downloads as private. The application has no persistent report storage.

## Setup

Use a current Node.js LTS release (22 or newer), npm, a Cloudflare account with an active domain, and permission to configure Access and publish a Worker. The pinned Wrangler CLI is installed locally.

```sh
git clone https://github.com/seivad/artex-waf-rules.git
cd artex-waf-rules/worker
npm ci
npm test
cp wrangler.jsonc wrangler.local.jsonc
```

**[Set up Access and deploy in stages](ACCESS.md)** before adding a hostname. The checked-in [wrangler.jsonc](wrangler.jsonc) disables workers.dev and version URLs and starts with no routes. The local config is ignored by Git. Never put the Analytics token in either file.

`npm test` bundles the Worker in dry-run mode, checks report handling and exercises the bundle in Miniflare using temporary test keys and mock Cloudflare responses. It does not contact your account. `npm run check` performs a packaging check only. The default local development address cannot pass the production hostname and Access checks. There is no local sign-in bypass.

## Using the page

Open the exact HTTPS hostname after deployment. Log in with an approved Access identity. Start with **Live analytics**, enter a 15-minute window and use the exact hostname of the site under review. Leave the end time empty for a recent window. For a historical incident enter the end in **UTC**, even when the date picker displays local formatting. The start is inclusive and the end exclusive.

For **Local export**, select one event, an array of flat events or one event per line, up to 10 MiB. Use one time range and zone per file. Include Source and Action, plus ClientRequestHost, RuleID, Description and RulesetID when available. GraphQL-style field names are supported. Chart totals cannot link actions to rules. The report counts each supplied row once without sampling correction or deduplication.

Example with fictional event data

```json
{"Source":"firewallCustom","Action":"block","ClientRequestHost":"www.example.com","Description":"Scanner observation","RuleID":"example-01"}
```

The API accepts same-origin JSON POSTs at `/api/report` from the signed-in browser. Only `minutes`, `end` (UTC with seconds, ending in Z) and `host` are accepted. It queries the configured zone only and never returns the API token. At 1,000 groups the report stops and asks for a narrower window so a partial result cannot be mistaken for a complete total.

Read [how to interpret rule actions](../verification.md). One request can match multiple rules. A spike in matches alone does not prove an attack or establish who sent it.
