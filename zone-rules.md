# Zone rules

[Free has 5 custom rules, Pro 20, Business 100 and Enterprise 1,000](https://developers.cloudflare.com/waf/custom-rules/). Existing rules count too. The first two rules work on all plans and leave three Free slots on an empty zone.

## Install

1. Open the proxied domain’s [Security rules](https://dash.cloudflare.com/?to=/:account/:zone/security/security-rules). Choose **Create rule → Custom rules → Edit expression**.
2. Copy one complete block, name the rule and select the action below. Replace examples before deployment.
3. [Test first](https://developers.cloudflare.com/waf/custom-rules/create-dashboard/). For browser sites, start with Managed Challenge. Enterprise can use Log. Keep challenges away from APIs, webhooks and machine clients.
4. Check Security Events and real sign-ins, payments and integrations. Disable the last rule if traffic breaks. Put Log rules before enforcement, then blocks before challenges. Keep deliberate exceptions in place.

## 1. ARTEX signatures and probes

**Free and above · Block after testing · TD-01, TD-02, TD-03**

Matches framework user agents, probe markers, configuration paths, headers and known unsigned JWT patterns. Check authorised testing and any intentional unsigned tokens. A match alone cannot establish who sent the request.

```text
((lower(http.user_agent) contains "artex-readonly/"
 or lower(http.user_agent) contains "artex-pentest/"
 or lower(http.user_agent) contains "artex-audit/"
 or lower(http.user_agent) contains "artex-verify/"
 or lower(http.user_agent) contains "artex-spawn/"
 or lower(http.user_agent) contains "artex-enrich/"
 or lower(http.user_agent) contains "artex-worker/"
 or lower(http.user_agent) contains "artex-i21861-canary"
 or lower(http.user_agent) contains "artex-canary-"
 or lower(http.user_agent) contains "artex-authorized-pentest"
 or lower(http.user_agent) contains "mozilla/5.0 artex"
 or lower(http.user_agent) contains "mozilla/5.0 (artex)"
 or lower(http.user_agent) contains "scopeweaver"
 or lower(http.user_agent) contains "spa-api-recon"
 or lower(http.user_agent) contains "(artex-recon"
 or lower(http.user_agent) contains "antifox-enrich/"
 or lower(http.user_agent) contains "hexstrike-http-framework/"
 or lower(http.user_agent) contains "hexstrike-browseragent/"
 or lower(http.user_agent) contains "cyberstrikeai-webshell/"
 or http.user_agent contains "ArtExVerify/1.0"
 or http.user_agent contains "ArtEx/1.0"
 or starts_with(http.user_agent, "CyberStrikeAI/")
 or starts_with(http.user_agent, "artex-agent")
 or starts_with(http.user_agent, "artex-judge-")
 or starts_with(http.user_agent, "artex-auth-pentest")))
or ((lower(http.request.uri) contains "zzz-nonexistent"
 or lower(http.request.uri) contains "zzz_nonexistent"
 or lower(http.request.uri) contains "notexist-xyz"
 or lower(http.request.uri) contains "artex_write_probe"
 or lower(http.request.uri) contains "artx_persist_ok"
 or lower(http.request.uri) contains "artex_control_marker_zz9q"
 or lower(http.request.uri) contains "artex-probe-"
 or lower(http.request.uri) contains "code=aaaa&state=notvalidb64!!"
 or lower(http.request.uri) contains "code=aaaa&state=notvalidb64%21%21"
 or lower(http.request.uri) contains "hexstrikexsstest123"
 or lower(http.request.uri) contains "osprobe_"
 or lower(http.request.uri) contains "osprobe%5f"
 or starts_with(http.request.uri, "/.claude/.credentials.json")
 or starts_with(http.request.uri, "/.config/claude/.credentials.json")
 or starts_with(http.request.uri, "/.claude/settings.json")
 or starts_with(http.request.uri, "/.claude/settings.local.json")
 or starts_with(http.request.uri, "/.claude/mcp.json")
 or starts_with(http.request.uri, "/.mcp.json")
 or starts_with(http.request.uri, "/.cursor/mcp.json")
 or starts_with(http.request.uri, "/.cursor/mcp_config.json")
 or starts_with(http.request.uri, "/.vscode/mcp.json")
 or starts_with(http.request.uri, "/.mcp/config.json")
 or any(lower(http.request.headers.names[*])[*] == "x-artx-key")
 or any(lower(http.request.headers.names[*])[*] == "x-artex-replay-nonce")))
or ((http.request.uri contains "eyJhbGciOiJub25lI"
 or http.request.uri contains "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lI"
 or http.request.uri contains "eyJhbGciOiJOb25lI"
 or http.request.uri contains "eyJhbGciOiJOT05FI"
 or any(http.request.headers["authorization"][*] contains "eyJhbGciOiJub25lI")
 or any(http.request.headers["authorization"][*] contains "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lI")
 or any(http.request.headers["authorization"][*] contains "eyJhbGciOiJOb25lI")
 or any(http.request.headers["authorization"][*] contains "eyJhbGciOiJOT05FI")))
```

## 2. Scanner traffic

**Free and above · Managed Challenge · TD-05**

Both options extend TD-05 with version-independent FFUF checks. Keep this rule separate from Rule 1 so a scanner match has its own event label. A client can set any User-Agent. Check approved testing before enforcement.

Choose **one** version. This first version needs no account list. For TD-06, review the [IP addresses reported by ThreatDefence](reported-ips.md) before expanding the list option below.

```text
((lower(http.user_agent) contains "fuzz faster u fool"
 or starts_with(lower(http.user_agent), "ffuf/")
 or lower(http.user_agent) contains "mozilla/5.0 (compatible exploit)"
 or lower(http.user_agent) contains "reconprobe/1.0"
 or lower(http.user_agent) contains "norma/0.4"
 or lower(http.user_agent) contains "azure-toolkit/1.0"))
```

<details>
<summary>Include reported IPs in the same slot (TD-05 and TD-06)</summary>

[Create an account IP list](https://developers.cloudflare.com/waf/tools/lists/) named `td_agentic_attack_ips` first. Free includes one custom list. Leave an existing list alone if it serves another purpose.

Review [ThreatDefence’s current IP entries](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/waf/cloudflare/ip-list.json) and their review dates. Import only approved, current addresses as a [one-column CSV](https://developers.cloudflare.com/waf/tools/lists/custom-lists/) without a header. To convert a reviewed copy of the JSON array locally, run `jq -r '.[].ip' reviewed.json > approved.csv`. Recheck regularly and remove stale addresses. This rule does not update the list. Shared IPs can affect unrelated users. Skip this version if nobody will maintain the list.

```text
((lower(http.user_agent) contains "fuzz faster u fool"
 or starts_with(lower(http.user_agent), "ffuf/")
 or lower(http.user_agent) contains "mozilla/5.0 (compatible exploit)"
 or lower(http.user_agent) contains "reconprobe/1.0"
 or lower(http.user_agent) contains "norma/0.4"
 or lower(http.user_agent) contains "azure-toolkit/1.0"))
or (ip.src in $td_agentic_attack_ips)
```

</details>

<details>
<summary>Optional extra scanner matches for Free and Pro</summary>

For broader coverage append these lines to the end of your chosen Rule 2 expression. They include the ARTEX self-update marker and a subset of UA-02. Confirm that authorised scanners can still run. Avoid challenging generic HTTP libraries by name alone.

```text
or starts_with(lower(http.user_agent), "artex-selfupdate/")
or starts_with(lower(http.user_agent), "sqlmap/")
or starts_with(lower(http.user_agent), "nmap/")
or starts_with(lower(http.user_agent), "nuclei/")
or lower(http.user_agent) contains "nmap scripting engine"
or lower(http.user_agent) contains "projectdiscovery/nuclei"
```

</details>

## 3. Project files and unused methods

**Free and above · Optional Block**. Use if the site does not need TRACE or TRACK. This covers the root `.env` and `.git/` paths.

```text
((lower(http.request.uri.path) eq "/.env" or starts_with(lower(http.request.uri.path), "/.git/")))
or (http.request.method in {"TRACE" "TRACK"})
```

Optional additions to Rule 3, each starting with `or`. Only add the lines that fit your site.

**WordPress XML-RPC** · Can break Jetpack, mobile apps and remote publishing.

```text
or lower(http.request.uri.path) eq "/xmlrpc.php"
```

**WSUS · TD-09** · Only if you intentionally deny public access to these administration and synchronisation endpoints.

```text
or (lower(http.request.uri) contains "/apiremoting30/webservice.asmx" or lower(http.request.uri) contains "/serversyncwebservice/serversyncwebservice.asmx" or lower(http.request.uri) contains "/reportingwebservice/reportingwebservice.asmx")
```

## 4. WordPress sign-in

**Free and above · Optional Managed Challenge**. Only for sites using browser-based WordPress sign-in.

```text
lower(http.request.uri.path) eq "/wp-login.php"
```

## 5. Visitors outside a home country

**Free and above · Optional Managed Challenge**. Replace `AU` with your two-letter country code. This affects all proxied traffic outside that country, including travellers, APIs and webhooks. Omit it on mixed-use zones unless you add a browser-only scope.

```text
ip.src.country ne "AU"
```

### Optional exception for verified search crawlers

For a geographic browser challenge, **replace** the country-only example above with the following. Limit the exception to the exact public routes crawlers need. Replace the host, paths and countries. Use only on a browser-only host. This example still challenges requests outside the selected countries on other paths, including login.

```text
(http.host eq "www.example.com"
 and not (ip.src.country in {"AU" "NZ"})
 and not (
   cf.client.bot
   and cf.verified_bot_category eq "Search Engine Crawler"
   and http.request.method in {"GET" "HEAD"}
   and http.request.uri.path in {"/" "/robots.txt" "/sitemap.xml" "/news"}
 ))
```

Only this custom rule changes. Keep managed WAF, login protection, rate limits and other custom rules in effect. Add actual public pages and rendering assets after checking crawler traffic. Never trust a crawler name in the User-Agent alone. If an earlier account rule blocks legitimate crawls, adjust that specific rule at its own scope. [Verified bot categories](https://developers.cloudflare.com/bots/concepts/bot/verified-bots/) · [Check the decision](verification.md)

## Login rate limit

**Free and above · Optional**. Use [Create rule → Rate limiting rules](https://developers.cloudflare.com/waf/rate-limiting-rules/create-zone-dashboard/). Free has one rate limiting rule, separate from its five custom rules. Check for an existing limit before using the slot.

**Choose one per Free zone.** In the dashboard, set **URI Path → equals** to the actual path, or use the corresponding expression. Count by **IP** over **10 seconds**. The thresholds below are illustrative. Adjust them to your traffic before enabling **Block** for **10 seconds**.

| Use case | Match expression | Example requests per IP in 10 seconds |
| --- | --- | ---: |
| Application login | `http.request.uri.path eq "/login"` | 20 |
| WordPress sign-in | `http.request.uri.path eq "/wp-login.php"` | 20 |
| Dedicated account recovery endpoint | `http.request.uri.path eq "/forgot-password"` | 10 |

Use the recovery example only if the application handles recovery on its own path. Keep per-account and per-recipient limits in the application. For WordPress, the same path may also handle registration and password resets.

Each example counts **all** requests to that exact path across proxied hostnames in the zone, including successful logins and page loads. Skip it if unrelated apps share the path. Choose a threshold above healthy peaks, including offices and mobile users sharing an IP. Watch for legitimate 429 responses and disable the rule if sign-ins suffer.

[Plan options](https://developers.cloudflare.com/waf/rate-limiting-rules/) include hostname matching on Pro and above. Business and above can also match the method and count specific response codes. Confirm how your app signals failure before using response counters. See [Enterprise examples](enterprise.md#rate-limits) for separate login, recovery and API limits.

## WAF attack score class

**Business and above · Optional custom rule**. Enable [attack score detection](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.waf.score.class/) and review the attack class in Security Analytics. Replace the hostname and path with a confirmed browser page. Start with Log on Enterprise. Consider Managed Challenge only after checking legitimate matches.

```text
(http.host eq "www.example.com"
 and http.request.method eq "GET"
 and http.request.uri.path eq "/login"
 and cf.waf.score.class eq "attack")
```

## Extended ARTEX and scanner signatures

**Business or Enterprise · UA-01, UA-02**. The [regular expression operator](https://developers.cloudflare.com/ruleset-engine/rules-language/operators/) requires Business or higher. These patterns overlap Rules 1 and 2. On Business, test with Managed Challenge on browser traffic and consider Block only after review. On Enterprise, start with Log or use the [combined observation](enterprise.md#user-agents).

```text
(( lower(http.user_agent) matches r"\bartex(?:[-/]|verify/|[ )]|$)"
 or lower(http.user_agent) matches r"\b(?:scopeweaver|spa-api-recon)\b" ) or ( lower(http.user_agent) matches r"\b(?:ffuf|feroxbuster|gobuster|dirbuster|dirsearch|wfuzz|nikto|whatweb|whatwaf|wafw00f|nmap|masscan|zgrab2?|nuclei|shortscan)\b"
 or lower(http.user_agent) matches r"\b(?:sqlmap|sqlninja|ghauri|commix|fimap|xsstrike|xsser|wpscan|joomscan|droopescan|cmsmap|wprecon|wpprobe)\b"
 or lower(http.user_agent) matches r"\b(?:arachni|wapiti|w3af|skipfish|webshag|openvas|nessus|acunetix|owasp[ -]zap|burp suite|libwhisker|jbrofuzz)\b"
 or lower(http.user_agent) matches r"\b(?:dotdotpwn|kadimus|lfisuite|lfimap|graphw00f|graphql-cop|sstimap|tplmap|tinja|nettacker|ironwasp)\b"
 or lower(http.user_agent) matches r"^fuzz faster u fool|nmap scripting engine|projectdiscovery/nuclei" ))
```

## Combining rules

Only join conditions that should receive the same action and scope. Wrap each condition in parentheses, join with `or` and stay under [4,096 characters](https://developers.cloudflare.com/ruleset-engine/rules-language/expressions/). A combined rule shares one event label. Split it for individual reporting if you have the capacity.

[Enterprise rules](enterprise.md) · [ThreatDefence source](https://github.com/ThreatDefence/agentic-attack-detections/tree/1f295154592ecee34869c9cb448fdea12b5ba3bd/waf/cloudflare) · [MIT licence](LICENSE)
