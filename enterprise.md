# Enterprise rules

[Zone rules](zone-rules.md) · [ThreatDefence](#threatdefence) · [IP intelligence](#ip-intelligence) · [User agents](#user-agents) · [Bot Management](#bot-management) · [Rate limits](#rate-limits)

**All rules below require Enterprise.** Additional products are listed per rule. **Start in Log**. Treat Block and Managed Challenge as options only after reviewing matches. Do not enforce every alternative together.

- **One zone** · In [Security rules](https://dash.cloudflare.com/?to=/:account/:zone/security/security-rules), choose **Create rule → Custom rules → Edit expression**. Use the rate limiting editor for RL rules.
- **Multiple zones** · Use [account custom rulesets](https://developers.cloudflare.com/waf/account/custom-rulesets/create-dashboard/) or, when entitled, [account rate limiting rulesets](https://developers.cloudflare.com/waf/account/rate-limiting-rulesets/create-dashboard/). Pilot on a single host. For example, use `(http.host eq "www.example.com") and cf.zone.plan eq "ENT"` as the custom ruleset deployment scope.
- **Before deploying** · Replace every example host and path, including those in counting expressions. Check [evaluation order](https://developers.cloudflare.com/waf/reference/phases/). Account blocks can prevent zone rules from running. Place observations before blocks and challenges.
- **After deploying** · Review Security Events, authorised testing, sign-ins and API traffic. Disable a rule if legitimate requests fail. Combining conditions saves slots but shares one event label.

## Requirements

| Label | Check before use |
| --- | --- |
| Advanced Application Security | [Managed IP lists](https://developers.cloudflare.com/waf/tools/lists/managed-lists/) other than open proxies, or [request body inspection](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/http.request.body.raw/) |
| Bot Management | [Bot scores and detection fields](https://developers.cloudflare.com/bots/plans/) on every targeted zone |
| WAF Attack Score | [Numeric scoring](https://developers.cloudflare.com/waf/detections/attack-score/) enabled |
| `$td_agentic_attack_ips` | A maintained [ThreatDefence IP list](reported-ips.md) in the same account |
| Advanced Rate Limiting | [Host and other counter characteristics](https://developers.cloudflare.com/waf/rate-limiting-rules/) included in your contract |

## ThreatDefence

Start with the [core rules](zone-rules.md). To observe TD-06 separately, use **Log** with `ip.src in $td_agentic_attack_ips` and leave the reported list out of the scanner challenge.

### TD-04 · Request body marker

**Advanced Application Security · Log, then consider Block.** Inspection is subject to body size limits.

```text
http.request.body.raw contains "OSPROBE_"
```

### TD-07 and TD-08 · AI page readers and Hermes results

**Log only.** This includes legitimate AI tools.

```text
((http.user_agent contains "Claude-User (claude-code/"
 or starts_with(http.user_agent, "QwenCode/")
 or starts_with(http.user_agent, "KimiCLI/")
 or starts_with(http.user_agent, "opencode/")
 or starts_with(http.user_agent, "agent-zero/")))
or (http.request.uri contains "/hermes-results/")
```

## IP intelligence

Keep specific observations ahead of broad enforcement. VPN use alone is a weak signal.

### IP-01 and IP-02 · Botnets and malware

**Log, then consider Block.** Requires Advanced Application Security. Review shared networks and exceptions before blocking.

```text
((ip.src in $cf.botnetcc)
or (ip.src in $cf.malware))
```

### IP-03 · High-risk anonymous traffic

**Log, then consider Block.** Requires Advanced Application Security · WAF Attack Score. WAF score 1–20 from a proxy, VPN or anonymiser.

```text
(( ( ip.src in $cf.open_proxies or ip.src in $cf.anonymizer or ip.src in $cf.vpn )
 and cf.waf.score ge 1
 and cf.waf.score le 20 ))
```

### IP-04 · Definite automation via open proxies

**Log, then consider Block.** Requires Bot Management. Exclude approved automation. The open proxy list is included with Enterprise.

```text
(( ip.src in $cf.open_proxies
 and cf.bot_management.score eq 1
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource ))
```

### IP-05 / BM-08 · Anonymous browser automation

**Log, then consider Managed Challenge.** Requires Advanced Application Security · Bot Management. Use only on confirmed HTML GET routes. IP-05 and BM-08 share the same logic. Choose the public or sign-in host and its exact paths. Check overlap with BM-07.

```text
http.host eq "login.example.com"
 and (( ( ip.src in $cf.anonymizer or ip.src in $cf.vpn or ip.src in $cf.open_proxies )
 and cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource
 and http.request.method eq "GET"
 and http.request.uri.path in {"/login" "/register" "/forgot-password"} ))
```

### IP-06 · Reported addresses on threat lists

**Log, then consider Block.** Requires Advanced Application Security · `$td_agentic_attack_ips`. A match on two lists does not identify the framework.

```text
(( ip.src in $td_agentic_attack_ips
 and ( ip.src in $cf.botnetcc or ip.src in $cf.malware or ip.src in $cf.open_proxies ) ))
```

### IP-07 · Reported VPN or anonymiser automation

**Log, then consider Block.** Requires Advanced Application Security · Bot Management · `$td_agentic_attack_ips`. Use instead of BM-02 for a narrower signal.

```text
(( ip.src in $td_agentic_attack_ips
 and ( ip.src in $cf.anonymizer or ip.src in $cf.vpn )
 and cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and not cf.bot_management.verified_bot ))
```

### IP-08 · VPN and anonymiser visibility

**Log only.** Requires Advanced Application Security. Use to establish normal traffic volume.

```text
(( ip.src in $cf.vpn or ip.src in $cf.anonymizer ))
```

### IP-09 · Reported addresses with a high-risk payload

**Log, then consider Block.** Requires WAF Attack Score · `$td_agentic_attack_ips`. No bot score required.

```text
(( ip.src in $td_agentic_attack_ips
 and cf.waf.score ge 1
 and cf.waf.score le 20 ))
```

## User agents

### UA-01 and UA-02 and UA-03 · ARTEX, scanners and common clients

**Log only.** Includes common API clients such as curl and Python. Use the [narrower Business expression](zone-rules.md#extended-artex-and-scanner-signatures) for UA-01 and UA-02 alone.

```text
(( lower(http.user_agent) matches r"\bartex(?:[-/]|verify/|[ )]|$)"
 or lower(http.user_agent) matches r"\b(?:scopeweaver|spa-api-recon)\b" )
or ( lower(http.user_agent) matches r"\b(?:ffuf|feroxbuster|gobuster|dirbuster|dirsearch|wfuzz|nikto|whatweb|whatwaf|wafw00f|nmap|masscan|zgrab2?|nuclei|shortscan)\b"
 or lower(http.user_agent) matches r"\b(?:sqlmap|sqlninja|ghauri|commix|fimap|xsstrike|xsser|wpscan|joomscan|droopescan|cmsmap|wprecon|wpprobe)\b"
 or lower(http.user_agent) matches r"\b(?:arachni|wapiti|w3af|skipfish|webshag|openvas|nessus|acunetix|owasp[ -]zap|burp suite|libwhisker|jbrofuzz)\b"
 or lower(http.user_agent) matches r"\b(?:dotdotpwn|kadimus|lfisuite|lfimap|graphw00f|graphql-cop|sstimap|tplmap|tinja|nettacker|ironwasp)\b"
 or lower(http.user_agent) matches r"^fuzz faster u fool|nmap scripting engine|projectdiscovery/nuclei" )
or ( lower(http.user_agent) matches r"^(?:curl|norma|wget|go-http-client|python-requests|python-httpx|python-urllib|libwww-perl|httpie)/" ))
```

### Separate framework and scanner observations

Use these two **Log** rules instead of the combined observation if you need separate event names. Place them before enforcement at the same scope. Replace the hostname or constrain the account deployment. Keep approved monitoring and shared HTTP clients out of automatic blocks. Check [which rule fired](verification.md) before changing actions.

**UA-01 · Framework identifiers**

```text
(http.host eq "www.example.com"
 and (lower(http.user_agent) matches r"\bartex(?:[-/]|verify/|[ )]|$)"
      or lower(http.user_agent) matches r"\b(?:scopeweaver|spa-api-recon)\b"))
```

**UA-02 · Scanner identifiers**

```text
(http.host eq "www.example.com"
 and (lower(http.user_agent) matches r"\b(?:ffuf|feroxbuster|gobuster|dirbuster|dirsearch|wfuzz|nikto|whatweb|whatwaf|wafw00f|nmap|masscan|zgrab2?|nuclei|shortscan)\b"
      or lower(http.user_agent) matches r"\b(?:sqlmap|sqlninja|ghauri|commix|fimap|xsstrike|xsser|wpscan|joomscan|droopescan|cmsmap|wprecon|wpprobe)\b"
      or lower(http.user_agent) matches r"\b(?:arachni|wapiti|w3af|skipfish|webshag|openvas|nessus|acunetix|owasp[ -]zap|burp suite|libwhisker|jbrofuzz)\b"
      or lower(http.user_agent) matches r"\b(?:dotdotpwn|kadimus|lfisuite|lfimap|graphw00f|graphql-cop|sstimap|tplmap|tinja|nettacker|ironwasp)\b"
      or starts_with(lower(http.user_agent), "fuzz faster u fool")
      or lower(http.user_agent) contains "nmap scripting engine"
      or lower(http.user_agent) contains "projectdiscovery/nuclei"))
```

A scanner match does not identify the orchestration framework. A single request can match both observations.

### UA-04 · High-risk automated clients

**Log, then consider Block.** Requires Bot Management · WAF Attack Score. This narrower alternative is included in BM-01 at the same scope.

```text
(( lower(http.user_agent) matches r"^(?:curl|norma|wget|go-http-client|python-requests|python-httpx|python-urllib|libwww-perl|httpie)/"
 and cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and cf.waf.score ge 1
 and cf.waf.score le 20
 and not cf.bot_management.verified_bot ))
```

### UA-05 · Automated clients on threat lists

**Log, then consider Block.** Requires Advanced Application Security · Bot Management · `$td_agentic_attack_ips`. Confirm list membership and allow for legitimate monitoring.

```text
(( lower(http.user_agent) matches r"^(?:curl|norma|wget|go-http-client|python-requests|python-httpx|python-urllib|libwww-perl|httpie)/"
 and ( ip.src in $td_agentic_attack_ips or ip.src in $cf.botnetcc or ip.src in $cf.malware or ip.src in $cf.open_proxies )
 and cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and not cf.bot_management.verified_bot ))
```

## Bot Management

Keep Managed Challenge on browser pages. Check the [limits of challenge pages](https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/) before targeting clients.

### BM-01 · Automated requests with a high-risk payload

**Log, then consider Block.** Requires Bot Management · WAF Attack Score. Includes UA-04 for the same host and action.

```text
(( cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and cf.waf.score ge 1
 and cf.waf.score le 20
 and not cf.bot_management.verified_bot ))
```

### BM-02 · Automation from reported addresses

**Log, then consider Block.** Requires Bot Management · `$td_agentic_attack_ips`. Includes IP-07. A block here prevents RL-07 from observing the same requests.

```text
(( ip.src in $td_agentic_attack_ips
 and cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and not cf.bot_management.verified_bot ))
```

### BM-03 · Definite automation on sensitive pages

**Log, then consider Block.** Requires Bot Management. Only apply to confirmed browser pages.

```text
http.host eq "login.example.com"
 and (( cf.bot_management.score eq 1
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource
 and http.request.method eq "GET"
 and http.request.uri.path in {"/login" "/register" "/forgot-password"} ))
```

### BM-04 and BM-06 · Account takeover and residential proxy signals

**Log only.** Requires Bot Management. Split the branches if separate attribution matters.

```text
(( any(cf.bot_management.detection_ids[*] in { 201326592 201326593 201326598 })
 and not cf.bot_management.verified_bot )
or ( any(cf.bot_management.detection_ids[*] eq 50331651)
 and not cf.bot_management.verified_bot ))
```

**BM-06 browser-only alternative · Log only.** To reduce event volume, replace the second branch of the combined rule above with this expression. Keep the first branch for account takeover signals. A residential proxy match alone does not establish abuse.

```text
(http.host eq "login.example.com"
 and http.request.method eq "GET"
 and http.request.uri.path in {"/login" "/register" "/forgot-password"}
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource
 and any(cf.bot_management.detection_ids[*] eq 50331651))
```

### BM-05 · Scraping and enumeration

**Log, then consider Managed Challenge.** Requires Bot Management. Use only for confirmed public HTML pages.

```text
http.host eq "www.example.com"
 and (( any(cf.bot_management.detection_ids[*] in { 50331648 50331649 })
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource
 and http.request.method eq "GET"
 and http.request.uri.path in {"/" "/search" "/locations"} ))
```

### BM-07 · Likely automation on sensitive pages

**Log, then consider Managed Challenge.** Requires Bot Management. Exclude integrations and review overlap with IP-05 / BM-08.

```text
http.host eq "login.example.com"
 and (( cf.bot_management.score ge 2
 and cf.bot_management.score le 29
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource
 and http.request.method eq "GET"
 and http.request.uri.path in {"/login" "/register" "/forgot-password"} ))
```

BM-08 uses the IP-05 expression above. For a single **Log** view of all six detection IDs instead of separate observations, use the filter below. It includes verified bots. It requires Bot Management.

```text
any(cf.bot_management.detection_ids[*] in {201326592 201326593 201326598 50331648 50331649 50331651})
```

| Signal | Detection IDs in the Log filter |
| --- | --- |
| [Account takeover](https://developers.cloudflare.com/bots/additional-configurations/detection-ids/account-takeover-detections/) | `201326592` unusual login failures · `201326593` unusual login volume · `201326598` anomaly relative to the zone baseline |
| [Scraping](https://developers.cloudflare.com/bots/additional-configurations/detection-ids/scraping-detections/) | `50331648` patterns by ASN · `50331649` patterns by JA4 fingerprint |
| [Proxy networks](https://developers.cloudflare.com/bots/additional-configurations/detection-ids/additional-detections/) | `50331651` residential and similar commercial proxies |

### BM-09 · Network anomaly observation

**Log only · Bot Management.** Confirm the [detection ID](https://developers.cloudflare.com/bots/additional-configurations/detection-ids/) and its current label in your zone first. Replace the example ID if your zone reports a different signal. Observe a representative period before making decisions.

```text
(http.host eq "www.example.com"
 and any(cf.bot_management.detection_ids[*] eq 50331656))
```

Compare verified bots, successful user journeys, affected routes and actual actions. Multiple IDs can appear on the same request. An anomaly, a network owner or a shared JA4 fingerprint alone is insufficient evidence to block or identify ARTEX.

## Rate limits

On Free, choose [one zone rate limit for login, WordPress or recovery](zone-rules.md#login-rate-limit).

**Enterprise with Advanced Rate Limiting · Log for at least seven days, including peak traffic.** These thresholds are starting points. Keep a separate counter per rule. For the Log pilot use a 60-second mitigation duration.

1. Choose [Create rule → Rate limiting rules](https://developers.cloudflare.com/waf/rate-limiting-rules/create-zone-dashboard/). Copy the request expression into **When incoming requests match**.
2. Select the listed characteristics, threshold and period. Cloudflare includes the data centre automatically. IP with NAT support relies on cookies and can group visitors without them.
3. Only enable **Custom counting expression** where a second block is supplied. Put that block in **Increment counter when**. Keep the same host and route in both expressions. Response codes belong only in the counter.
4. After validation, consider the indicated action. Use HTTP 429 for blocked requests. Throttling means blocking only requests above the configured rate. See [rate limit parameters](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/).

### RL-01 · Automated endpoint enumeration

**20 requests / 1 min · IP + Host**

Requires Advanced Rate Limiting · Bot Management. Consider a five-minute block after ruling out broken links.

**Request expression**

```text
http.host eq "www.example.com"
 and (( http.request.method in {"GET" "HEAD"}
 and cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource ))
```

**Counting expression**

```text
(http.host eq "www.example.com"
 and (( http.request.method in {"GET" "HEAD"}
 and cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource )))
 and http.response.code in {404 405}
```

### RL-02 · Failed sign-ins

**10 requests / 5 min · IP with NAT support + Host**

Requires Advanced Rate Limiting. Confirm that 401 means a failed sign-in. Consider throttling.

**Request expression**

```text
http.host eq "login.example.com"
 and (( http.request.method eq "POST"
 and http.request.uri.path eq "/login" ))
```

**Counting expression**

```text
(http.host eq "login.example.com"
 and (( http.request.method eq "POST"
 and http.request.uri.path eq "/login" )))
 and http.response.code eq 401
```

### RL-03 · Recovery and OTP sends

**5 requests / 10 min · IP with NAT support + Host + Path**

Requires Advanced Rate Limiting. Include only endpoints that send a message. Consider throttling and add per-recipient cooldowns in the app.

**Request expression**

```text
http.host eq "login.example.com"
 and (( http.request.method eq "POST"
 and http.request.uri.path in {"/forgot-password" "/otp/send"} ))
```

Count every matching request. Leave custom counting off.

### RL-04 · API authorisation failures

**20 requests / 1 min · IP + Host**

Requires Advanced Rate Limiting. Review token retries and shared clients. Consider a five-minute block only for isolated clients.

**Request expression**

```text
http.host eq "api.example.com"
 and (( http.request.method eq "GET"
 and starts_with(http.request.uri.path, "/v1/appointments/") ))
```

**Counting expression**

```text
(http.host eq "api.example.com"
 and (( http.request.method eq "GET"
 and starts_with(http.request.uri.path, "/v1/appointments/") )))
 and http.response.code in {401 403}
```

### RL-05 · Distributed errors by JA4

**100 requests / 1 min · JA4 + Host**

Requires Advanced Rate Limiting · Bot Management. Log only. A JA4 fingerprint can represent many users.

**Request expression**

```text
http.host eq "www.example.com"
 and (( cf.bot_management.ja4 ne ""
 and http.request.method in {"GET" "HEAD"}
 and cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource ))
```

**Counting expression**

```text
(http.host eq "www.example.com"
 and (( cf.bot_management.ja4 ne ""
 and http.request.method in {"GET" "HEAD"}
 and cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource )))
 and http.response.code in {404 405}
```

### RL-06 · Flagged sign-in attempts

**5 requests / 1 min · IP with NAT support + Host**

Requires Advanced Rate Limiting · Bot Management. Confirm the sign-in endpoint is recognised. Consider throttling.

**Request expression**

```text
http.host eq "login.example.com"
 and (( http.request.method eq "POST"
 and http.request.uri.path eq "/login"
 and any(cf.bot_management.detection_ids[*] in {201326592 201326593 201326598}) ))
```

Count every matching request. Leave custom counting off.

### RL-07 · Reported ARTEX volume

**10 requests / 1 min · IP + Host**

Requires Advanced Rate Limiting · Bot Management · `$td_agentic_attack_ips`. Consider throttling only if an earlier rule does not already stop these matches.

**Request expression**

```text
http.host eq "www.example.com"
 and (( ip.src in $td_agentic_attack_ips
 and http.request.method in {"GET" "HEAD"}
 and cf.bot_management.score ge 1
 and cf.bot_management.score le 29
 and not cf.bot_management.verified_bot
 and not cf.bot_management.static_resource ))
```

Count every matching request. Leave custom counting off.

[Back to zone rules](zone-rules.md) · [ThreatDefence source](https://github.com/ThreatDefence/agentic-attack-detections/tree/1f295154592ecee34869c9cb448fdea12b5ba3bd/waf/cloudflare) · [MIT licence](LICENSE)
