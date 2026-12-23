# IP addresses reported by ThreatDefence

[ARTEX (200)](#artex-addresses) · [Other frameworks (59)](#other-framework-addresses) · [Network range (1)](#network-range)

Snapshot taken **23 December 2026 UTC** from the [ThreatDefence Cloudflare feed](https://github.com/ThreatDefence/agentic-attack-detections/blob/2200180bcb1874b16d3c5dfe8f8a11c09fb43d5d/waf/cloudflare/ip-list.json) under the [MIT licence](LICENSE). ThreatDefence compiles reports from multiple sources. The tables preserve its framework tags, confidence ratings, source labels and review dates. Entries tagged with ARTEX and another framework appear once under ARTEX.

**Use these as leads when reviewing traffic.** Hosting addresses can change hands or serve multiple customers. A match alone cannot establish who sent a request. Avoid blanket blocks.

1. Compare with [ThreatDefence’s current list](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/waf/cloudflare/ip-list.json) and your own Security Events. Recheck each entry by its review date or remove it. This copy does not update automatically.
2. If needed, add only reviewed entries to the Cloudflare account list `td_agentic_attack_ips`. See [Rule 2](zone-rules.md#2-scanner-traffic) for CSV import and the optional Managed Challenge. Enterprise customers can [log matches first](enterprise.md#threatdefence).
3. Review the network range separately. A single CIDR entry here covers **256 addresses**.

[Incident response](incident-response.md) · [Back to README](README.md)

## ARTEX addresses

| IPv4 | Framework tags | Confidence | Report source | Review by |
| --- | --- | --- | --- | --- |
| `1.14.104.208` | artex pentagi | low | RST Cloud | 2027-05-01 |
| `2.56.127.146` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `8.208.101.210` | artex | medium | Arctic Wolf Labs | 2027-05-09 |
| `8.217.226.218` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `15.235.160.67` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `18.216.44.64` | artex | low | Threat Landscape | 2027-05-12 |
| `23.158.220.98` | artex | medium | CrowdStrike | 2027-04-05 |
| `23.227.197.229` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `23.227.198.206` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `23.248.249.90` | artex | medium | CrowdStrike | 2027-04-05 |
| `31.31.226.238` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `31.56.209.81` | artex | medium | ReversingLabs | 2027-05-17 |
| `31.77.229.35` | artex | medium | Microsoft | 2027-05-05 |
| `34.156.218.56` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `36.50.135.20` | artex | medium | ThreatDefence | 2027-05-19 |
| `38.76.182.7` | artex | low | Threat Landscape | 2027-05-12 |
| `38.244.50.120` | artex cairn | medium | CrowdStrike | 2027-04-05 |
| `45.5.45.97` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `45.71.45.246` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `45.145.228.25` | artex | medium | Datadog Security Labs | 2027-05-08 |
| `45.153.126.223` | artex | medium | CrowdStrike | 2027-04-27 |
| `45.161.237.184` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `45.172.90.130` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `45.199.130.20` | artex | low | Threat Landscape | 2027-05-12 |
| `45.204.71.197` | artex | low | Threat Landscape | 2027-05-12 |
| `46.23.55.118` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `46.23.55.171` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `46.33.102.18` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `46.167.234.222` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `46.175.172.34` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `47.79.4.33` | artex | medium | Arctic Wolf Labs | 2027-05-09 |
| `49.238.57.250` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `50.236.159.26` | artex | medium | ThreatDefence | 2027-05-19 |
| `51.158.154.152` | artex pentagi | low | RST Cloud | 2027-05-01 |
| `59.126.49.238` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `60.249.180.219` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `64.83.41.91` | artex | low | Threat Landscape | 2027-05-12 |
| `64.83.42.68` | artex | low | Threat Landscape | 2027-05-12 |
| `64.90.7.157` | artex | medium | ReversingLabs | 2027-05-17 |
| `66.165.246.73` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `77.42.39.177` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `80.78.226.43` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `80.250.56.25` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `80.253.237.154` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `81.177.186.247` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `82.158.88.233` | artex | medium | Datadog Security Labs | 2027-05-08 |
| `83.229.121.12` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `84.245.108.83` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `84.247.152.233` | artex pentagi | low | RST Cloud | 2027-05-01 |
| `85.11.167.52` | artex | medium | Microsoft | 2027-05-05 |
| `85.11.168.45` | artex | medium | Microsoft | 2027-05-05 |
| `85.189.58.207` | artex | medium | ReversingLabs | 2027-05-17 |
| `87.229.96.242` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `87.255.201.8` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `88.229.22.232` | artex | medium | Datadog Security Labs | 2027-05-08 |
| `89.28.166.14` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `89.40.206.70` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `89.46.234.50` | artex | medium | CrowdStrike | 2027-04-27 |
| `89.117.145.158` | artex | medium | ReversingLabs | 2027-05-17 |
| `89.203.148.103` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `91.92.103.116` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `91.92.240.238` | artex | medium | Microsoft | 2027-05-05 |
| `91.103.248.111` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `91.205.93.210` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `91.234.162.115` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `93.183.128.31` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `95.133.168.226` | artex | medium | ThreatDefence | 2027-05-19 |
| `101.53.80.20` | artex | medium | CrowdStrike | 2027-04-05 |
| `102.216.154.102` | artex | medium | Datadog Security Labs | 2027-05-08 |
| `102.220.160.54` | artex | medium | ReversingLabs | 2027-05-17 |
| `102.220.160.56` | artex | medium | ReversingLabs | 2027-05-17 |
| `102.220.160.65` | artex | medium | ReversingLabs | 2027-05-17 |
| `103.27.108.213` | artex | medium | ReversingLabs | 2027-05-17 |
| `103.54.154.32` | artex | medium | Datadog Security Labs | 2027-05-08 |
| `103.54.154.40` | artex | medium | Datadog Security Labs | 2027-05-08 |
| `103.72.98.156` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `103.158.45.246` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `103.229.52.185` | artex | medium | ThreatDefence | 2027-05-19 |
| `103.244.149.40` | artex | low | Threat Landscape | 2027-05-12 |
| `103.248.148.84` | artex | medium | CrowdStrike | 2027-04-05 |
| `104.192.80.202` | artex | medium | ThreatDefence | 2027-05-19 |
| `104.194.150.21` | artex | medium | Wiz Research | 2027-04-20 |
| `109.120.37.30` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `109.123.250.22` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `109.237.233.52` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `112.120.34.17` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `121.143.99.191` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `122.45.170.63` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `122.117.135.202` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `124.155.252.63` | artex | medium | CrowdStrike | 2027-04-05 |
| `128.0.182.166` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `132.243.238.34` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `134.175.236.45` | artex | low | Threat Landscape | 2027-05-12 |
| `141.147.178.203` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `144.172.64.60` | artex | medium | Microsoft | 2027-04-19 |
| `144.172.64.99` | artex | medium | Microsoft | 2027-04-19 |
| `144.172.64.128` | artex | medium | Microsoft | 2027-04-19 |
| `146.70.100.98` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `146.70.143.155` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `149.104.29.60` | artex | low | Threat Landscape | 2027-05-12 |
| `149.255.35.138` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `151.237.57.129` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `154.12.61.65` | artex | medium | ReversingLabs | 2027-05-17 |
| `154.26.214.22` | artex | medium | ReversingLabs | 2027-05-17 |
| `154.26.214.75` | artex | medium | ReversingLabs | 2027-05-17 |
| `154.36.136.23` | artex | medium | Datadog Security Labs | 2027-05-08 |
| `154.36.136.197` | artex | medium | Datadog Security Labs | 2027-05-08 |
| `154.64.252.77` | artex | medium | Datadog Security Labs | 2027-05-08 |
| `154.201.79.246` | artex | medium | CrowdStrike | 2027-04-05 |
| `156.240.236.18` | artex | medium | ReversingLabs | 2027-05-17 |
| `158.220.83.23` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `162.217.248.165` | artex | medium | ReversingLabs | 2027-05-17 |
| `167.88.172.97` | artex | medium | Wiz Research | 2027-04-20 |
| `167.250.91.129` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `168.138.192.210` | artex | medium | ReversingLabs | 2027-05-17 |
| `169.128.55.214` | artex | medium | Datadog Security Labs | 2027-05-08 |
| `172.82.66.119` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `172.86.84.225` | artex | medium | ThreatDefence | 2027-05-19 |
| `176.62.228.82` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `176.62.229.206` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `176.121.7.75` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `176.226.140.53` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `177.52.118.155` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `177.74.185.216` | artex | medium | ReversingLabs | 2027-05-17 |
| `177.104.169.18` | artex | medium | ThreatDefence | 2027-05-19 |
| `177.129.204.54` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `178.16.54.129` | artex | medium | Microsoft | 2027-05-05 |
| `178.72.246.229` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `178.77.217.52` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `181.188.202.22` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `185.19.2.152` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `185.19.40.39` | artex | medium | ReversingLabs | 2027-05-17 |
| `185.25.249.207` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `185.38.142.63` | artex | medium | ReversingLabs | 2027-05-17 |
| `185.52.173.122` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `185.67.78.178` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `185.74.60.80` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `185.90.164.4` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `185.90.164.218` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `185.93.93.158` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `185.152.181.15` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `185.160.21.61` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `186.240.202.69` | artex | low | Threat Landscape | 2027-05-12 |
| `186.240.202.78` | artex | low | Threat Landscape | 2027-05-12 |
| `187.15.92.155` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `187.15.95.47` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `187.103.56.47` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `188.75.131.212` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `188.75.152.58` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `188.120.212.214` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `188.130.130.111` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `189.1.185.123` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `190.47.106.10` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `191.187.225.252` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `192.121.47.20` | artex | medium | CrowdStrike | 2027-04-27 |
| `192.163.172.90` | artex | low | Threat Landscape | 2027-05-12 |
| `192.163.172.91` | artex | low | Threat Landscape | 2027-05-12 |
| `192.241.102.190` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `193.86.97.83` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `193.86.97.86` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `193.86.97.89` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `193.86.97.133` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `193.228.206.214` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `194.1.227.97` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `197.248.143.246` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `199.19.95.66` | artex | medium | Microsoft | 2027-05-05 |
| `199.19.95.67` | artex | medium | Microsoft | 2027-05-05 |
| `199.19.95.68` | artex | medium | Microsoft | 2027-05-05 |
| `202.61.160.141` | artex | medium | ReversingLabs | 2027-05-17 |
| `202.61.160.143` | artex | medium | ReversingLabs | 2027-05-17 |
| `202.61.160.146` | artex | medium | ReversingLabs | 2027-05-17 |
| `202.126.93.163` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `203.160.86.12` | artex | medium | ThreatDefence | 2027-05-19 |
| `203.160.133.172` | artex | medium | CrowdStrike | 2027-04-05 |
| `204.194.50.136` | artex | medium | ThreatDefence | 2027-05-19 |
| `204.194.54.78` | artex | medium | ThreatDefence | 2027-05-19 |
| `205.214.59.31` | artex | medium | CrowdStrike | 2027-04-05 |
| `207.180.249.248` | artex | medium | ReversingLabs | 2027-05-17 |
| `209.38.44.23` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `209.209.85.38` | artex | medium | CrowdStrike | 2027-04-05 |
| `211.21.221.71` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `211.73.189.137` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `211.73.189.140` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `211.75.35.49` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `212.49.22.46` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `212.81.208.106` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `212.158.152.61` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `212.158.152.157` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `213.81.174.19` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `213.184.245.27` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `213.191.117.153` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `216.183.125.200` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `216.183.125.201` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `217.76.54.42` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
| `220.83.251.183` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `220.117.140.186` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `220.132.193.35` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `220.133.207.128` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `220.134.98.202` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |
| `220.174.100.46` | artex | medium | FBI PSA I-120526-PSA | 2027-06-03 |

## Other framework addresses

| IPv4 | Framework tags | Confidence | Report source | Review by |
| --- | --- | --- | --- | --- |
| `23.95.170.215` | pentagi | low | RST Cloud | 2027-05-01 |
| `23.226.135.117` | pentagi | low | RST Cloud | 2027-05-01 |
| `31.56.206.187` | cairn | medium | JPCERT/CC JPCERT-AT-2026-0030 | 2027-04-21 |
| `31.59.92.155` | cairn | medium | JPCERT/CC JPCERT-AT-2026-0030 | 2027-04-21 |
| `38.54.56.121` | cairn | low | Scutum (BitForest) WAF Tech Blog | 2027-04-12 |
| `38.76.169.207` | cyberstrikeai | low | Huntback | 2027-05-16 |
| `43.240.29.11` | cyberstrikeai | medium | Elastic Security Labs | 2027-05-12 |
| `43.240.29.28` | cyberstrikeai | low | Elastic Security Labs | 2027-05-12 |
| `43.240.29.33` | cyberstrikeai | low | Elastic Security Labs | 2027-05-12 |
| `43.246.208.207` | hermes | medium | Hunt.io | 2027-01-19 |
| `45.79.183.61` | hermes | medium | ThreatDown | 2027-03-21 |
| `45.142.140.104` | clpz | high | Private incident response | 2027-06-07 |
| `45.142.193.132` | pentagi | medium | Hunt.io | 2027-04-13 |
| `45.148.10.14` | clpz | high | Private incident response | 2027-06-07 |
| `46.8.227.73` | cairn | medium | JPCERT/CC JPCERT-AT-2026-0030 | 2027-04-21 |
| `64.44.24.195` | cairn | medium | JPCERT/CC JPCERT-AT-2026-0030 | 2027-04-21 |
| `69.61.200.104` | clpz | high | Private incident response | 2027-06-07 |
| `80.78.28.36` | clpz | high | Private incident response | 2027-06-07 |
| `80.78.28.37` | clpz | high | Private incident response | 2027-06-07 |
| `80.78.28.40` | clpz | high | Private incident response | 2027-06-07 |
| `80.78.28.250` | clpz | high | Private incident response | 2027-06-07 |
| `82.25.190.221` | pentagi | low | RST Cloud | 2027-05-01 |
| `89.117.41.70` | clpz | medium | Private incident response | 2027-06-07 |
| `91.99.195.164` | hermes | medium | ThreatDown | 2027-03-21 |
| `94.183.184.98` | cairn | medium | JPCERT/CC JPCERT-AT-2026-0030 | 2027-04-21 |
| `94.183.184.254` | cairn | medium | JPCERT/CC JPCERT-AT-2026-0030 | 2027-04-21 |
| `95.182.99.112` | cairn | medium | JPCERT/CC JPCERT-AT-2026-0030 | 2027-04-21 |
| `103.97.0.57` | hermes | medium | Hunt.io | 2027-01-19 |
| `104.234.26.163` | cyberstrikeai | medium | Kaspersky | 2027-05-01 |
| `118.107.222.232` | hermes | medium | Hunt.io | 2027-01-19 |
| `119.45.26.102` | pentagi | low | RST Cloud | 2027-05-01 |
| `124.223.104.170` | pentagi | low | RST Cloud | 2027-05-01 |
| `138.36.34.190` | clpz | medium | Private incident response | 2027-06-07 |
| `138.199.58.34` | clpz | medium | Private incident response | 2027-06-07 |
| `138.199.58.40` | clpz | medium | Private incident response | 2027-06-07 |
| `146.70.163.214` | clpz | high | Private incident response | 2027-06-07 |
| `146.70.248.4` | clpz | medium | Private incident response | 2027-06-07 |
| `149.102.251.162` | clpz | high | Private incident response | 2027-06-07 |
| `149.102.251.167` | clpz | medium | Private incident response | 2027-06-07 |
| `149.102.251.169` | clpz | high | Private incident response | 2027-06-07 |
| `155.254.22.215` | cairn strix hermes | medium | Gambit Security | 2027-03-21 |
| `158.220.114.59` | cyberstrikeai | low | D4 Project Plum | 2027-05-19 |
| `172.245.89.137` | cairn strix hermes | medium | Gambit Security | 2027-03-21 |
| `172.245.224.188` | cairn strix hermes | medium | Gambit Security | 2027-03-21 |
| `176.65.144.71` | cairn | medium | JPCERT/CC JPCERT-AT-2026-0030 | 2027-04-21 |
| `185.186.245.144` | cyberstrikeai | medium | Kaspersky | 2027-05-01 |
| `185.196.220.130` | cairn | low | Scutum (BitForest) WAF Tech Blog | 2027-04-12 |
| `190.211.124.187` | hermes | medium | ThreatDown | 2027-03-21 |
| `192.236.229.229` | cairn | low | Scutum (BitForest) WAF Tech Blog | 2027-04-12 |
| `193.19.205.125` | clpz | high | Private incident response | 2027-06-07 |
| `197.204.234.171` | clpz | medium | Private incident response | 2027-06-07 |
| `199.247.25.25` | cairn | medium | NorForge | 2027-04-17 |
| `199.247.27.2` | cairn | medium | NorForge | 2027-04-17 |
| `202.181.27.115` | hermes | medium | Hunt.io | 2027-01-19 |
| `209.126.4.170` | cairn strix hermes | medium | Gambit Security | 2027-03-21 |
| `213.21.239.62` | cairn strix hermes | medium | Gambit Security | 2027-03-21 |
| `213.136.79.115` | hermes | medium | ThreatDown | 2027-03-21 |
| `213.136.83.197` | hermes | medium | ThreatDown | 2027-03-21 |
| `216.105.143.146` | clpz | high | Private incident response | 2027-06-07 |

## Network range

Review the entire range before including it. A rule matching this prefix applies to every address in it.

| CIDR | Framework tags | Confidence | Report source | Review by |
| --- | --- | --- | --- | --- |
| `92.255.57.0/24` | artex | medium | Cisco Talos and ReversingLabs | 2027-05-12 |
