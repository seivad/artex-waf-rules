# Protect the origin behind Cloudflare

The WAF can inspect only requests that pass through Cloudflare. Start in [DNS Records](https://dash.cloudflare.com/?to=/:account/:zone/dns/records). Check the [proxy status](https://developers.cloudflare.com/dns/proxy-status/) of every web hostname, including the API, dashboard and old aliases. Leave non-web services such as mail on their intended routes.

| Your setup | Start here | Availability |
| --- | --- | --- |
| You can run a connector near the application and close public web ports | [Cloudflare Tunnel](#cloudflare-tunnel) | [All plans](https://developers.cloudflare.com/tunnel/) |
| A public HTTPS load balancer, CDN or web server must remain reachable | [Authenticated Origin Pulls](#authenticated-origin-pulls) and firewall restrictions | [All plans](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/), subject to support at the TLS endpoint |

**Identify the first server that terminates TLS after Cloudflare.** In a chain such as Cloudflare → another CDN → load balancer → application, that CDN must validate Cloudflare’s client certificate. Secure each later connection separately. If a provider manages that endpoint, confirm which origin controls it supports before changing production.

## Cloudflare Tunnel

1. For a private dashboard, [create an Access policy](access.md) before publishing the route. A public hostname on a tunnel still needs access controls.
2. Open **Networking → Tunnels → Create Tunnel**. Follow the [connector setup](https://developers.cloudflare.com/tunnel/get-started/) to install `cloudflared` near the service. Keep the tunnel token private. Permit outbound connectivity to Cloudflare on port 7844.
3. Under **Routes → Add route → Published application**, map a pilot hostname to the local service, for example `https://localhost:8443`. Use the actual protocol and port. If the certificate covers another name, set **Origin Server Name** to that name and [keep TLS verification enabled](https://developers.cloudflare.com/tunnel/troubleshooting/https-origins/).
4. Confirm the connector is healthy **and** the pilot serves the correct app. Test sign-in, dynamic pages and uploads. For production, consider a second connector on a separate host.
5. Move the production hostname to the tunnel. Once verified, remove obsolete routes and close unnecessary public web ingress on IPv4 and IPv6. Check load balancers and cloud firewall rules too.

## Authenticated Origin Pulls

[Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/) validates the origin’s **server certificate** on HTTPS connections. Authenticated Origin Pulls (AOP) lets the origin verify Cloudflare’s **client certificate**. Use both for a public HTTPS origin.

| AOP choice | What the origin can establish |
| --- | --- |
| [Global](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/set-up/global/) | The connection comes from Cloudflare’s network. The certificate is shared across customers. |
| [Zone](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/set-up/zone-level/) | Your zone, if it uses a dedicated client certificate and the origin trusts only the intended identity. |
| [Per hostname](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/set-up/per-hostname/) | A specific hostname, with a dedicated certificate and corresponding identity check. Useful for a pilot or shared infrastructure. |

The [three AOP configurations](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/) are independent. Per-hostname settings take precedence over zone settings, then global. Check which certificate the endpoint actually receives, especially during migration.

### Roll out without interrupting traffic

1. Save the working TLS and firewall configuration. Confirm the origin has a valid server certificate, enable Full (strict) when ready and ensure web traffic uses HTTPS. Close any unnecessary plaintext origin listener.
2. In [SSL/TLS → Origin Server](https://dash.cloudflare.com/?to=/:account/:zone/ssl-tls/origin), follow the setup guide above for the selected scope. For custom AOP use a dedicated client certificate. Keep the issuing CA’s private key offline.
3. Configure the origin to request and log client certificates before requiring them. Trust a dedicated issuing CA or explicitly verify the expected certificate identity if the CA is shared. Restrict accepted hostnames to the intended sites.
4. Enable AOP for the pilot. Confirm the expected client identity in origin logs during normal traffic. Test health checks, failover and authorised integrations. Then require a valid, expected certificate at the TLS endpoint.
5. Allow [Cloudflare’s current IPv4 and IPv6 ranges](https://www.cloudflare.com/ips/) and necessary documented exceptions before denying other web ingress. The ranges are shared across customers. Keep certificate enforcement in place and plan for rotation.

**Verify and recover.** Have the origin owner confirm the intended firewall and certificate policies are enforced. The dashboard toggle alone cannot establish that. If traffic breaks, restore the last working configuration in reverse order. Keep the previously trusted client identity available until the origin accepts its replacement. Never turn off certificate presentation while the origin still requires it.

[Cloudflare origin protection guide](https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/) · [Incident response](incident-response.md) · [Back to README](README.md)
