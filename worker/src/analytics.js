const LIMIT = 1000;
const query = `query Events($zone: string, $filter: FirewallEventsAdaptiveGroupsFilter_InputObject) {
  viewer {
    zones(filter: {zoneTag: $zone}) {
      firewallEventsAdaptiveGroups(filter: $filter, limit: ${LIMIT}, orderBy: [count_DESC]) {
        count
        dimensions { source ruleId rulesetId description action clientRequestHttpHost }
      }
    }
  }
}`;

export class ReportError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

const iso = ms => new Date(ms).toISOString().replace(".000Z", "Z");

export function filters(input, now = Date.now()) {
  if (!input || typeof input !== "object" || Array.isArray(input) ||
      Object.keys(input).some(k => !["minutes", "end", "host"].includes(k))) {
    throw new ReportError("Only minutes, end and host are supported.");
  }
  const { minutes = 60, host = "", end = iso(now - now % 60000) } = input;
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440) {
    throw new ReportError("Choose 1 to 1440 minutes.");
  }
  if (typeof end !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(end) ||
      !Number.isFinite(Date.parse(end)) || iso(Date.parse(end)) !== end || Date.parse(end) > now) {
    throw new ReportError("Use a valid UTC end time in the past.");
  }
  const filter = { datetime_geq: iso(Date.parse(end) - minutes * 60000), datetime_lt: end };
  if (typeof host !== "string" || host.length > 253 || (host && !host.split(".").every(
    label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)))) {
    throw new ReportError("Enter an exact hostname without a scheme or path.");
  }
  if (host) filter.clientRequestHttpHost = host.toLowerCase();
  return filter;
}

export async function queryEvents(env, input) {
  const filter = filters(input);
  if (!env.CF_ANALYTICS_TOKEN || !/^[\da-f]{32}$/i.test(env.CF_ZONE_ID)) {
    throw new ReportError("Live reporting needs a zone ID and Analytics secret.", 503);
  }
  const response = await fetch("https://api.cloudflare.com/client/v4/graphql", {
    method: "POST", redirect: "manual", signal: AbortSignal.timeout(15000),
    headers: { Authorization: "Bearer " + env.CF_ANALYTICS_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables: { zone: env.CF_ZONE_ID, filter } }),
  });
  if (!response.ok) throw new ReportError("Cloudflare Analytics returned HTTP " + response.status + ".", 502);
  const payload = await response.json();
  const zones = payload.data?.viewer?.zones;
  const rows = zones?.[0]?.firewallEventsAdaptiveGroups;
  if (payload.errors?.length || zones?.length !== 1 || !Array.isArray(rows)) {
    throw new ReportError("Check Analytics read access, zone, retention and dataset availability.", 502);
  }
  if (rows.length >= LIMIT) throw new ReportError("Group limit reached. Shorten the window or filter by host.", 422);
  return { start: filter.datetime_geq, end: filter.datetime_lt, rows };
}
