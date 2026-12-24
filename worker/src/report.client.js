const services = new Map([
  ["firewallcustom", "Custom rules"], ["firewallmanaged", "Managed rules"],
  ["ratelimit", "Rate limiting"], ["bic", "Browser Integrity Check"],
]);
const clean = v => typeof v === "string" ? v.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, " ").trim() : "";

export function localRows(text) {
  let events;
  try {
    events = JSON.parse(text);
  } catch {
    try { events = text.split(/\r?\n/).filter(line => line.trim()).map(line => JSON.parse(line)); }
    catch { throw new Error("Invalid JSON. Use flat Firewall Events records."); }
  }
  if (!Array.isArray(events)) events = [events];
  if (!events.length) throw new Error("The file contains no records.");
  return events.map(dimensions => ({ dimensions, count: 1 }));
}

export function aggregate(rows, host = "") {
  const grouped = new Map();
  for (const { dimensions: d, count } of rows) {
    const source = clean(d?.source ?? d?.Source);
    const action = clean(d?.action ?? d?.Action);
    if (!source || !action || !Number.isSafeInteger(count) || count < 0) {
      throw new Error("Use event records with source and action. Chart totals cannot link rules to actions.");
    }
    const name = clean(d.clientRequestHttpHost ?? d.ClientRequestHost ?? d.clientRequestHTTPHost ?? d.ClientRequestHTTPHost).toLowerCase();
    if (host && !name) throw new Error("Cannot filter records without a hostname.");
    if (host && name !== host.toLowerCase()) continue;
    const product = services.get(source.toLowerCase()) || source;
    const description = clean(d.description ?? d.Description) || "Unnamed rule";
    const rule = clean(d.ruleId ?? d.RuleID) || "unavailable";
    const set = clean(d.rulesetId ?? d.RulesetID ?? d.RuleSetID);
    const key = JSON.stringify([product, name, description, rule, set]);
    const group = grouped.get(key) || { product, name, description, rule, set, actions: new Map(), total: 0 };
    group.actions.set(action, (group.actions.get(action) || 0) + count);
    group.total += count;
    grouped.set(key, group);
  }
  return [...grouped.values()].sort((a, b) => b.total - a.total);
}

function counts(actions) {
  return [...actions].sort((a, b) => b[1] - a[1])
    .map(([code, count]) => count.toLocaleString("en-US") + " " + code).join(", ");
}

export function render(groups, product = "") {
  const actions = new Map(), lines = [];
  let total = 0;
  for (const g of groups) {
    if (product && g.product !== product) continue;
    total += g.total;
    for (const [code, count] of g.actions) actions.set(code, (actions.get(code) || 0) + count);
    lines.push("", [g.product, g.name || "Unknown host", g.description].join(" · "),
      "Rule " + g.rule + (g.set ? " · Ruleset " + g.set : ""), counts(g.actions));
  }
  if (!lines.length) return "No matching events. Check the time window, hostname and deployment.";
  return [total.toLocaleString("en-US") + " events · " + counts(actions), ...lines].join("\n");
}

function setup() {
  const el = id => document.getElementById(id);
  const form = el("report"), status = el("state"), service = el("service");
  let groups = [], title = "";
  function clear() {
    groups = [];
    el("summary").textContent = "";
    el("result").hidden = true;
    status.className = "";
  }
  function show() {
    el("summary").textContent = title + "\n" + (service.value || "All services") +
      " · Counts are events, not unique requests.\n\n" + render(groups, service.value);
  }
  function mode() {
    clear();
    const local = form.elements.source.value === "file";
    el("upload").hidden = !local;
    el("file").required = local;
    el("file").disabled = !local;
    document.querySelectorAll(".live").forEach(label => {
      label.hidden = local;
      label.querySelector("input").disabled = local;
    });
    status.textContent = local ? "Use one zone and time range per file. Chart summaries are unsupported."
      : "The window ends at the last complete minute. Results may be sampled.";
  }
  form.addEventListener("input", mode);
  service.onchange = show;
  el("save").onclick = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([el("summary").textContent], { type: "text/plain" }));
    a.download = "waf-events.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
  form.onsubmit = async event => {
    event.preventDefault();
    clear();
    const host = el("host").value.trim().toLowerCase();
    const local = form.elements.source.value === "file";
    const enabled = [...form.querySelectorAll("input:enabled,button")];
    enabled.forEach(control => { control.disabled = true; });
    status.textContent = "Preparing report…";
    try {
      let rows;
      if (local) {
        const file = el("file").files[0];
        if (!file || file.size > 10 * 1024 * 1024) throw new Error("Choose a file up to 10 MiB.");
        rows = localRows(await file.text());
        title = "Local records only · may be sampled or incomplete";
      } else {
        const input = { minutes: el("minutes").valueAsNumber, host };
        const end = el("end").value;
        if (end) input.end = new Date(end + "Z").toISOString().replace(".000Z", "Z");
        const response = await fetch("/api/report", {
          method: "POST", redirect: "error", headers: { "Content-Type": "application/json" },
          body: JSON.stringify(input),
        });
        if (!response.ok) {
          if (response.headers.get("Content-Type")?.startsWith("text/plain")) throw new Error(await response.text());
          throw new Error("Access or Analytics unavailable. Reload and sign in again.");
        }
        const data = await response.json();
        rows = data.rows;
        title = data.start + " to " + data.end + " (exclusive) · adaptive estimates";
      }
      groups = aggregate(rows, host);
      if (host) title += " · " + clean(host);
      service.replaceChildren(new Option("All services", ""));
      for (const p of new Set(groups.map(g => g.product))) service.add(new Option(p, p));
      show();
      el("result").hidden = false;
      status.textContent = groups.length + " rule and host groups returned.";
    } catch (error) {
      status.className = "error";
      status.textContent = error instanceof TypeError ? "Report unavailable. Reload, sign in and check the data source." : error.message;
    } finally {
      enabled.forEach(control => { control.disabled = false; });
    }
  };
  mode();
}
if (typeof document !== "undefined") setup();
