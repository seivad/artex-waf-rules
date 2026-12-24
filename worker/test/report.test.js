import { test } from "node:test";
import assert from "node:assert/strict";
import { localRows, aggregate, render } from "../src/report.client.js";
import { filters } from "../src/analytics.js";

const e = { Source:"firewallCustom", Action:"block", ClientRequestHost:"www.example.com",
  RuleID:"example01", Description:"Scanner", ClientIP:"192.0.2.33" };

test("JSON and NDJSON preserve rule, host, service, action and privacy", () => {
  const events = [e, { ...e, Action:"log" }, { ...e, RuleID:"example02", Action:"skip" },
    { ...e, ClientRequestHost:"api.example.com" }];
  for (const file of [JSON.stringify(events), events.map(v => JSON.stringify(v)).join("\n")]) {
    const groups = aggregate(localRows(file), "WWW.EXAMPLE.COM");
    assert.equal(groups.length, 2);
    const result = render(groups);
    assert.match(result, /3 events/);
    assert.match(result, /Rule example01\n1 block, 1 log/);
    assert.match(result, /Rule example02\n1 skip/);
    assert.doesNotMatch(result, /192\.0|api\.example/);
  }
  assert.match(render(aggregate(localRows(JSON.stringify(e)))), /Custom rules/);
});

test("grouped data separates challenge outcomes and product selection", () => {
  const rows = [["managedChallenge",50], ["managedChallengeBypassed",4]].map(
    ([action, count]) => ({ dimensions: { action, source:"firewallManaged", ruleId:"r1",
      clientRequestHttpHost:"www.example.com" }, count }));
  const results = aggregate([...rows, {dimensions:e,count:7}]);
  assert.match(render(results, "Managed rules"), /54 events · 50 managedChallenge, 4 managedChallengeBypassed/);
  assert.doesNotMatch(render(results, "Managed rules"), /Scanner/);
  assert.match(render([]), /No matching/);
});

test("reject chart totals, malformed exports and incomplete hostname filters", () => {
  assert.throws(() => aggregate(localRows('{"Name":"x","Value":20}')), /Chart totals/);
  assert.throws(() => localRows("{"));
  assert.throws(() => aggregate([{dimensions:{Source:"x",Action:"log"},count:1}], "www.example.com"));
});

test("UTC boundaries and fixed query inputs", () => {
  assert.deepEqual(filters({minutes:15, host:"WWW.example.com", end:"2026-01-01T00:00:00Z"}, Date.UTC(2026,1,1)),
    {datetime_geq:"2025-12-31T23:45:00Z",datetime_lt:"2026-01-01T00:00:00Z",clientRequestHttpHost:"www.example.com"});
  for (const bad of [{minutes:0},{minutes:1441},{host:"a/b"},{end:"not a date"},{zone:"other"}])
    assert.throws(() => filters(bad));
});
