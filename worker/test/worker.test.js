import { readdirSync } from "node:fs";
import assert from "node:assert/strict";
import { test, before, after } from "node:test";
import { Miniflare, Response, convertV4MiniflareOptions } from "miniflare";
import { generateKeyPair, exportJWK, SignJWT } from "jose";

const config = {
  APP_HOST: "review.example.org", TEAM_DOMAIN: "test-team.cloudflareaccess.com",
  ACCESS_AUD: "a".repeat(64), CF_ZONE_ID: "b".repeat(32), CF_ANALYTICS_TOKEN: "synthetic-test-value",
};
const origin = "https://" + config.APP_HOST;
const issuer = "https://" + config.TEAM_DOMAIN;
const { publicKey, privateKey } = await generateKeyPair("RS256");
const jwk = { ...await exportJWK(publicKey), kid: "test", alg: "RS256" };
const sign = (changes = {}) => new SignJWT({
  iss: issuer, aud: [config.ACCESS_AUD], sub: "test", email: "analyst@example.org",
  type: "app", exp: Math.floor(Date.now()/1000) + 300, ...changes,
}).setIssuedAt().setProtectedHeader({ alg:"RS256", kid:"test" }).sign(privateKey);
let runtime, valid;
const calls = [];
let mock;

before(async () => {
  valid = await sign();
  runtime = new Miniflare(convertV4MiniflareOptions({ name: "review", compatibilityDate: "2026-12-17",
    modules: [{type:"ESModule",path:"dist/index.js"}, ...readdirSync("dist")
      .filter(file => file.endsWith(".html") || file.endsWith(".client.js")).map(file => ({type:"Text",path:"dist/" + file}))],
    bindings: config,
    outboundService: async req => {
      if (req.url === issuer + "/cdn-cgi/access/certs") return Response.json({keys:[jwk]});
      if (req.url !== "https://api.cloudflare.com/client/v4/graphql") return new Response(null, {status:403});
      calls.push({ body: await req.json(), auth: req.headers.get("Authorization") });
      return Response.json(mock);
    },
  }));
});
after(async () => { await runtime?.dispose(); });

function get(token, base=origin) {
  return runtime.dispatchFetch(base + "/", {headers: token ? {"Cf-Access-Jwt-Assertion":token} : {}});
}
function post(token, body, site=origin) {
  return runtime.dispatchFetch(origin + "/api/report", {
    method:"POST", body:JSON.stringify(body),
    headers: {"Cf-Access-Jwt-Assertion":token, Origin:site, "Content-Type":"application/json"},
  });
}
const payload = rows => ({data:{viewer:{zones:[{firewallEventsAdaptiveGroups:rows}]}}});

test("Access is required on the page and API before any Analytics query", async () => {
  for (const token of ["", "invalid", await sign({aud:["another-app"]}), await sign({iss:"https://wrong.example.org"}),
      await sign({exp:1}), await sign({type:"org"}), await sign({email:""})]) {
    assert.equal((await get(token)).status,403);
    assert.equal((await post(token,{})).status,403);
  }
  assert.equal((await get(valid,"https://different.example.org")).status,403);
  assert.equal((await post(valid,{}, "https://different.example.org")).status,403);
  assert.equal((await post(valid,{zone:"other"})).status,400);
  assert.equal(calls.length,0);
});

test("signed-in page has no token, unresolved template or cacheable response", async () => {
  const response = await get(valid);
  assert.equal(response.status,200);
  const html = await response.text();
  assert.match(html,/WAF event review/);
  assert.match(html,/function aggregate/);
  assert.doesNotMatch(html,/__CLIENT__|__NONCE__|synthetic-test-value/);
  assert.match(response.headers.get("cache-control"),/no-store/);
  assert.ok(response.headers.get("content-security-policy").includes(html.match(/nonce="([^"]+)"/)[1]));
});

test("fixed query with a server-only secret and scoped host", async () => {
  mock = payload([{count:3, dimensions:{source:"firewallManaged",action:"block"}}]);
  const response = await post(valid,{minutes:15,host:"www.example.com"});
  assert.equal(response.status,200);
  const {rows} = await response.json();
  assert.equal(rows[0].count,3);
  assert.equal(calls.at(-1).auth,"Bearer " + config.CF_ANALYTICS_TOKEN);
  assert.equal(calls.at(-1).body.variables.zone,config.CF_ZONE_ID);
  assert.equal(calls.at(-1).body.variables.filter.clientRequestHttpHost,"www.example.com");
});

test("incomplete and denied upstream responses give no misleading totals", async () => {
  for (const [body, expected] of [[payload(Array(1000).fill({})),422],
      [{errors:[{message:"private error detail"}]},502], [{data:{viewer:{zones:[]}}},502]]) {
    mock = body;
    const response = await post(valid,{});
    assert.equal(response.status,expected);
    assert.doesNotMatch(await response.text(),/private error detail/);
  }
});

test("deployment template has no routes or public developer URLs", async () => {
  const { readFileSync } = await import("node:fs");
  const configText = readFileSync("wrangler.jsonc", "utf8").replace(/^\s*\/\/.*$/gm,"");
  const template = JSON.parse(configText);
  assert.equal(template.workers_dev, false);
  assert.equal(template.preview_urls, false);
  assert.deepEqual(template.routes, []);
  assert.ok(!("CF_ANALYTICS_TOKEN" in template.vars));
});

test("reject oversized bodies before the upstream call", async () => {
  const n = calls.length;
  assert.equal((await post(valid,{host:"x".repeat(2050)})).status,413);
  assert.equal(calls.length,n);
});

test("placeholder configuration denies the page and API", async () => {
  const { readFileSync } = await import("node:fs");
  const template = JSON.parse(readFileSync("wrangler.jsonc", "utf8").replace(/^\s*\/\/.*$/gm,""));
  const mf = new Miniflare(convertV4MiniflareOptions({
    name:"unconfigured", compatibilityDate:"2026-12-17",
    modules:[{type:"ESModule",path:"dist/index.js"}, ...readdirSync("dist")
      .filter(file => file.endsWith(".html") || file.endsWith(".client.js")).map(file => ({type:"Text",path:"dist/" + file}))],
    bindings:template.vars, outboundService:async () => new Response(null,{status:403}),
  }));
  try {
    for (const path of ["/","/api/report"]) {
      const response = await mf.dispatchFetch("https://" + template.vars.APP_HOST + path, {
        method:path === "/" ? "GET" : "POST", headers:{"Cf-Access-Jwt-Assertion":valid}
      });
      assert.equal(response.status,403);
    }
  } finally { await mf.dispose(); }
});
