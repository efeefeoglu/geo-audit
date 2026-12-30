import test from "node:test";
import assert from "node:assert/strict";
import { onRequest } from "../functions/api/[endpoint].js";
import worker from "./worker.mjs";

const env = { API_ORIGIN: "https://backend.example.com" };
function post(path = "/api/audit") {
  return new Request("https://site.example.com" + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: "private", Authorization: "Bearer test" },
    body: '{"url":"https://example.com"}',
  });
}

for (const [platform, handler] of [
  ["Pages", (request, env) => onRequest({ request, env })],
  ["Workers", worker.fetch],
]) {
  test(platform + " forwards audit requests and preserves validation errors", async t => {
    const fetch = t.mock.method(globalThis, "fetch", async () =>
      Response.json({ detail: "Invalid URL" }, { status: 422 }));
    const response = await handler(post(), env);
    const [url, init] = fetch.mock.calls[0].arguments;
    assert.equal(url.href, env.API_ORIGIN + "/api/audit");
    assert.equal(init.method, "POST");
    assert.deepEqual(Object.fromEntries(init.headers), { "content-type": "application/json" });
    assert.equal(await new Response(init.body).text(), await post().text());
    assert.equal(response.status, 422);
    assert.equal((await response.json()).detail, "Invalid URL");
  });
}

test("rejects missing or recursive origins", async () => {
  for (const API_ORIGIN of [undefined, "https://site.example.com", "https://api.example.com/api"]) {
    assert.equal((await worker.fetch(post(), { API_ORIGIN })).status, 503);
  }
});

test("returns JSON for an upstream HTML 404", async t => {
  t.mock.method(globalThis, "fetch", async () => new Response("Missing", { status: 404 }));
  const response = await worker.fetch(post(), env);
  assert.equal(response.status, 502);
  assert.match((await response.json()).detail, /404/);
});

test("forwards MCP authorization without site cookies", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({}));
  await worker.fetch(post("/api/mcp"), env);
  const [url, init] = fetch.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/mcp");
  assert.equal(init.headers.get("authorization"), "Bearer test");
  assert.equal(init.headers.has("cookie"), false);
});
