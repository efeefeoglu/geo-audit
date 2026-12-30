import test from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.mjs";

function post(path = "/api/audit") {
  return new Request("https://site.example.com" + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: "private", Authorization: "Bearer test" },
    body: '{"url":"https://example.com"}',
  });
}

test("forwards audit requests to the same hostname and preserves validation errors", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ detail: "Invalid URL" }, { status: 422 }));
  const request = post("/api/audit?source=frontend");
  const response = await worker.fetch(request);
  const [url, init] = fetch.mock.calls[0].arguments;
  assert.equal(url.href, request.url);
  assert.equal(init.method, "POST");
  assert.equal(init.redirect, "manual");
  assert.deepEqual(Object.fromEntries(init.headers), { "content-type": "application/json" });
  assert.equal(await new Response(init.body).text(), '{"url":"https://example.com"}');
  assert.equal(response.status, 422);
  assert.equal((await response.json()).detail, "Invalid URL");
});

test("serves frontend requests through the static assets binding", async () => {
  const request = new Request("https://site.example.com/");
  const assetResponse = new Response("Frontend");
  const ASSETS = {
    fetch(assetRequest) {
      assert.equal(assetRequest, request);
      return assetResponse;
    },
  };
  assert.equal(await worker.fetch(request, { ASSETS }), assetResponse);
});

test("returns JSON for an upstream HTML 404", async t => {
  t.mock.method(globalThis, "fetch", async () => new Response("Missing", { status: 404 }));
  const response = await worker.fetch(post());
  assert.equal(response.status, 502);
  assert.match((await response.json()).detail, /404/);
});

test("forwards MCP authorization without site cookies", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({}));
  await worker.fetch(post("/api/mcp"));
  const [url, init] = fetch.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/mcp");
  assert.equal(init.headers.get("authorization"), "Bearer test");
  assert.equal(init.headers.has("cookie"), false);
});
