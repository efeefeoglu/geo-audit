import test from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.mjs";

function post(path = "/api/audit") {
  return new Request("https://site.example.com" + path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Cookie: "private",
      Authorization: "Bearer test",
      "MCP-Protocol-Version": "2025-03-26",
    },
    body: '{"url":"https://example.com"}',
  });
}

function bindContainer(fetch) {
  return {
    AUDIT_BACKEND: {
      getByName(name) {
        assert.equal(name, "geo-audit-api");
        return { fetch };
      },
    },
  };
}

test("forwards audit requests directly to FastAPI and preserves validation errors", async t => {
  const publicFetch = t.mock.method(globalThis, "fetch", () => assert.fail("Unexpected public fetch"));
  const fetch = t.mock.fn(async () => Response.json({ detail: "Invalid URL" }, { status: 422 }));
  const request = post("/api/audit?source=frontend");
  const response = await worker.fetch(request, bindContainer(fetch));

  assert.equal(response.status, 422);
  assert.equal((await response.json()).detail, "Invalid URL");
  assert.equal(publicFetch.mock.callCount(), 0);
  const [url, options] = fetch.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/audit");
  assert.equal(url.search, "?source=frontend");
  assert.equal(options.method, "POST");
  assert.equal(options.redirect, "manual");
  assert.deepEqual(Object.fromEntries(options.headers), {
    accept: "application/json, text/event-stream",
    "content-type": "application/json",
  });
  assert.equal(await new Response(options.body).text(), '{"url":"https://example.com"}');
});

test("forwards MCP protocol headers and preserves the backend response stream", async t => {
  const stream = new Response("data: {}\n\n", { headers: { "Content-Type": "text/event-stream" } });
  const fetch = t.mock.fn(async () => stream);
  assert.equal(await worker.fetch(post("/api/mcp"), bindContainer(fetch)), stream);

  const [url, options] = fetch.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/mcp");
  assert.equal(options.headers.get("authorization"), "Bearer test");
  assert.equal(options.headers.get("mcp-protocol-version"), "2025-03-26");
  assert.equal(options.headers.get("accept"), "application/json, text/event-stream");
  assert.equal(options.headers.has("cookie"), false);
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

test("returns JSON for an unexpected audit response", async () => {
  const response = await worker.fetch(post(), bindContainer(async () => new Response("Missing", { status: 404 })));
  assert.equal(response.status, 502);
  assert.match((await response.json()).detail, /404/);
});

test("returns JSON for container startup failures on both API routes", async t => {
  t.mock.method(console, "error", () => {});
  const env = bindContainer(async () => new Response("Internal failure details", { status: 503 }));
  for (const route of ["/api/audit", "/api/mcp"]) {
    const response = await worker.fetch(post(route), env);
    assert.equal(response.status, 503);
    assert.equal((await response.json()).detail, "The audit backend container is unavailable.");
  }
});

test("rejects invalid API requests before starting the container", async t => {
  const fetch = t.mock.fn();
  const env = bindContainer(fetch);
  assert.equal((await worker.fetch(post("/api/unknown"), env)).status, 404);
  assert.equal((await worker.fetch(new Request("https://site.example.com/api/audit"), env)).status, 405);
  assert.equal((await worker.fetch(post(), {})).status, 503);
  assert.equal(fetch.mock.callCount(), 0);
});
