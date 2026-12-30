function error(status, detail) {
  return Response.json({ detail }, { status });
}

export async function proxyApi(request, env) {
  const url = new URL(request.url);
  if (!["/api/audit", "/api/mcp"].includes(url.pathname)) {
    return error(404, "Unknown API endpoint.");
  }
  if (request.method !== "POST") return error(405, "Use POST.");

  let backend;
  try {
    backend = new URL(env.API_ORIGIN);
    if (backend.protocol !== "https:" || backend.origin === url.origin ||
        backend.href !== backend.origin + "/") throw new Error();
  } catch {
    return error(503, "Configure API_ORIGIN with the separate HTTPS origin of the FastAPI service.");
  }

  // Forward only API headers. Site cookies must stay on the frontend origin.
  const headers = new Headers();
  const names = ["content-type", "accept"];
  if (url.pathname === "/api/mcp") names.push("authorization", "mcp-protocol-version");
  for (const name of names) {
    if (request.headers.has(name)) headers.set(name, request.headers.get(name));
  }
  try {
    const response = await fetch(new URL(url.pathname + url.search, backend), {
      method: "POST", headers, body: request.body, redirect: "manual",
    });
    if (response.status >= 300 && response.status < 400) {
      return error(502, "The API redirected the request. Check API_ORIGIN.");
    }
    if (url.pathname === "/api/audit" && !response.headers.get("content-type")?.includes("application/json")) {
      return error(502, `The audit backend returned a non-JSON response (${response.status}). Check API_ORIGIN.`);
    }
    return response;
  } catch {
    return error(502, "Could not reach the audit backend.");
  }
}
