function error(status, detail) {
  return Response.json({ detail }, { status });
}

export async function proxyApi(request, env) {
  const url = new URL(request.url);
  const isMcp = url.pathname === "/api/mcp";
  if (!isMcp && url.pathname !== "/api/audit") {
    return error(404, "Unknown API endpoint.");
  }
  if (request.method !== "POST") return error(405, "Use POST.");
  if (!env?.AUDIT_BACKEND) return error(503, "The audit backend container is not configured.");

  // Forward only API headers. Site cookies must stay on the frontend origin.
  const headers = new Headers();
  const names = ["content-type", "accept"];
  if (isMcp) names.push("authorization", "mcp-protocol-version");
  for (const name of names) {
    if (request.headers.has(name)) headers.set(name, request.headers.get(name));
  }

  try {
    const response = await env.AUDIT_BACKEND.getByName("geo-audit-api").fetch(url, {
      method: "POST", headers, body: request.body, redirect: "manual",
    });
    if (response.status >= 300 && response.status < 400) {
      return error(502, "The audit backend redirected the request.");
    }
    const contentType = response.headers.get("content-type") ?? "";
    if (response.status >= 500) {
      console.error("Geo Audit container error", { path: url.pathname, status: response.status });
      if (!contentType.includes("application/json") && !contentType.includes("text/event-stream")) {
        return error(response.status === 503 ? 503 : 502, "The audit backend container is unavailable.");
      }
    }
    if (!isMcp && !contentType.includes("application/json")) {
      return error(502, `The audit backend returned a non-JSON response (${response.status}).`);
    }
    return response;
  } catch {
    console.error("Geo Audit container fetch failed", { path: url.pathname });
    return error(502, "Could not reach the audit backend container.");
  }
}
