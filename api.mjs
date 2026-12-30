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

  const upstream = URL.parse(env?.API_ORIGIN ?? "");
  const loopbackHosts = ["localhost", "127.0.0.1", "[::1]"];
  const localHttp = upstream?.protocol === "http:" && loopbackHosts.includes(upstream.hostname) &&
    loopbackHosts.includes(url.hostname);
  if (!upstream || (upstream.protocol !== "https:" && !localHttp) ||
      (!localHttp && upstream.hostname === url.hostname) || upstream.origin === url.origin ||
      upstream.href !== `${upstream.origin}/`) {
    return error(503, "Configure API_ORIGIN with the separate HTTPS origin of the audit backend.");
  }
  upstream.pathname = url.pathname;
  upstream.search = url.search;

  // Forward only API headers. Site cookies must stay on the frontend origin.
  const headers = new Headers();
  const names = ["content-type", "accept"];
  if (isMcp) names.push("authorization", "mcp-protocol-version");
  for (const name of names) {
    if (request.headers.has(name)) headers.set(name, request.headers.get(name));
  }

  try {
    const response = await fetch(upstream, {
      method: "POST", headers, body: request.body, redirect: "manual",
    });
    if (response.status >= 300 && response.status < 400) {
      return error(502, "The audit backend redirected the request.");
    }
    const contentType = response.headers.get("content-type") ?? "";
    if (response.status >= 500) {
      console.error("Geo Audit backend error", { path: url.pathname, status: response.status });
      if (!contentType.includes("application/json") && !contentType.includes("text/event-stream")) {
        return error(response.status === 503 ? 503 : 502, "The audit backend is unavailable.");
      }
    }
    if (!isMcp && !contentType.includes("application/json")) {
      return error(502, `The audit backend returned a non-JSON response (${response.status}).`);
    }
    return response;
  } catch {
    console.error("Geo Audit backend fetch failed", { path: url.pathname });
    return error(502, "Could not reach the audit backend.");
  }
}
