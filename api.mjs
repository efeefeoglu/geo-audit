function error(status, detail) {
  return Response.json({ detail }, { status });
}

export async function proxyApi(request) {
  const url = new URL(request.url);
  if (!["/api/audit", "/api/mcp"].includes(url.pathname)) {
    return error(404, "Unknown API endpoint.");
  }
  if (request.method !== "POST") return error(405, "Use POST.");

  // Forward only API headers. Site cookies must stay on the frontend origin.
  const headers = new Headers();
  const names = ["content-type", "accept"];
  if (url.pathname === "/api/mcp") names.push("authorization", "mcp-protocol-version");
  for (const name of names) {
    if (request.headers.has(name)) headers.set(name, request.headers.get(name));
  }
  try {
    // On a Workers Route, a same-host subrequest reaches the DNS origin.
    const response = await fetch(url, {
      method: "POST", headers, body: request.body, redirect: "manual",
    });
    if (response.status >= 300 && response.status < 400) {
      return error(502, "The audit backend redirected the request.");
    }
    if (url.pathname === "/api/audit" && !response.headers.get("content-type")?.includes("application/json")) {
      return error(502, `The audit backend returned a non-JSON response (${response.status}).`);
    }
    return response;
  } catch {
    return error(502, "Could not reach the audit backend.");
  }
}
