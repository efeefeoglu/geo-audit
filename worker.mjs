import { proxyApi } from "./api.mjs";

export default {
  fetch(request, env) {
    if (new URL(request.url).pathname.startsWith("/api/")) return proxyApi(request);
    return env.ASSETS.fetch(request);
  },
};
