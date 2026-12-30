import { proxyApi } from "../../cloudflare/api.mjs";

export function onRequest({ request, env }) {
  return proxyApi(request, env);
}
