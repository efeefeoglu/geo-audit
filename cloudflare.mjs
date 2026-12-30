import { Container } from "@cloudflare/containers";

export { default } from "./worker.mjs";

export class AuditBackend extends Container {
  defaultPort = 8000;
  pingEndpoint = "container/docs";

  async startAndWaitForPorts(...args) {
    const binding = this.env.GEO_AUDIT_MCP_API_KEY;
    let key;
    if (binding) {
      try {
        key = await binding.get();
      } catch {
        console.error("Could not load the Geo Audit MCP key from Secrets Store");
      }
    }
    this.envVars = key ? { GEO_AUDIT_MCP_API_KEY: key } : {};
    return super.startAndWaitForPorts(...args);
  }
}
