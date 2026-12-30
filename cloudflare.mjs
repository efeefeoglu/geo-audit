import { DurableObject } from "cloudflare:workers";

export { default } from "./worker.mjs";

// Keep the existing SQLite class export so deploying does not delete its namespace.
export class AuditBackend extends DurableObject {}
