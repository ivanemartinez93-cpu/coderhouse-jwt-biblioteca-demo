import pkg from "pg";
import { requiredEnv } from "../lib/http.js";

const { Pool } = pkg;
const LOGIN_REJECTED = new Set(["28P01", "28000"]);

export function createDraftStore() {
  const address = new URL(requiredEnv("VAULT_ADDR"));
  const role = process.env.VAULT_ROLE ?? "biblioteca-editor";
  const vaultToken = requiredEnv("VAULT_TOKEN");
  const port = Number(requiredEnv("DATABASE_PORT"));
  if (!["http:", "https:"].includes(address.protocol) || address.username || address.password ||
      !/^[a-z0-9-]{1,64}$/.test(role) || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Configuración inválida de Vault o PostgreSQL.");
  }
  const endpoint = new URL("/v1/database/creds/" + role, address);
  const db = {
    host: requiredEnv("DATABASE_HOST"),
    database: requiredEnv("DATABASE_NAME"),
    port, max: 2, maxUses: 1, connectionTimeoutMillis: 2_000, statement_timeout: 2_000
  };
  let active;
  let onboarding;

  async function fetchPool(audit) {
    const startedAt = Date.now();
    const response = await fetch(endpoint, {
      headers: { "X-Vault-Token": vaultToken },
      signal: AbortSignal.timeout(2_000),
      redirect: "error"
    });
    if (!response.ok) throw new Error("vault_no_disponible");
    const lease = await response.json();
    if (typeof lease.data?.username !== "string" || typeof lease.data?.password !== "string" ||
        !Number.isInteger(lease.lease_duration) || lease.lease_duration < 2) {
      throw new Error("vault_respuesta_invalida");
    }

    const pool = new Pool({ ...db, user: lease.data.username, password: lease.data.password });
    const entry = { pool, validUntil: startedAt + 1000 * (lease.lease_duration - 1) };
    pool.on("error", () => invalidate(entry));
    audit("vault_credencial_dinamica", "permitido");
    return entry;
  }

  function invalidate(entry) {
    if (active !== entry) return;
    active = undefined;
    entry.pool.end().catch(() => {});
  }

  async function current(audit) {
    if (active && active.validUntil > Date.now()) return active;
    if (active) invalidate(active);
    if (!onboarding) {
      onboarding = fetchPool(audit).then(entry => { active = entry; return entry; })
        .finally(() => { onboarding = undefined; });
    }
    return onboarding;
  }

  async function write(draft, text, exp, audit) {
    if (exp * 1000 <= Date.now()) return null;
    let entry = await current(audit);
    if (exp * 1000 <= Date.now()) return null;

    let session;
    try {
      session = await entry.pool.connect();
    } catch (error) {
      if (!LOGIN_REJECTED.has(error.code)) throw error;
      // A failed login precedes the write, so refreshing once cannot replay a committed change.
      invalidate(entry);
      audit("renovar_credencial", "permitido", "inicio_de_sesion_rechazado");
      if (exp * 1000 <= Date.now()) return null;
      entry = await current(audit);
      session = await entry.pool.connect();
    }

    try {
      const result = await session.query(
        "UPDATE public.biblioteca_borradores SET draft_text = $4, version = version + 1 " +
        "WHERE id = $1 AND project = $2 AND owner_id = $3 AND clock_timestamp() < to_timestamp($5) " +
        "RETURNING id, version",
        [draft.id, draft.project, draft.owner, text, exp]
      );
      return result.rows[0] ?? null;
    } finally {
      // Each authorized operation starts a new login. This makes manual revocation observable.
      session.release(true);
    }
  }

  return { write };
}
