import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { importSPKI } from "jose";
import { listenOnLoopback, requiredEnv, sendJson } from "../lib/http.js";
import { actors, audit, drafts, ownDraft, sources } from "../lib/policy.js";
import { oneStringField, readJson } from "../lib/input.js";
import { requireJwt } from "./middleware.js";
import { createDraftStore } from "./draft-store.js";

const publicKey = await importSPKI(await readFile(requiredEnv("RESOURCE_PUBLIC_KEY_FILE"), "utf8"), "RS256");
const expected = { issuer: requiredEnv("JWT_ISSUER"), audience: requiredEnv("JWT_AUDIENCE") };
const store = createDraftStore();
const specificSource = /^\/api\/fuentes\/(F[0-9]{2})$/;
const specificDraft = /^\/api\/borradores\/(D[0-9]{2})$/;

function reject(response, action, actor, resource, reason, grant) {
  audit("resource", action, "denegado", { actor: actor.id, resource, grant, reason });
  sendJson(response, 403, { error: "permiso_insuficiente" });
}

async function handle(request, response, payload) {
  // Bind signed identity attributes to the fixture catalogue before using them.
  const actor = actors.find(candidate =>
    candidate.id === payload.sub && candidate.role === payload.role && candidate.project === payload.project
  );
  if (!actor) {
    audit("resource", "autorizar", "denegado", { reason: "identidad_fuera_del_catalogo" });
    sendJson(response, 403, { error: "permiso_insuficiente" });
    return;
  }

  const source = request.url?.match(specificSource);
  if (request.method === "GET" && (request.url === "/api/fuentes" || source)) {
    const entry = source ? sources.get(source[1]) : null;
    if (!["lector", "autor"].includes(actor.role) || payload.scope !== "library.read" ||
        (source && (!entry || entry.project !== actor.project))) {
      return reject(response, "leer_fuente", actor, entry?.id, "rol_scope_o_proyecto");
    }
    const result = entry ? [entry] : [...sources.values()].filter(item => item.project === actor.project);
    audit("resource", "leer_fuente", "permitido", { actor: actor.id, resource: entry?.id });
    sendJson(response, 200, { fuentes: result });
    return;
  }

  const match = request.url?.match(specificDraft);
  if (request.method !== "POST" || !match) {
    sendJson(response, 404, { error: "ruta_desconocida" });
    return;
  }
  const draft = drafts.get(match[1]);
  const lease = payload.jit;
  const reviewer = actors.find(candidate =>
    candidate.id === lease?.reviewer && candidate.role === "revisor" &&
    candidate.id !== actor.id && candidate.project === actor.project
  );
  if (!draft || !ownDraft(actor, draft) || payload.scope !== "draft.write" || !reviewer ||
      lease.resource !== draft.id || !/^[a-f0-9-]{36}$/.test(lease.id) || lease.expires_at !== payload.exp) {
    return reject(response, "editar_borrador", actor, draft?.id, "alcance_dueño_o_revision", lease?.id);
  }

  let text;
  try {
    text = oneStringField(await readJson(request), "texto").trim();
    if (text.length < 1 || text.length > 240) throw new Error("length");
  } catch {
    audit("resource", "editar_borrador", "denegado", {
      actor: actor.id, resource: draft.id, grant: lease.id, reason: "entrada_no_valida"
    });
    sendJson(response, 400, { error: "entrada_no_valida" });
    return;
  }
  if (payload.exp <= Math.floor(Date.now() / 1_000)) {
    audit("resource", "editar_borrador", "denegado", {
      actor: actor.id, resource: draft.id, grant: lease.id, reason: "permiso_vencido"
    });
    sendJson(response, 401, { error: "autenticacion_requerida" });
    return;
  }

  const trace = (action, outcome, reason) => audit("resource", action, outcome, {
    actor: actor.id, resource: draft.id, grant: lease.id, reason
  });
  let saved;
  try {
    saved = await store.write(draft, text, payload.exp, trace);
  } catch {
    trace("guardar_borrador", "denegado", "almacenamiento_no_disponible");
    sendJson(response, 503, { error: "almacenamiento_no_disponible" });
    return;
  }
  if (!saved) {
    trace("editar_borrador", "denegado", "vigencia_o_atributos_no_coinciden");
    const expired = payload.exp <= Math.floor(Date.now() / 1_000);
    sendJson(response, expired ? 401 : 403, { error: "permiso_insuficiente" });
    return;
  }
  audit("resource", "editar_borrador", "permitido", { actor: actor.id, resource: draft.id, grant: lease.id });
  sendJson(response, 200, { borrador: saved });
}

const guarded = requireJwt(publicKey, expected, handle);
const server = createServer({ requestTimeout: 5_000 }, (request, response) => {
  void guarded(request, response).catch(() => {
    if (!response.headersSent) sendJson(response, 500, { error: "recurso_no_disponible" });
  });
});
listenOnLoopback(server, "resource", 4102);
