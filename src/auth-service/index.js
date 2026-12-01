import { randomUUID, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { importPKCS8, SignJWT } from "jose";
import { listenOnLoopback, requiredEnv, sendJson } from "../lib/http.js";
import { actors, audit, drafts, ownDraft } from "../lib/policy.js";
import { oneStringField, readJson } from "../lib/input.js";

const issuer = requiredEnv("JWT_ISSUER");
const audience = requiredEnv("JWT_AUDIENCE");
const privateKey = await importPKCS8(await readFile(requiredEnv("AUTH_PRIVATE_KEY_FILE"), "utf8"), "RS256");
const grantTtl = Number(process.env.JIT_TEST_TTL_SECONDS ?? "900");
if (!Number.isInteger(grantTtl) || grantTtl < 1 || grantTtl > 900 ||
    (process.env.JIT_TEST_TTL_SECONDS && process.env.ZTA_TEST_MODE !== "1")) {
  throw new Error("La vigencia es de 900 segundos. Los valores acelerados requieren modo de prueba.");
}
const credentials = actors.map(actor => requiredEnv(actor.credential));
if (credentials.some(value => !/^[a-zA-Z0-9_-]{32,}$/.test(value)) || new Set(credentials).size !== actors.length) {
  throw new Error("Cada identidad requiere una credencial de prueba distinta con 32 caracteres o más.");
}
const values = credentials.map(value => Buffer.from("Bearer " + value));
const requests = new Map();
const now = () => Math.floor(Date.now() / 1_000);
const grantRoute = /^\/jit\/solicitudes\/([a-f0-9-]{36})\/(aprobar|token)$/;

function authenticate(request) {
  const received = Buffer.from(request.headers.authorization ?? "");
  return actors[values.findIndex(candidate =>
    received.length === candidate.length && timingSafeEqual(received, candidate)
  )];
}

function decision(response, status, action, actor, reason, grant) {
  audit("auth", action, "denegado", {
    actor: actor?.id, resource: grant?.resource, grant: grant?.id, reason
  });
  sendJson(response, status, { error: reason });
}

async function issue(response, actor, scope, expiry, grant) {
  const claims = { role: actor.role, project: actor.project, scope };
  if (grant) {
    claims.jit = {
      id: grant.id, resource: grant.resource, reviewer: grant.reviewer,
      expires_at: grant.expiresAt
    };
  }
  const token = await new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", typ: "JWT" })
    .setIssuer(issuer)
    .setAudience(audience)
    .setSubject(actor.id)
    .setIssuedAt(now())
    .setExpirationTime(expiry)
    .sign(privateKey);
  audit("auth", "emitir", "permitido", {
    actor: actor.id, resource: grant?.resource, grant: grant?.id,
    reason: grant ? "permiso_temporal" : "sesion"
  });
  sendJson(response, 200, { access_token: token, token_type: "Bearer" });
}

async function createRequest(request, response, actor) {
  let resourceId;
  try {
    resourceId = oneStringField(await readJson(request), "resourceId");
  } catch {
    return decision(response, 400, "solicitar", actor, "entrada_no_valida");
  }
  const draft = drafts.get(resourceId);
  if (!draft || !ownDraft(actor, draft)) {
    return decision(response, 403, "solicitar", actor, "rol_proyecto_o_dueno");
  }
  for (const [id, item] of requests) {
    if ((item.expiresAt ?? item.pendingUntil) <= now()) requests.delete(id);
  }
  if (requests.size >= 100) {
    return decision(response, 429, "solicitar", actor, "limite_de_solicitudes");
  }
  const grant = {
    id: randomUUID(), actor: actor.id, project: actor.project, resource: draft.id,
    pendingUntil: now() + 300
  };
  requests.set(grant.id, grant);
  audit("auth", "solicitar", "pendiente", { actor: actor.id, resource: draft.id, grant: grant.id });
  sendJson(response, 201, { id: grant.id, estado: "pendiente" });
}

function approve(response, actor, grant) {
  if (actor.role !== "revisor" || actor.id === grant.actor || actor.project !== grant.project) {
    return decision(response, 403, "aprobar", actor, "revisor_no_autorizado", grant);
  }
  if (grant.reviewer) return decision(response, 409, "aprobar", actor, "revision_ya_registrada", grant);
  if (grant.pendingUntil <= now()) return decision(response, 410, "aprobar", actor, "solicitud_vencida", grant);
  grant.reviewer = actor.id;
  grant.expiresAt = now() + grantTtl;
  audit("auth", "aprobar", "permitido", { actor: actor.id, resource: grant.resource, grant: grant.id });
  sendJson(response, 200, { id: grant.id, estado: "aprobado", vence: grant.expiresAt });
}

async function grantToken(response, actor, grant) {
  if (actor.id !== grant.actor || !ownDraft(actor, drafts.get(grant.resource))) {
    return decision(response, 403, "canjear", actor, "solicitante_no_autorizado", grant);
  }
  if (!grant.reviewer) return decision(response, 409, "canjear", actor, "revision_pendiente", grant);
  if (grant.expiresAt <= now()) return decision(response, 410, "canjear", actor, "permiso_vencido", grant);
  return issue(response, actor, "draft.write", grant.expiresAt, grant);
}

async function handle(request, response) {
  const dynamic = request.url?.match(grantRoute);
  if (request.method !== "POST" ||
      (request.url !== "/token" && request.url !== "/jit/solicitudes" && !dynamic)) {
    sendJson(response, 404, { error: "ruta_desconocida" });
    return;
  }

  const actor = authenticate(request);
  if (!actor) {
    audit("auth", "autenticar", "denegado", { reason: "credencial_ausente_o_invalida" });
    sendJson(response, 401, { error: "autenticacion_requerida" }, { "WWW-Authenticate": "Bearer" });
    return;
  }
  if (request.url === "/token") {
    return issue(response, actor, actor.role === "revisor" ? "jit.review" : "library.read", now() + 60);
  }
  if (request.url === "/jit/solicitudes") return createRequest(request, response, actor);

  const grant = requests.get(dynamic[1]);
  if (!grant) return decision(response, 404, "gestionar_jit", actor, "solicitud_no_encontrada");
  if (dynamic[2] === "aprobar") return approve(response, actor, grant);
  return grantToken(response, actor, grant);
}

const server = createServer({ requestTimeout: 5_000 }, (request, response) => {
  void handle(request, response).catch(() => {
    if (!response.headersSent) sendJson(response, 500, { error: "emision_no_disponible" });
  });
});
listenOnLoopback(server, "auth", 4101);
