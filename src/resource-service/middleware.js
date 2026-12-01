import { jwtVerify } from "jose";
import { sendJson } from "../lib/http.js";
import { audit } from "../lib/policy.js";

const ALGORITHMS = ["RS256"];
const bearer = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i;

export function requireJwt(publicKey, { issuer, audience }, handler) {
  return async function authenticate(request, response) {
    const credential = (request.headers.authorization ?? "").match(bearer);
    let payload;
    try {
      if (!credential) throw new Error("bearer_missing");
      ({ payload } = await jwtVerify(credential[1], publicKey, {
        algorithms: ALGORITHMS, issuer, audience, typ: "JWT",
        requiredClaims: ["iss", "aud", "sub", "iat", "exp", "role", "project", "scope"],
        maxTokenAge: "15m", clockTolerance: 0
      }));
      if (!Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp) ||
          payload.exp <= payload.iat || payload.exp - payload.iat > 900) {
        throw new Error("jwt_vigencia_no_valida");
      }
    } catch {
      audit("resource", "autenticar", "denegado", { reason: "jwt_no_valido" });
      sendJson(response, 401, { error: "autenticacion_requerida" }, { "WWW-Authenticate": "Bearer" });
      return;
    }
    await handler(request, response, payload);
  };
}
