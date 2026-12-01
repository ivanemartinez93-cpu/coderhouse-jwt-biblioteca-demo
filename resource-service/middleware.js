import { jwtVerify } from "jose";
import { sendJson } from "../lib/http.js";

const ALGORITHMS = ["RS256"];
const bearer = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i;

export function requireLibraryRead(publicKey, { issuer, audience }, handler) {
  return async function authenticate(request, response) {
    const credential = (request.headers.authorization ?? "").match(bearer);
    if (!credential) {
      sendJson(response, 401, { error: "autenticación_requerida" }, { "WWW-Authenticate": "Bearer" });
      return;
    }

    let payload;
    try {
      ({ payload } = await jwtVerify(credential[1], publicKey, {
        algorithms: ALGORITHMS,
        issuer,
        audience,
        typ: "JWT",
        requiredClaims: ["iss", "aud", "sub", "iat", "exp"],
        maxTokenAge: "5m",
        clockTolerance: 0
      }));
    } catch {
      sendJson(response, 401, { error: "token_no_válido" }, { "WWW-Authenticate": "Bearer" });
      return;
    }

    const scopes = typeof payload.scope === "string" ? payload.scope.split(" ") : [];
    if (typeof payload.sub !== "string" || !payload.sub.trim() || !scopes.includes("library.read")) {
      sendJson(response, 403, { error: "alcance_insuficiente" });
      return;
    }
    await handler(request, response, payload);
  };
}
