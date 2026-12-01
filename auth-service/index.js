import { timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { importPKCS8, SignJWT } from "jose";
import { listenOnLoopback, requiredEnv, sendJson } from "../lib/http.js";

const issuer = requiredEnv("JWT_ISSUER");
const audience = requiredEnv("JWT_AUDIENCE");
const bootstrap = requiredEnv("DEMO_ISSUER_ACCESS_TOKEN");
if (bootstrap.length < 32) throw new Error("El token local del emisor debe tener 32 caracteres o más.");

const ttl = Number(process.env.JWT_TTL_SECONDS ?? 60);
if (!Number.isInteger(ttl) || ttl < 1 || ttl > 300) {
  throw new Error("JWT_TTL_SECONDS debe estar entre 1 y 300.");
}

const privateKeyFile = requiredEnv("AUTH_PRIVATE_KEY_FILE");
const privateKey = await importPKCS8(await readFile(privateKeyFile, "utf8"), "RS256");
const expected = Buffer.from("Bearer " + bootstrap, "utf8");

async function issue(request, response) {
  if (request.method !== "POST" || request.url !== "/token") {
    sendJson(response, 404, { error: "ruta_desconocida" });
    return;
  }
  const received = Buffer.from(request.headers.authorization ?? "", "utf8");
  if (received.length !== expected.length || !timingSafeEqual(received, expected)) {
    sendJson(response, 401, { error: "autenticación_requerida" }, { "WWW-Authenticate": "Bearer" });
    return;
  }

  const now = Math.floor(Date.now() / 1_000);
  const token = await new SignJWT({ scope: "library.read" })
    .setProtectedHeader({ alg: "RS256", typ: "JWT" })
    .setIssuer(issuer)
    .setAudience(audience)
    .setSubject("lector-biblioteca-demo")
    .setIssuedAt(now)
    .setExpirationTime(now + ttl)
    .sign(privateKey);
  sendJson(response, 200, { access_token: token, token_type: "Bearer", expires_in: ttl });
}

const server = createServer({ requestTimeout: 5_000 }, (request, response) => {
  void issue(request, response).catch(() => {
    if (!response.headersSent) sendJson(response, 500, { error: "emisión_no_disponible" });
  });
});
listenOnLoopback(server, "auth", 4101);
