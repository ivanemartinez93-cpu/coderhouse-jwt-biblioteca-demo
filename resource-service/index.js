import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { importSPKI } from "jose";
import { listenOnLoopback, requiredEnv, sendJson } from "../lib/http.js";
import { requireLibraryRead } from "./middleware.js";

const publicKeyFile = requiredEnv("RESOURCE_PUBLIC_KEY_FILE");
const publicKey = await importSPKI(await readFile(publicKeyFile, "utf8"), "RS256");
const expected = { issuer: requiredEnv("JWT_ISSUER"), audience: requiredEnv("JWT_AUDIENCE") };

const readCatalog = requireLibraryRead(publicKey, expected, (_request, response) => {
  sendJson(response, 200, {
    fuentes: [{ id: "F01", titulo: "Catálogo sintético de Biblioteca Demo" }]
  });
});
const server = createServer({ requestTimeout: 5_000 }, (request, response) => {
  if (request.method !== "GET" || request.url !== "/api/fuentes") {
    sendJson(response, 404, { error: "ruta_desconocida" });
    return;
  }
  void readCatalog(request, response).catch(() => {
    if (!response.headersSent) sendJson(response, 500, { error: "recurso_no_disponible" });
  });
});
listenOnLoopback(server, "resource", 4102);
