import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { rmdir, unlink, writeFile } from "node:fs/promises";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { generateDemoKeys } from "./generate-keys.js";

const scope = { JWT_ISSUER: "urn:biblioteca-demo:emisor", JWT_AUDIENCE: "biblioteca-api" };
const runnerEnv = Object.fromEntries(
  ["SYSTEMROOT", "WINDIR", "TEMP", "TMP"].flatMap(name =>
    process.env[name] ? [[name, process.env[name]]] : []
  )
);
const bootstrap = randomBytes(32).toString("hex");
const keys = await generateDemoKeys();
const services = [];
const cases = [];

async function start(service, env) {
  const child = spawn(process.execPath, [fileURLToPath(new URL("../" + service + "/index.js", import.meta.url))], {
    env: { ...runnerEnv, ...env, PORT: "0" },
    stdio: ["ignore", "pipe", "inherit"]
  });
  services.push(child);
  const output = createInterface({ input: child.stdout });
  try {
    const [line] = await Promise.race([
      once(output, "line", { signal: AbortSignal.timeout(5_000) }),
      once(child, "exit").then(([code]) => { throw new Error(service + " terminó antes de iniciar: " + code); })
    ]);
    return "http://127.0.0.1:" + JSON.parse(line).port;
  } finally {
    output.close();
  }
}

async function startIssuer(overrides = {}) {
  return start("auth-service", {
    ...scope,
    ...overrides,
    AUTH_PRIVATE_KEY_FILE: keys.privatePath,
    DEMO_ISSUER_ACCESS_TOKEN: bootstrap
  });
}

async function issueFrom(origin) {
  const reply = await fetch(origin + "/token", {
    method: "POST",
    headers: { Authorization: "Bearer " + bootstrap },
    signal: AbortSignal.timeout(4_000)
  });
  assert.equal(reply.status, 200);
  const { access_token: token } = await reply.json();
  assert.equal(typeof token, "string");
  return token;
}

async function checkResource(origin, name, expectedStatus, token) {
  const response = await fetch(origin + "/api/fuentes", {
    headers: token ? { Authorization: "Bearer " + token } : {},
    signal: AbortSignal.timeout(4_000)
  });
  const result = await response.json();
  assert.equal(response.status, expectedStatus, name);
  if (expectedStatus === 200) assert.equal(result.fuentes[0].id, "F01");
  cases.push({ caso: name, esperado: expectedStatus, observado: response.status });
}

try {
  const validator = await start("resource-service", { ...scope, RESOURCE_PUBLIC_KEY_FILE: keys.publicPath });
  const issuer = await startIssuer();
  const unauthorized = await fetch(issuer + "/token", { method: "POST", signal: AbortSignal.timeout(4_000) });
  assert.equal(unauthorized.status, 401);
  await unauthorized.json();
  cases.push({ caso: "emisión sin credencial local", esperado: 401, observado: unauthorized.status });

  await checkResource(validator, "firma, emisor, audiencia, vigencia y alcance válidos", 200, await issueFrom(issuer));
  await checkResource(validator, "falta credencial Bearer", 401);

  const audience = await startIssuer({ JWT_AUDIENCE: "otra-api-demo" });
  await checkResource(validator, "JWT emitido para otra audiencia", 401, await issueFrom(audience));

  const alternate = await startIssuer({ JWT_ISSUER: "urn:biblioteca-demo:otro-emisor" });
  await checkResource(validator, "JWT de un emisor distinto", 401, await issueFrom(alternate));

  const shortLived = await startIssuer({ JWT_TTL_SECONDS: "1" });
  const authentic = await issueFrom(shortLived);
  await delay(1_250);
  await checkResource(validator, "JWT de prueba después de su vencimiento", 401, authentic);

  const output = {
    contexto: "Servicios aislados en loopback. Tokens legítimos de prueba y claves efímeras.",
    node: process.version,
    timestamp_utc: new Date().toISOString(),
    algoritmo: "RS256",
    controles: cases
  };
  const json = JSON.stringify(output, null, 2) + "\n";
  console.log(json.trimEnd());
  if (process.argv.includes("--evidence")) {
    await writeFile(new URL("../EVIDENCIA.json", import.meta.url), json, "utf8");
  }
} finally {
  await Promise.all(services.map(async child => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    const closed = once(child, "exit");
    child.kill();
    await closed;
  }));
  await Promise.all([unlink(keys.privatePath), unlink(keys.publicPath)]);
  await rmdir(keys.folder);
}
