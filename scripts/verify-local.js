import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { rmdir, unlink, writeFile } from "node:fs/promises";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { actors } from "../lib/policy.js";
import { generateDemoKeys } from "./generate-keys.js";

const jwtEnv = { JWT_ISSUER: "urn:biblioteca-demo:emisor", JWT_AUDIENCE: "biblioteca-api" };
const systemEnv = Object.fromEntries(
  ["SYSTEMROOT", "WINDIR", "TEMP", "TMP"].flatMap(name =>
    process.env[name] ? [[name, process.env[name]]] : []
  )
);
const credentials = Object.fromEntries(actors.map(actor => [actor.credential, randomBytes(32).toString("hex")]));
const [reader, author, reviewer, otherReviewer] = actors.map(actor => credentials[actor.credential]);
const keys = await generateDemoKeys();
const services = [];
const checks = [];
const events = [];

async function start(service, env) {
  const entry = fileURLToPath(new URL("../" + service + "/index.js", import.meta.url));
  const child = spawn(process.execPath, [entry], {
    env: { ...systemEnv, ...jwtEnv, ...env, PORT: "0" },
    stdio: ["ignore", "pipe", "inherit"]
  });
  services.push(child);

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(service + " no inició")), 5_000);
    child.once("error", error => {
      clearTimeout(timer);
      reject(error);
    });
    child.once("exit", code => {
      clearTimeout(timer);
      reject(new Error(service + " terminó: " + code));
    });
    createInterface({ input: child.stdout }).on("line", line => {
      const event = JSON.parse(line);
      if (event.type === "audit") events.push(event);
      if (event.port) {
        clearTimeout(timer);
        resolve("http://127.0.0.1:" + event.port);
      }
    });
  });
}

async function check(name, expected, origin, path, { token, method = "GET", body } = {}) {
  const headers = {};
  if (token) headers.Authorization = "Bearer " + token;
  if (body) headers["Content-Type"] = "application/json";
  const response = await fetch(origin + path, {
    method, headers, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(4_000)
  });
  const result = await response.json();
  assert.equal(response.status, expected, name);
  checks.push({ caso: name, esperado: expected, observado: response.status });
  return result;
}

try {
  const validator = await start("resource-service", { RESOURCE_PUBLIC_KEY_FILE: keys.publicPath });
  const issuer = await start("auth-service", {
    AUTH_PRIVATE_KEY_FILE: keys.privatePath, ...credentials, JIT_TTL_SECONDS: "4"
  });
  const post = { method: "POST" };
  const read = await check("emisión base del lector", 200, issuer, "/token", { ...post, token: reader });
  const source = await check("lector accede a fuente del proyecto", 200, validator, "/api/fuentes/F01",
    { token: read.access_token });
  assert.match(JSON.stringify(source), /"F01"/);
  await check("lector no accede a fuente de otro proyecto", 403, validator, "/api/fuentes/F02",
    { token: read.access_token });

  const normal = await check("emisión base del autor", 200, issuer, "/token", { ...post, token: author });
  const update = { ...post, body: { texto: "Actualización sintética para el control JIT." } };
  await check("autor sin permiso temporal no puede editar un borrador propio", 403, validator, "/api/borradores/D01",
    { ...update, token: normal.access_token });

  const grantPath = "/jit/solicitudes";
  const request = resourceId => ({ ...post, token: author, body: { resourceId } });
  await check("ABAC impide solicitar permiso para borrador de otro dueño", 403, issuer, grantPath, request("D02"));
  await check("ABAC impide solicitar permiso para borrador de otro proyecto", 403, issuer, grantPath, request("D03"));
  const grant = await check("autor solicita permiso para su borrador", 201, issuer, grantPath, request("D01"));
  assert.equal(typeof grant.id, "string");
  const lease = grantPath + "/" + grant.id;
  await check("intercambio pendiente de revisión", 409, issuer, lease + "/token", { ...post, token: author });
  await check("autor no puede revisar su solicitud", 403, issuer, lease + "/aprobar", { ...post, token: author });
  await check("revisor de otro proyecto no puede aprobar", 403, issuer, lease + "/aprobar",
    { ...post, token: otherReviewer });
  const approval = await check("revisor independiente del mismo proyecto aprueba", 200, issuer, lease + "/aprobar",
    { ...post, token: reviewer });
  assert.equal(typeof approval.vence, "number");
  await check("segunda aprobación no amplía la vigencia", 409, issuer, lease + "/aprobar", { ...post, token: reviewer });
  await check("revisor no puede canjear el permiso del autor", 403, issuer, lease + "/token",
    { ...post, token: reviewer });
  const jit = await check("el autor recibe su JWT temporal aprobado", 200, issuer, lease + "/token",
    { ...post, token: author });
  const saved = await check("permiso vigente permite editar D01", 200, validator, "/api/borradores/D01",
    { ...update, token: jit.access_token });
  assert.deepEqual(saved.borrador, { id: "D01", version: 1 });
  await check("permiso de D01 no habilita otro borrador propio", 403, validator, "/api/borradores/D04",
    { ...update, token: jit.access_token });

  await delay(Math.max(0, approval.vence * 1000 - Date.now()) + 120);
  await check("permiso vencido no autoriza la edición", 401, validator, "/api/borradores/D01",
    { ...update, token: jit.access_token });
  await check("la aprobación vencida no emite otro JWT", 410, issuer, lease + "/token",
    { ...post, token: author });

  const evidence = {
    contexto: "Prueba en loopback con recursos e identidades sintéticas y claves efímeras.",
    node: process.version, hora_utc: new Date().toISOString(), algoritmo: "RS256", ttl_jit_segundos: 4,
    controles: checks, auditoria: events
  };
  // El correlativo de una solicitud se conserva para seguir su revisión y uso.
  assert.ok(events.some(e => e.action === "aprobar" && e.outcome === "permitido" &&
    e.actor === "revisor-demo" && e.grant === grant.id));
  assert.ok(events.some(e => e.action === "editar_borrador" && e.outcome === "permitido" &&
    e.actor === "autor-demo" && e.grant === grant.id));
  const json = JSON.stringify(evidence, null, 2) + "\n";
  for (const value of [...Object.values(credentials), read.access_token, normal.access_token, jit.access_token]) {
    assert.equal(typeof value, "string");
    assert.equal(json.includes(value), false, "El registro contiene una credencial o un JWT");
  }
  console.table(checks);
  console.log(checks.length + " controles verificados, " + events.length + " eventos auditados.");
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
