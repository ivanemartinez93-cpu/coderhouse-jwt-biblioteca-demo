import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { rmdir, unlink } from "node:fs/promises";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { actors } from "../src/lib/policy.js";
import { generateDemoKeys } from "./generate-keys.js";

const jwtEnv = { JWT_ISSUER: "urn:biblioteca-demo:emisor", JWT_AUDIENCE: "biblioteca-api" };
const systemEnv = Object.fromEntries(
  ["SYSTEMROOT", "WINDIR", "TEMP", "TMP"].flatMap(name => process.env[name] ? [[name, process.env[name]]] : [])
);
const privateValues = Object.fromEntries(actors.map(actor => [actor.credential, randomBytes(32).toString("hex")]));
const [reader, author, reviewer, reviewerOther] = actors.map(actor => privateValues[actor.credential]);
const runtimeEnv = Object.fromEntries(
  ["VAULT_ADDR", "VAULT_TOKEN", "VAULT_ROLE", "DATABASE_HOST", "DATABASE_PORT", "DATABASE_NAME"]
    .map(name => [name, process.env[name]]).filter(([, value]) => value)
);
const rootToken = process.env.VAULT_ADMIN_TOKEN;
assert.ok(rootToken && runtimeEnv.VAULT_TOKEN && rootToken !== runtimeEnv.VAULT_TOKEN);
const keys = await generateDemoKeys();
const services = [];
const events = [];
const jwtIssued = [];
let passed = 0;

async function start(service, env) {
  const entry = fileURLToPath(new URL("../src/" + service + "/index.js", import.meta.url));
  const child = spawn(process.execPath, [entry], {
    env: { ...systemEnv, ...jwtEnv, ...env, PORT: "0" }, stdio: ["ignore", "pipe", "ignore"]
  });
  services.push(child);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("arranque incompleto: " + service)), 5_000);
    const fail = () => { clearTimeout(timer); reject(new Error("arranque fallido: " + service)); };
    child.once("exit", fail);
    child.once("error", fail);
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

async function check(name, expected, base, path, { token, post = false, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = "Bearer " + token;
  if (body) headers["Content-Type"] = "application/json";
  const response = await fetch(base + path, {
    headers, method: post ? "POST" : "GET", body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(9_000)
  });
  assert.equal(response.status, expected, name);
  const result = await response.json();
  if (result.access_token) jwtIssued.push(result.access_token);
  console.log(expected + " · " + name);
  ++passed;
  return result;
}

const issueAs = token => ({ post: true, token });
const ask = resourceId => ({ post: true, token: author, body: { resourceId } });
const modify = (token, text) => ({ post: true, token, body: { texto: text } });
const requestPath = "/jit/solicitudes";
const draftPath = "/api/borradores/D01";

try {
  const auth = await start("auth-service", { ...privateValues, AUTH_PRIVATE_KEY_FILE: keys.privatePath });
  const resource = await start("resource-service", { ...runtimeEnv, RESOURCE_PUBLIC_KEY_FILE: keys.publicPath });
  const regular = await check("emisión de JWT de lectura", 200, auth, "/token", issueAs(reader));
  await check("lector consulta fuentes propias", 200, resource, "/api/fuentes/F01", { token: regular.access_token });
  await check("ABAC deniega lectura entre proyectos", 403, resource, "/api/fuentes/F02",
    { token: regular.access_token });
  const authorNormal = await check("emisión de JWT de sesión para autor", 200, auth, "/token", issueAs(author));
  await check("RBAC deniega escritura normal, sin tomar credenciales", 403, resource, draftPath,
    modify(authorNormal.access_token, "Edición sin concesión."));
  await check("ABAC deniega solicitar para otro dueño", 403, auth, requestPath, ask("D02"));
  const grant = await check("solicitud de permiso D01", 201, auth, requestPath, ask("D01"));
  const grantPath = requestPath + "/" + grant.id;
  await check("canje pendiente de autorización", 409, auth, grantPath + "/token", issueAs(author));
  await check("autor no aprueba su solicitud", 403, auth, grantPath + "/aprobar", issueAs(author));
  await check("revisor ajeno al proyecto no aprueba", 403, auth, grantPath + "/aprobar", issueAs(reviewerOther));
  assert.equal(events.some(e => e.action === "vault_credencial_dinamica"), false);
  console.log("CONTROL · 0 credenciales dinámicas antes de la aprobación.");
  const before = Math.floor(Date.now() / 1000);
  const approval = await check("aprobación independiente del mismo proyecto", 200, auth,
    grantPath + "/aprobar", issueAs(reviewer));
  assert.ok(approval.vence >= before + 900 && approval.vence <= Math.floor(Date.now() / 1000) + 900);
  console.log("CONTROL · vigencia configurada de 15 minutos.");
  const edit = await check("JWT temporal limitado a D01", 200, auth, grantPath + "/token", issueAs(author));
  await check("concesión D01 no abre otro borrador del mismo dueño", 403, resource, "/api/borradores/D04",
    modify(edit.access_token, "Otro borrador."));
  const first = await check("Vault entrega credencial y PostgreSQL guarda versión 1", 200, resource,
    draftPath, modify(edit.access_token, "Primera edición autorizada."));
  assert.deepEqual(first.borrador, { id: "D01", version: 1 });

  const revoke = new URL("/v1/sys/leases/revoke-prefix/database/creds/" +
    (runtimeEnv.VAULT_ROLE ?? "biblioteca-editor"), runtimeEnv.VAULT_ADDR);
  const revoked = await fetch(revoke, {
    method: "PUT", headers: { "X-Vault-Token": rootToken }, signal: AbortSignal.timeout(7_000)
  });
  assert.equal(revoked.status, 204, "revocación real de las concesiones del rol demo");
  console.log("204 · Vault revocó la concesión dinámica del rol demo.");
  const second = await check("el mismo proceso recupera conexión y guarda versión 2", 200, resource,
    draftPath, modify(edit.access_token, "Edición luego de la revocación."));
  assert.deepEqual(second.borrador, { id: "D01", version: 2 });

  const vaultDenied = randomBytes(32).toString("hex");
  const closed = await start("resource-service", {
    ...runtimeEnv, VAULT_TOKEN: vaultDenied, RESOURCE_PUBLIC_KEY_FILE: keys.publicPath
  });
  await check("Vault deniega la credencial y la escritura cierra con 503", 503, closed, draftPath,
    modify(edit.access_token, "Escritura que debe descartarse."));
  const persisted = await check("la denegación anterior no incrementó la versión", 200, resource,
    draftPath, modify(edit.access_token, "Versión que confirma la persistencia."));
  assert.deepEqual(persisted.borrador, { id: "D01", version: 3 });

  const short = await start("auth-service", {
    ...privateValues, AUTH_PRIVATE_KEY_FILE: keys.privatePath, ZTA_TEST_MODE: "1", JIT_TEST_TTL_SECONDS: "3"
  });
  const shortGrant = await check("nueva solicitud para prueba acelerada", 201, short, requestPath, ask("D01"));
  const shortPath = requestPath + "/" + shortGrant.id;
  const shortApproval = await check("aprobación de prueba con tres segundos de vigencia", 200, short,
    shortPath + "/aprobar", issueAs(reviewer));
  const shortToken = await check("canje del permiso de prueba", 200, short, shortPath + "/token", issueAs(author));
  await delay(Math.max(0, shortApproval.vence * 1000 - Date.now()) + 150);
  await check("JWT JIT vencido no permite escribir", 401, resource, draftPath,
    modify(shortToken.access_token, "Permiso ya vencido."));
  await check("aprobación vencida no emite otra credencial", 410, short, shortPath + "/token", issueAs(author));

  await delay(30);
  assert.equal(events.filter(e => e.action === "vault_credencial_dinamica").length, 2);
  assert.equal(events.filter(e => e.action === "renovar_credencial").length, 1);
  assert.equal(events.filter(e => e.action === "editar_borrador" && e.outcome === "permitido").length, 3);
  assert.ok(events.some(e => e.action === "aprobar" && e.actor === "revisor-demo" && e.grant === grant.id));
  assert.ok(events.some(e => e.action === "editar_borrador" && e.actor === "autor-demo" && e.grant === grant.id));
  const safe = JSON.stringify(events);
  for (const token of [...Object.values(privateValues), ...jwtIssued, rootToken, runtimeEnv.VAULT_TOKEN, vaultDenied]) {
    assert.equal(safe.includes(token), false, "credenciales ausentes de la evidencia");
  }
  console.log("CONTROL · 2 credenciales dinámicas obtenidas, 1 renovación y 3 versiones persistidas.");
  console.log("CONTROL · Auditoría con identidad, operación, motivo y correlación.");
  for (const event of events) console.log("AUDIT " + JSON.stringify(event));
  console.log("RESULTADO · " + passed + " comprobaciones HTTP aprobadas y revocación confirmada.");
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
