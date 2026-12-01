// Inicialización administrativa exclusiva del laboratorio. El servidor no recibe esta autoridad.
const { randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { Client } = require('pg');

const vault = 'http://vault:8200';
const role = 'biblioteca-editor';
const table = 'public.biblioteca_borradores';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function operacionVault(path, root, payload) {
  const response = await fetch(vault + '/v1/' + path, {
    method: payload === undefined ? 'GET' : 'POST',
    headers: { 'X-Vault-Token': root, 'Content-Type': 'application/json' },
    body: payload === undefined ? undefined : JSON.stringify(payload),
    signal: AbortSignal.timeout(4000),
  });
  if (!response.ok) throw new Error('Vault ' + path.split('/')[0] + ' HTTP ' + response.status);
  return response.status === 204 ? {} : await response.json();
}

async function conectar(password) {
  for (let i = 0; i < 45; i++) {
    const pg = new Client({
      host: 'postgres', user: 'postgres', password, database: 'biblioteca',
      connectionTimeoutMillis: 1200,
    });
    try {
      await pg.connect();
      await fetch(vault + '/v1/sys/health', { signal: AbortSignal.timeout(1200) })
        .then(response => {
          if (!response.ok) throw new Error('Vault no disponible');
        });
      return pg;
    } catch {
      await pg.end().catch(() => {});
      await sleep(500);
    }
  }
  throw new Error('PostgreSQL o Vault no iniciaron');
}

async function bootstrap({ root, databasePassword }) {
  // Método seguro para el literal de DDL: generado en hexadecimal, sin entrada externa.
  const managerPassword = randomBytes(32).toString('hex');
  const pg = await conectar(databasePassword);
  try {
    await pg.query('REVOKE CONNECT, TEMPORARY ON DATABASE biblioteca FROM PUBLIC');
    await pg.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
    await pg.query('CREATE TABLE ' + table + "(id text PRIMARY KEY, project text NOT NULL, owner_id text NOT NULL, version integer NOT NULL DEFAULT 0, draft_text text NOT NULL DEFAULT '')");
    await pg.query('INSERT INTO ' + table + "(id, project, owner_id) VALUES ('D01','P01','autor-demo'),('D02','P01','otro-autor'),('D03','P02','autor-demo'),('D04','P01','autor-demo')");
    await pg.query("CREATE ROLE vault_manager LOGIN CREATEROLE NOSUPERUSER NOCREATEDB NOINHERIT PASSWORD '" + managerPassword + "'");
    await pg.query('GRANT CONNECT ON DATABASE biblioteca TO vault_manager WITH GRANT OPTION');
    await pg.query('GRANT USAGE ON SCHEMA public TO vault_manager WITH GRANT OPTION');
    await pg.query('GRANT SELECT, UPDATE(version, draft_text) ON ' + table + ' TO vault_manager WITH GRANT OPTION');
  } finally {
    await pg.end();
  }

  await operacionVault('sys/mounts/database', root, { type: 'database' });
  await operacionVault('database/config/biblioteca', root, {
    plugin_name: 'postgresql-database-plugin',
    allowed_roles: [role],
    connection_url: 'postgresql://{{username}}:{{password}}@postgres:5432/biblioteca?sslmode=disable',
    username: 'vault_manager',
    password: managerPassword,
    verify_connection: true,
  });
  await operacionVault('database/roles/' + role, root, {
    db_name: 'biblioteca',
    default_ttl: '90s',
    max_ttl: '300s',
    creation_statements: [
      "CREATE ROLE \"{{name}}\" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'",
      'GRANT CONNECT ON DATABASE biblioteca TO "{{name}}"',
      'GRANT USAGE ON SCHEMA public TO "{{name}}"',
      'GRANT SELECT, UPDATE(version, draft_text) ON ' + table + ' TO "{{name}}"',
    ],
    renew_statements: ["ALTER ROLE \"{{name}}\" VALID UNTIL '{{expiration}}'"],
    revocation_statements: [
      'REVOKE SELECT, UPDATE(version, draft_text) ON ' + table + ' FROM "{{name}}"',
      'REVOKE USAGE ON SCHEMA public FROM "{{name}}"',
      'REVOKE CONNECT ON DATABASE biblioteca FROM "{{name}}"',
      'DROP ROLE IF EXISTS "{{name}}"',
    ],
  });
  await operacionVault('sys/policies/acl/biblioteca-api', root, {
    policy: 'path "database/creds/' + role + '" { capabilities = ["read"] }',
  });
  const appToken = await operacionVault('auth/token/create', root, {
    policies: ['biblioteca-api'], no_default_policy: true, ttl: '12m',
    renewable: false, display_name: 'biblioteca-integracion-local',
  });
  process.stdout.write(JSON.stringify({ appToken: appToken.auth.client_token }) + '\n');
}

bootstrap(JSON.parse(readFileSync(0, 'utf8'))).catch(error => {
  // Los errores de postgres solo exponen código SQLSTATE. Los errores propios no tienen credenciales.
  const detalle = error.code ? 'SQLSTATE ' + error.code :
    (/^(Vault |PostgreSQL o Vault)/.test(error.message) ? error.message : error.name);
  console.error('Bootstrap interrumpido: ' + detalle);
  process.exitCode = 1;
});
