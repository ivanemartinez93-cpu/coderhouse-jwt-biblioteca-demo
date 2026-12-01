// Lanza una prueba con las credenciales descartables recibidas por stdin.
const { spawnSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const path = require('node:path');

const configuracion = JSON.parse(readFileSync(0, 'utf8'));
const script = path.resolve('/app', process.argv[2]);
if (!script.startsWith('/app/scripts/')) throw new Error('La prueba debe estar en scripts/.');

const variables = [
  'VAULT_ADDR', 'VAULT_TOKEN', 'VAULT_ADMIN_TOKEN', 'VAULT_ROLE',
  'DATABASE_HOST', 'DATABASE_PORT', 'DATABASE_NAME',
];
const credenciales = Object.fromEntries(
  variables.filter(nombre => typeof configuracion[nombre] === 'string').map(
    nombre => [nombre, configuracion[nombre]],
  ),
);
const resultado = spawnSync(process.execPath, [script], {
  cwd: '/app',
  stdio: ['ignore', 'inherit', 'inherit'],
  env: { ...process.env, ...credenciales },
  timeout: 200000,
});
if (resultado.error) {
  console.error('Lanzador de prueba: ' + (resultado.error.code || resultado.error.name));
}
process.exitCode = resultado.status ?? 1;
