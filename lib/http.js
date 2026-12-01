export function sendJson(response, status, body, headers = {}) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...headers
  });
  response.end(JSON.stringify(body));
}

export function requiredEnv(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error("Falta la configuración de " + name);
  return value;
}

export function listenOnLoopback(server, name, defaultPort) {
  const port = Number(process.env.PORT ?? defaultPort);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error("El puerto no es válido.");
  }
  server.listen(port, "127.0.0.1", () => {
    console.log(JSON.stringify({ service: name, port: server.address().port }));
  });
}
