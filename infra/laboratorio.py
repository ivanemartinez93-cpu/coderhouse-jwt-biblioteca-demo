"""Bootstrap administrativo, cliente de mínimo privilegio y pruebas internas."""

import json
import secrets
import sys
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import psycopg
from psycopg import sql

VAULT = "http://vault:8200"
DB_HOST = "postgres"
DB_NAME = "biblioteca"
READER = "reader"
ROLE_PATH = f"database/creds/{READER}"
POLITICA = f'path "{ROLE_PATH}" {{ capabilities = ["read"] }}'


def request_json(path, token="", payload=None, base=VAULT):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Vault-Token"] = token
    cuerpo = json.dumps(payload).encode() if payload is not None else None
    peticion = Request(f"{base}/{path.lstrip('/')}", data=cuerpo, headers=headers)
    try:
        with urlopen(peticion, timeout=3) as respuesta:
            return respuesta.status, json.loads(respuesta.read() or b"{}")
    except HTTPError as error:
        if base == VAULT:
            return error.code, {}
        return error.code, json.loads(error.read() or b"{}")
    except (URLError, TimeoutError, OSError):
        return 503, {}


def require(ok, mensaje):
    if not ok:
        raise RuntimeError(mensaje)


def pedir(path, token, payload=None):
    status, data = request_json(f"v1/{path}", token, payload)
    require(status < 300, f"Operación Vault {path.split('/')[0]}: HTTP {status}")
    return data


def abrir_bd(usuario, clave):
    return psycopg.connect(
        host=DB_HOST, dbname=DB_NAME, user=usuario, password=clave,
        connect_timeout=2, autocommit=True,
    )


def bootstrap(root, clave_db):
    clave_gestor = secrets.token_urlsafe(36)
    for _ in range(40):
        try:
            bd = abrir_bd("postgres", clave_db)
            estado, _ = request_json("v1/sys/health")
            if estado == 200:
                break
            bd.close()
        except psycopg.Error:
            pass
        time.sleep(0.5)
    else:
        raise RuntimeError("Vault o PostgreSQL no llegaron al estado operativo.")

    with bd, bd.cursor() as cur:
        cur.execute("REVOKE CONNECT, TEMPORARY ON DATABASE biblioteca FROM PUBLIC")
        cur.execute("CREATE SCHEMA demo")
        cur.execute("CREATE TABLE demo.recursos (id integer PRIMARY KEY, nombre text NOT NULL)")
        cur.execute("INSERT INTO demo.recursos VALUES (1, 'Ficha demo A'), (2, 'Ficha demo B')")
        cur.execute(sql.SQL(
            "CREATE ROLE vault_manager LOGIN CREATEROLE NOSUPERUSER NOCREATEDB NOINHERIT PASSWORD {}"
        ).format(sql.Literal(clave_gestor)))
        cur.execute("GRANT CONNECT ON DATABASE biblioteca TO vault_manager WITH GRANT OPTION")
        cur.execute("GRANT USAGE ON SCHEMA demo TO vault_manager WITH GRANT OPTION")
        cur.execute("GRANT SELECT ON demo.recursos TO vault_manager WITH GRANT OPTION")

    pedir("sys/mounts/database", root, {"type": "database"})
    pedir("database/config/pg-demo", root, {
        "plugin_name": "postgresql-database-plugin",
        "allowed_roles": [READER],
        "connection_url": "postgresql://{{username}}:{{password}}@postgres:5432/biblioteca?sslmode=disable",
        "username": "vault_manager",
        "password": clave_gestor,
        "verify_connection": True,
    })
    pedir(f"database/roles/{READER}", root, {
        "db_name": "pg-demo",
        "default_ttl": "30s",
        "max_ttl": "120s",
        "creation_statements": [
            """CREATE ROLE "{{name}}" WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'""",
            """GRANT CONNECT ON DATABASE biblioteca TO "{{name}}" """,
            """GRANT USAGE ON SCHEMA demo TO "{{name}}" """,
            """GRANT SELECT ON demo.recursos TO "{{name}}" """,
        ],
        "renew_statements": ["""ALTER ROLE "{{name}}" VALID UNTIL '{{expiration}}'"""],
        "revocation_statements": [
            """REVOKE SELECT ON demo.recursos FROM "{{name}}" """,
            """REVOKE USAGE ON SCHEMA demo FROM "{{name}}" """,
            """REVOKE CONNECT ON DATABASE biblioteca FROM "{{name}}" """,
            """DROP ROLE IF EXISTS "{{name}}" """,
        ],
    })
    pedir("sys/policies/acl/api-reader", root, {"policy": POLITICA})
    token = pedir("auth/token/create", root, {
        "policies": ["api-reader"], "no_default_policy": True, "ttl": "5m",
        "renewable": False, "display_name": "api-zta-demo",
    })
    return token["auth"]["client_token"]


def leer_con_credencial(credencial):
    with abrir_bd(credencial["username"], credencial["password"]) as bd, bd.cursor() as cur:
        cur.execute("SELECT id, nombre FROM demo.recursos ORDER BY id")
        return cur.fetchall()


def manejador(token):
    class API(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            status, datos = 404, {"error": "ruta_no_encontrada"}
            if self.path == "/v1/recursos":
                status_vault, credencial = request_json(f"v1/{ROLE_PATH}", token)
                if status_vault != 200:
                    status, datos = 503, {"error": "vault_no_disponible", "db_consultada": False}
                else:
                    try:
                        filas = leer_con_credencial(credencial["data"])
                        status, datos = 200, {"recursos": filas}
                    except psycopg.Error:
                        status, datos = 503, {"error": "bd_no_disponible"}
            cuerpo = json.dumps(datos).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(cuerpo)))
            self.end_headers()
            self.wfile.write(cuerpo)
    return API


@contextmanager
def api_local(token):
    with ThreadingHTTPServer(("127.0.0.1", 0), manejador(token)) as servidor:
        hilo = Thread(target=servidor.serve_forever, daemon=True)
        hilo.start()
        try:
            yield f"http://127.0.0.1:{servidor.server_port}"
        finally:
            servidor.shutdown()
            hilo.join(timeout=3)


def prueba(root, token):
    estado, _ = request_json("v1/sys/mounts", token)
    require(estado == 403, "Token de aplicación podía ver configuración de Vault.")
    print("Vault: token de API accede al rol lector. Ruta sys/mounts -> HTTP 403.")
    inicial = pedir(ROLE_PATH, token)
    datos_a = inicial["data"]
    require(inicial["renewable"] and 0 < inicial["lease_duration"] <= 30, "TTL inicial inesperado.")
    try:
        filas = leer_con_credencial(datos_a)
        print(f"PostgreSQL: SELECT mediante credencial dinámica -> {len(filas)} filas.")
        require(len(filas) == 2, "Filas de lectura inesperadas.")
        with abrir_bd(datos_a["username"], datos_a["password"]) as bd, bd.cursor() as cur:
            try:
                cur.execute("INSERT INTO demo.recursos VALUES (3, 'Escritura denegada')")
            except psycopg.errors.InsufficientPrivilege as error:
                print(f"PostgreSQL: INSERT de comprobación denegado -> SQLSTATE {error.sqlstate}.")
            else:
                raise RuntimeError("El rol lector pudo escribir.")

        renovada = pedir("sys/leases/renew", root, {"lease_id": inicial["lease_id"], "increment": 60})
        require(renovada["lease_duration"] > inicial["lease_duration"], "La renovación no extendió el TTL.")
        print(f"Vault: TTL inicial {inicial['lease_duration']} s. Renovación administrativa {renovada['lease_duration']} s.")
        nueva = pedir(ROLE_PATH, token)
        try:
            require(nueva["data"]["username"] != datos_a["username"], "El recambio devolvió la misma identidad.")
            require(len(leer_con_credencial(nueva["data"])) == 2, "El recambio falló.")
            print("Vault: recambio emitió otra identidad temporal. Nuevo SELECT correcto.")
        finally:
            pedir("sys/leases/revoke", root, {"lease_id": nueva["lease_id"]})
    finally:
        pedir("sys/leases/revoke", root, {"lease_id": inicial["lease_id"]})

    try:
        leer_con_credencial(datos_a)
    except psycopg.OperationalError:
        print("PostgreSQL: credencial anterior rechazada en una nueva conexión tras revocarla.")
    else:
        raise RuntimeError("La credencial revocada aún acepta conexiones.")
    with api_local(token) as base:
        status, data = request_json("v1/recursos", base=base)
        require(status == 200 and len(data["recursos"]) == 2, "La API no sirvió el conjunto esperado.")
        print("API GET /v1/recursos con Vault activo -> HTTP 200; 2 recursos de prueba.")


def caida(token):
    with api_local(token) as base:
        status, data = request_json("v1/recursos", base=base)
        require(status == 503 and data.get("db_consultada") is False, "No falló cerrado.")
        print("API GET /v1/recursos con Vault detenido -> HTTP 503; db_consultada=false.")


def main():
    orden = sys.argv[1]
    datos = json.load(sys.stdin)
    if orden == "bootstrap":
        print(json.dumps({"app": bootstrap(datos["root"], datos["db"])}))
    elif orden == "prueba":
        prueba(datos["root"], datos["app"])
    elif orden == "caida":
        caida(datos["app"])
    else:
        raise RuntimeError("Fase desconocida.")


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        print(f"Prueba interrumpida: {error}", file=sys.stderr)
        raise SystemExit(1)
    except (psycopg.Error, KeyError, ValueError) as error:
        print(f"Prueba interrumpida: {type(error).__name__}, SQLSTATE={getattr(error, 'sqlstate', None)}", file=sys.stderr)
        raise SystemExit(1)
