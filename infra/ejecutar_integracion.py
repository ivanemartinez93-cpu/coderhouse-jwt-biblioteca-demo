"""Probar la integración local en una red nueva. Al cerrar, elimina solo ese laboratorio."""

import argparse
import json
import os
import re
import secrets
import subprocess
from datetime import datetime, timezone
from pathlib import Path

INFRA = Path(__file__).resolve().parent
RAIZ = INFRA.parent
PATRONES_SENSIBLES = (
    re.compile(r"\b(?:hvs|hvb|s)\.[A-Za-z0-9_-]{15,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
)


def leer_json_compose(texto):
    if texto.startswith("["):
        return json.loads(texto)
    return [json.loads(linea) for linea in texto.splitlines()]


def ejecutar(script, script_caida, salida):
    root = secrets.token_hex(32)
    password = secrets.token_urlsafe(36)
    sensibles = [root, password]
    variables = {**os.environ, "ZTA_VAULT_ROOT_TOKEN": root, "ZTA_POSTGRES_PASSWORD": password}
    proyecto = f"zta-final-{secrets.token_hex(4)}"
    compose_base = ["docker", "compose", "--project-name", proyecto, "-f", "infra/compose.yaml"]
    evidencia = [f"Fecha UTC: {datetime.now(timezone.utc).isoformat(timespec='seconds')}"]

    def sanitizar(texto):
        for valor in sensibles:
            texto = texto.replace(valor, "[omitido]")
        for patron in PATRONES_SENSIBLES:
            texto = patron.sub("[omitido]", texto)
        return texto

    def compose(args, mensajes=None, plazo=220):
        proceso = subprocess.run(
            [*compose_base, *args], cwd=RAIZ, env=variables,
            input=json.dumps(mensajes) if mensajes is not None else None,
            text=True, encoding="utf-8", errors="replace",
            capture_output=True, timeout=plazo,
        )
        if proceso.returncode:
            diagnostico = sanitizar(proceso.stderr or proceso.stdout)
            raise RuntimeError(f"{' '.join(args)} falló con código {proceso.returncode}: {diagnostico[-1400:]}")
        return proceso.stdout.strip()

    def prueba(nombre, credenciales):
        contenido = compose(["exec", "-T", "node", "node", "infra/node_launcher.cjs", nombre], credenciales)
        evidencia.extend(sanitizar(contenido).splitlines())

    try:
        compose(["up", "-d", "--build"])
        servicios = leer_json_compose(compose(["ps", "--format", "json"]))
        if {servicio["Service"] for servicio in servicios} != {"postgres", "vault", "node"}:
            raise RuntimeError("El laboratorio no tiene sus tres servicios activos.")
        if any(
            int(puerto.get("PublishedPort") or 0) > 0
            for servicio in servicios
            for puerto in (servicio.get("Publishers") or [])
        ):
            raise RuntimeError("Compose informa que hay un puerto publicado al host.")
        evidencia.append("Docker Compose: Vault, PostgreSQL y Node en red interna, sin puertos publicados.")

        respuesta = compose(
            ["exec", "-T", "node", "node", "infra/bootstrap.cjs"],
            {"root": root, "databasePassword": password},
        )
        app_token = json.loads(respuesta)["appToken"]
        sensibles.append(app_token)
        credenciales = {
            "VAULT_ADDR": "http://vault:8200",
            "VAULT_TOKEN": app_token,
            "VAULT_ADMIN_TOKEN": root,
            "VAULT_ROLE": "biblioteca-editor",
            "DATABASE_HOST": "postgres",
            "DATABASE_PORT": "5432",
            "DATABASE_NAME": "biblioteca",
        }
        prueba(script, credenciales)
        if script_caida:
            compose(["stop", "vault"])
            prueba(script_caida, credenciales)
    finally:
        compose(["down", "--volumes", "--remove-orphans"], plazo=45)
    evidencia.append("Docker Compose: contenedores, red y datos del laboratorio eliminados.")
    salida.parent.mkdir(parents=True, exist_ok=True)
    salida.write_text("\n".join(evidencia) + "\n", encoding="utf-8")
    print("\n".join(evidencia))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--script", default="scripts/verify-integrated.js")
    parser.add_argument("--outage-script", help="Prueba adicional a ejecutar tras detener Vault.")
    parser.add_argument("--salida", type=Path, default=RAIZ / "evidencia" / "integracion-vault.txt")
    args = parser.parse_args()
    ejecutar(args.script, args.outage_script, args.salida.resolve())


if __name__ == "__main__":
    main()
