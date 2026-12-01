"""Arrancar un Compose aislado, verificar controles y eliminar el entorno de prueba."""

import argparse
import json
import os
import secrets
import subprocess
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parent


def ejecutar(salida):
    root = secrets.token_hex(32)
    clave = secrets.token_urlsafe(36)
    entorno = {**os.environ, "ZTA_VAULT_ROOT_TOKEN": root, "ZTA_POSTGRES_PASSWORD": clave}
    proyecto = f"zta-p4-{secrets.token_hex(4)}"
    prefijo = ["docker", "compose", "--project-name", proyecto]
    evidencia = [f"Fecha UTC: {datetime.now(timezone.utc).isoformat(timespec='seconds')}"]

    def compose(args, stdin=None, logs=True):
        resultados = subprocess.run(
            [*prefijo, *args], cwd=RAIZ, env=entorno, input=stdin, text=True,
            encoding="utf-8", errors="replace", capture_output=True, timeout=220,
        )
        if resultados.returncode:
            if logs:
                detalle = resultados.stderr.replace(root, "[redactado]").replace(clave, "[redactado]")
                raise RuntimeError(f"Fase {args[0]} falló: {detalle[:900]}")
            detalle = resultados.stderr.strip() if resultados.stderr.startswith("Prueba interrumpida:") else ""
            raise RuntimeError(f"Fase {args[-1]} falló ({resultados.returncode}). {detalle[:400]}")
        return resultados.stdout.strip()

    def fase(nombre, carga):
        return compose(["exec", "-T", "api", "python", "laboratorio.py", nombre],
                       json.dumps(carga), logs=False)

    try:
        compose(["up", "-d", "--build"])
        activos = registros(compose(["ps", "--format", "json"]))
        if {servicio["Service"] for servicio in activos} != {"vault", "postgres", "api"}:
            raise RuntimeError("Compose no informa los tres servicios activos.")
        if any(
            int(puerto.get("PublishedPort") or 0) > 0
            for servicio in activos
            for puerto in (servicio.get("Publishers") or [])
        ):
            raise RuntimeError("Compose informa un puerto publicado.")
        evidencia.append("Docker Compose: Vault, PostgreSQL y API sin puertos publicados al host.")
        app = json.loads(fase("bootstrap", {"root": root, "db": clave}))["app"]
        evidencia += fase("prueba", {"root": root, "app": app}).splitlines()
        compose(["stop", "vault"])
        evidencia += fase("caida", {"app": app}).splitlines()
    finally:
        compose(["down", "--volumes", "--remove-orphans"])
    evidencia.append("Docker Compose: contenedores, red y datos temporales del laboratorio eliminados.")
    salida.parent.mkdir(parents=True, exist_ok=True)
    salida.write_text("\n".join(evidencia) + "\n", encoding="utf-8")
    print("\n".join(evidencia))


def registros(texto):
    if texto.startswith("["):
        return json.loads(texto)
    return [json.loads(linea) for linea in texto.splitlines()]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--salida", type=Path, default=RAIZ / "evidencia" / "corrida-local.txt")
    args = parser.parse_args()
    ejecutar(args.salida.resolve())
