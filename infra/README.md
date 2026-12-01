# Preentrega 4 · Secretos estáticos y credenciales dinámicas

El laboratorio protege la lectura de un catálogo ficticio. Ejecuta Vault, PostgreSQL y una API interna en una red privada de Docker Compose, sin puertos publicados en el host. La API obtiene una identidad de base de datos por consulta y solo puede leer la tabla `demo.recursos`. El circuito de Doppler para la clave de firma del emisor se documenta como diseño, pendiente de integración.

```mermaid
flowchart LR
    D["Config de Doppler para el emisor"] -->|"CLI inyecta JWT_SIGNING_PRIVATE_KEY_PEM"| I["Emisor RS256 de la preentrega 3"]
    I -->|"JWT firmado, con kid"| C["API con verificación de JWT"]
    V["Vault: database/creds/reader"] -->|"Usuario temporal y lease"| A["API interna del laboratorio"]
    C -.->|"Integración propuesta"| A
    A -->|"SELECT limitado al catálogo"| P["PostgreSQL: demo.recursos"]
    V -.->|"Si falla la emisión"| F["HTTP 503, sin consulta a PostgreSQL"]
```

## Reproducir el laboratorio

Requisitos: Python 3.11 y Docker con Compose. Desde esta carpeta:

```powershell
python ejecutar_demo.py
```

El lanzador genera valores de arranque descartables con `secrets`. Los pasa al proceso de Compose sin guardarlos en el proyecto. Luego verifica que los tres servicios estén activos y que no haya puertos publicados. El arranque exacto y la configuración de Vault se encuentran en `ejecutar_demo.py` y `laboratorio.py`. El entorno usa un nombre único por corrida. Al finalizar, se eliminan sus contenedores, su red y su almacenamiento temporal. Las imágenes de Docker quedan disponibles para repetir la prueba.

1. PostgreSQL crea una tabla con dos filas ficticias. Se quitan los permisos públicos de conexión y tablas temporales. El gestor de Vault puede crear roles y delegar solo el acceso necesario a la tabla de demo.
2. Vault activa el motor `database`, vincula el gestor de PostgreSQL y configura `reader` con TTL inicial de 30 segundos y máximo de 120. Se entrega a la API un token temporal con capacidad `read` sobre `database/creds/reader`. Las tareas de configuración, renovación y revocación de prueba se ejecutan con el administrador del laboratorio.
3. `GET /v1/recursos` solicita una credencial temporal. La usa para un `SELECT` fijo sobre el catálogo de demo y cierra la conexión. Un fallo al conseguir la credencial devuelve `503` y omite la consulta. El HTTP de prueba se enlaza al loopback del contenedor.
4. Se valida el rechazo de escritura, la renovación de un lease, el recambio por una identidad nueva, el rechazo de la credencial revocada y la caída efectiva de Vault. La salida en `evidencia/corrida-local.txt` contiene los resultados de la corrida real sin credenciales.

La prueba usa el modo de desarrollo de Vault en memoria y HTTP dentro de una red aislada. Las personas con acceso administrativo a Docker pueden inspeccionar el arranque. Los valores de bootstrap y el token administrativo son exclusivos del laboratorio. En un despliegue real, usar TLS, un método de autenticación de cargas de trabajo, credenciales cifradas, auditoría y almacenamiento persistente de Vault. La API local de secretos no integra la autenticación JWT de la preentrega 3.

## Diseño del secreto de firma con Doppler · no ejecutado

El emisor necesita una clave privada RSA PKCS#8. Guardar `JWT_SIGNING_PRIVATE_KEY_PEM` en un proyecto y configuración dedicados al emisor. El proceso debería recibir un Service Token de solo lectura sobre esa configuración a través del entorno de despliegue y nunca imprimirlo. Se propone adaptar el emisor de la preentrega 3 para importar la clave directamente desde la variable de entorno. Esta propuesta permite conservar la clave en memoria. El proyecto anterior sigue usando su entrada original mediante archivo. El validador recibe únicamente la clave pública e identifica el emisor por el JWT y su identificador de clave `kid`.

Comando previsto desde la raíz de un emisor adaptado:

```powershell
doppler run -p biblioteca-issuer-demo -c dev -- node auth-service/index.js
```

Para rotar, generar un par nuevo, publicar primero su clave pública con un `kid` nuevo, actualizar la clave privada en la configuración del emisor y mantener la clave pública anterior hasta vencer los JWT emitidos. Eliminarla luego de confirmar que el emisor firma con la clave nueva. Doppler puede crear un respaldo local cifrado por defecto. Antes de desplegar, decidir explícitamente si se admite ese respaldo y si el emisor debe detenerse ante la indisponibilidad del gestor. El laboratorio no incluye una cuenta ni ejecutó este arranque.

- [Motor de secretos de bases de datos de Vault](https://developer.hashicorp.com/vault/docs/secrets/databases)
- [Permisos, renovación y revocación de leases](https://developer.hashicorp.com/vault/docs/concepts/lease)
- [Guía del CLI de Doppler](https://docs.doppler.com/docs/cli)
- [Respaldo local del CLI de Doppler](https://docs.doppler.com/docs/automatic-fallbacks)
