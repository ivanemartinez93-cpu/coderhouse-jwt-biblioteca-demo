# Biblioteca Demo · Autenticación JWT con RS256

Checkpoint 2 de Autenticación y gestión de secretos en el backend. El proyecto muestra emisión y validación en dos servicios Node.js que escuchan exclusivamente en loopback. El catálogo contiene datos sintéticos.

## Flujo

```mermaid
flowchart LR
  C["Cliente local de prueba"] -->|"POST /token con credencial efímera"| E["auth-service · emisor"]
  E -->|"JWT RS256 de vigencia breve"| C
  C -->|"GET /api/fuentes con Bearer JWT"| V["resource-service · middleware"]
  P["PEM privado · ruta solo en el emisor"] --> E
  Q["PEM público · ruta solo en el validador"] --> V
  V -->|"JWT y alcance válidos"| R["Catálogo sintético · HTTP 200"]
```

El emisor usa **RS256** por su firma asimétrica. Custodia la clave privada y el validador necesita únicamente la clave pública. Se usa RSA de 3072 bits y la biblioteca `jose`. El middleware fija `algorithms: ["RS256"]` y verifica la firma, `typ`, emisor (`iss`), audiencia (`aud`), emisión (`iat`) y vencimiento (`exp`). Exige también un sujeto y el alcance `library.read`. La lista de algoritmos permitidos excluye cualquier algoritmo distinto de RS256, incluido `none`.

`POST /token` requiere una credencial efímera de prueba y emite un token con sujeto y alcance de demostración configurados por el servidor. `GET /api/fuentes` devuelve 401 cuando falta autenticación o el JWT no es válido. Para un JWT autenticado sin el alcance requerido, la política del recurso devuelve 403. El servicio evita devolver detalles internos de la validación en el navegador o consola.

## Ejecutar el ejercicio

Usá Node.js 22 o superior y npm. Desde esta carpeta:

```text
npm ci
npm test
```

La prueba crea un par PEM temporal fuera del repositorio, inicia ambos servicios en puertos locales, ejecuta solicitudes HTTP y elimina sus archivos de claves al terminar. Los casos de audiencia y emisor incorrectos se generan con una configuración de emisión separada. Para comprobar el vencimiento, se emite un JWT válido durante un segundo y se espera su expiración. Las solicitudes usan tokens de prueba emitidos por el servicio. La evidencia guarda solo resultado, fecha y algoritmo.

| Caso comprobado localmente | HTTP observado |
| --- | ---: |
| Intento de emisión sin credencial local | 401 |
| Token válido con emisor, audiencia, vigencia y alcance esperados | 200 |
| Solicitud al recurso sin credencial Bearer | 401 |
| Token firmado y emitido para otra audiencia | 401 |
| Token firmado y emitido por otro emisor | 401 |
| Token de prueba después de su vencimiento | 401 |

[Registro de la ejecución](EVIDENCIA.json). Para actualizarlo al repetir, ejecutá `npm test -- --evidence`.

## Arranque manual opcional

`npm run keys:demo` genera los dos PEM en una carpeta temporal nueva y devuelve sus rutas. Mantener la ruta privada en el entorno del emisor y la pública en el del recurso. Usar la misma configuración de emisor y audiencia en ambos procesos, por ejemplo `urn:biblioteca-demo:emisor` y `biblioteca-api`.

| Proceso | Variables |
| --- | --- |
| `npm run start:auth`, puerto 4101 | `AUTH_PRIVATE_KEY_FILE`, `DEMO_ISSUER_ACCESS_TOKEN` (aleatorio, mínimo 32 caracteres), `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_TTL_SECONDS` (opcional, 60 por defecto) |
| `npm run start:resource`, puerto 4102 | `RESOURCE_PUBLIC_KEY_FILE`, `JWT_ISSUER`, `JWT_AUDIENCE` |

El emisor recibe `Authorization: Bearer <credencial de prueba del emisor>` en `POST /token`. El cliente conserva el campo `access_token` en memoria y lo usa como Bearer en `GET /api/fuentes`. Al terminar, cerrá ambos servicios y eliminá los dos archivos de prueba reportados por el generador.

La demostración usa HTTP local y una credencial de prueba. Para un entorno real habría que elegir un emisor autorizado, administrar claves con custodia y rotación, definir audiencias por servicio y usar canales cifrados. El archivo `.gitignore` excluye PEM, archivos con secretos y dependencias locales.
