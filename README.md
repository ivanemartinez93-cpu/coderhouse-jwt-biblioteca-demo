# Biblioteca Demo · Preentrega 3

**Autenticación y gestión de secretos en el backend** · Iván Martínez

Dos servicios en loopback simulan el catálogo de una biblioteca de proyectos. Un lector consulta fuentes de su proyecto. Un autor puede modificar un borrador propio con un permiso temporal revisado por otra persona del mismo proyecto. La clasificación de roles, pertenencia y propiedad se resuelve del lado del servidor con identidades ficticias.

## Matriz de autorización

| Rol | Recurso | Operación | Atributos y condiciones |
| --- | --- | --- | --- |
| Lector, autor | Fuentes | Listar o leer | `library.read`. El proyecto del recurso coincide con el proyecto de la identidad. |
| Autor | Borrador propio | Solicitar permiso temporal | Identidad autenticada y registrada. Rol, dueño y proyecto cotejados con el catálogo del emisor. |
| Revisor | Solicitud JIT | Aprobar | Identidad autenticada en el emisor. Revisor distinto del solicitante y del mismo proyecto. Solicitud vigente y sin revisión previa. |
| Autor solicitante | Solicitud JIT aprobada | Canjear por JWT de edición | Coinciden identidad, dueño y proyecto. La vigencia se fija al aprobar y el canje conserva esa fecha. |
| Autor solicitante | Borrador autorizado | Escribir | JWT `draft.write` vigente. Coinciden recurso exacto, proyecto, dueño y revisor independiente. |

El emisor obtiene `sub`, `role`, `project`, `scope`, `iat`, `exp` y los atributos de la concesión JIT desde el catálogo y la decisión guardada. El solicitante elige el identificador de borrador. El servicio de recursos verifica la firma RS256, el tipo JWT, el emisor, la audiencia y el vencimiento, y evalúa los atributos frente a su propio catálogo.

## Secuencia del permiso temporal

```mermaid
sequenceDiagram
    participant A as Autor
    participant E as Emisor
    participant R as Revisor
    participant B as Servicio de recursos
    A->>E: Solicitar edición de D01 con identidad autenticada
    E-->>A: Solicitud pendiente con ID de correlación
    R->>E: Aprobar con credencial propia y proyecto P01
    E-->>R: Aprobación con vencimiento fijo
    A->>E: Canjear solicitud aprobada
    E-->>A: JWT RS256 para editar D01
    A->>B: Enviar borrador y JWT temporal
    B-->>A: HTTP 200 si el permiso sigue vigente
```

La solicitud pendiente tiene cinco minutos para ser aprobada. La concesión tiene 30 segundos de vigencia por defecto. Puede configurarse de 1 a 120 segundos. Una segunda aprobación recibe HTTP 409. Un JWT vencido recibe HTTP 401 al usarlo y el canje de una concesión vencida recibe HTTP 410 mientras el registro siga en memoria.

## Cómo reproducir

Requiere Node.js 22 o posterior y npm. Los comandos levantan el emisor y el validador en puertos locales disponibles, generan cuatro credenciales distintas en memoria y crean un par RSA efímero fuera de la carpeta del proyecto. El entorno del emisor recibe solo la ruta del PEM privado y el del validador recibe solo la del PEM público. Al finalizar, la prueba detiene ambos procesos y elimina las claves de prueba.

```bash
npm ci
npm test
npm test -- --evidence
```

Para arrancar por separado, `npm run keys:demo` muestra las rutas generadas. Configurar `JWT_ISSUER` y `JWT_AUDIENCE` en ambos procesos. El emisor `npm run start:auth` usa `AUTH_PRIVATE_KEY_FILE`, `DEMO_READER_TOKEN`, `DEMO_AUTHOR_TOKEN`, `DEMO_REVIEWER_TOKEN`, `DEMO_OTHER_REVIEWER_TOKEN` y, opcionalmente, `JIT_TTL_SECONDS`. Cada credencial demo debe ser independiente, aleatoria y tener al menos 32 caracteres del conjunto admitido. El servicio de recursos `npm run start:resource` usa `RESOURCE_PUBLIC_KEY_FILE`. Ambos pueden recibir `PORT` y escuchan en `127.0.0.1`. Los puertos por defecto son 4101 y 4102, respectivamente. Los archivos de configuración local y los PEM quedan fuera de Git.

## Evidencia y alcance

[EVIDENCIA.json](EVIDENCIA.json) registra una corrida local con 19 controles de HTTP y 19 eventos de auditoría. Se observó lectura permitida y denegación por proyecto, denegación al autor sin permiso temporal, denegaciones por dueño y proyecto, aprobación independiente, escritura limitada a D01 y bloqueo por vencimiento real. Los registros usan hora UTC, acción, resultado, motivo, identidad sintética e ID de correlación cuando corresponde. El verificador comprueba que el JSON de evidencia esté libre de los valores de las credenciales y de los JWT emitidos.

La concesión y las versiones de borradores se guardan en memoria. La demo se limita a identidades y datos de prueba. Para utilizar este esquema con proyectos reales, quedan por integrar el proveedor de identidad, TLS, almacenamiento e historial persistentes y custodia y rotación de claves. Si se requiere revocación inmediata de JWT temporales ya emitidos, el validador necesitará consultar un estado de revocación antes de cada escritura.

## Infraestructura y rotación

El [laboratorio de Vault y PostgreSQL](infra/README.md) tiene su receta reproducible y [evidencia](infra/evidencia/corrida-local.txt). El diseño de inyección con Doppler queda como configuración de referencia. Las pruebas de autorización y de secretos se ejecutaron por separado en esta etapa.
