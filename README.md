# Biblioteca Demo · Autorización temporal y credenciales dinámicas

**Proyecto final de Autenticación y gestión de secretos en el backend**  
Iván Martínez · Coderhouse

La biblioteca separa el acceso de lectura de la edición. El autor pide permiso para un borrador propio y un revisor autenticado de su proyecto debe aprobarlo. Recién cuando el servicio de recursos recibe una escritura autorizada solicita a Vault una credencial de PostgreSQL. Las cuentas, los proyectos y los borradores del ejemplo son ficticios.

## Arquitectura y límites de confianza

```mermaid
sequenceDiagram
    participant A as Autor de P01
    participant I as Emisor JWT
    participant R as Revisor de P01
    participant B as API de biblioteca
    participant V as Vault
    participant P as PostgreSQL

    A->>I: Autenticación y solicitud para D01
    R->>I: Aprobar D01 con identidad independiente
    I-->>A: JWT RS256 para D01, vigencia 15 minutos
    A->>B: Editar D01 con JWT temporal
    B->>B: Verificar firma, claims, rol, proyecto, dueño y revisión
    B->>V: Pedir credencial dinámica del rol biblioteca-editor
    V->>P: Crear credencial temporal con permisos limitados
    V-->>B: Entregar concesión y credencial dinámica
    B->>P: Actualizar D01 si coinciden atributos y vigencia
    P-->>B: Confirmar versión guardada
    B-->>A: 200 y versión nueva
```

El emisor usa un PEM privado para firmar. La API recibe solo el PEM público, el token de aplicación de Vault limitado a `database/creds/biblioteca-editor` y la configuración de conexión sin contraseña estática. El instalador aislado usa una credencial administrativa para configurar Vault, PostgreSQL y revocar la concesión durante la prueba. Los servicios de negocio tienen ámbitos de entorno separados.

## Política de acceso

| Actor | Recurso | Operación | Condiciones |
| --- | --- | --- | --- |
| Lector y autor | Fuente | Listar o leer | Alcance `library.read` y proyecto coincidente. |
| Autor | Borrador | Solicitar edición | Rol de autor y coincidencia de dueño y proyecto. |
| Revisor | Solicitud | Aprobar | Identidad independiente del mismo proyecto, solicitud vigente y sin revisión previa. |
| Autor solicitante | Solicitud aprobada | Canjear por JWT temporal | Solicitante original. El canje conserva el vencimiento de la aprobación. |
| Autor solicitante | Borrador autorizado | Editar | Firma RS256 válida, emisor y audiencia esperados, claims obligatorios, alcance `draft.write`, coincidencia de proyecto, dueño y borrador exacto, revisor independiente y 15 minutos desde la aprobación. |
| API de recursos | Tabla de borradores | Actualización limitada | Credencial temporal de Vault. PostgreSQL solo habilita lectura y actualización de los campos de borrador y versión. La actualización verifica ID, dueño, proyecto y vencimiento. |

El catálogo del servidor determina los claims de rol, proyecto y alcance. Los registros de auditoría conservan la acción, resultado, actor sintético, motivo e identificador correlativo cuando corresponde. La versión de borrador persiste en PostgreSQL durante la ejecución. La cola de aprobaciones permanece en el emisor y sus datos se pierden si ese proceso se reinicia.

## Renovación y gestión de fallas

La API agrupa la solicitud de una credencial a Vault y reutiliza su concesión hasta el vencimiento local conservador. El pool limita a dos conexiones simultáneas y cada escritura abre una sesión nueva, de modo que PostgreSQL vuelve a comprobar el usuario después de una revocación. 
Si un usuario de Vault es rechazado al abrir sesión, la API invalida el pool, solicita una credencial nueva una sola vez y vuelve a conectar. Esta recuperación ocurre antes de intentar escribir. Si se pierde una respuesta durante la consulta, el servicio devuelve error y evita repetir una operación de resultado incierto.
El vencimiento del JWT también se comprueba en la actualización SQL. La API devuelve HTTP 503 si necesita una credencial y Vault no puede emitirla, o si falla el acceso a PostgreSQL. Una concesión ya obtenida puede seguir en uso mientras PostgreSQL la acepte y esté vigente. Un JWT inválido devuelve HTTP 401 y una identidad válida fuera de su ámbito recibe HTTP 403.

## Reproducción y evidencia

Ejecutar desde la raíz del proyecto con Python 3 y Docker Compose.

```bash
python infra/ejecutar_integracion.py
```

El lanzador crea una red interna sin puertos publicados, inicia Vault y PostgreSQL, crea identidades y claves de prueba efímeras, ejecuta las pruebas y destruye el laboratorio aislado al terminar. La implementación está en [src/](src/), la infraestructura en [infra/](infra/) y la prueba en [scripts/verify-integrated.js](scripts/verify-integrated.js).

La [evidencia local](evidencia/integracion-vault.txt) muestra denegaciones por rol y atributos, la aprobación independiente, un vencimiento real con el modo de prueba acelerado a tres segundos y una concesión estándar de 900 segundos. La prueba registra la versión 1 de D01, revoca el usuario dinámico en Vault y realiza una segunda edición con un usuario nuevo desde la misma API. Induce luego un rechazo de Vault y verifica que la siguiente edición legítima deje el borrador en versión 3. El modo de prueba acelerado se activa explícitamente y el emisor usa 900 segundos de forma predeterminada.

## Paso a un entorno de proyectos

Para un despliegue, se propone inyectar las referencias y variables por servicio desde Doppler o el gestor de secretos de la organización. La prueba local usa variables efímeras del lanzador. Para la comunicación servicio a servicio se requiere TLS con autenticación mutua, certificados distintos por servicio y validación de identidades. La prueba se ejecutó con Vault en modo efímero y tráfico interno en una red aislada. La configuración de mTLS y Doppler queda pendiente.

La evolución para la biblioteca real requiere usar un proveedor de identidad, mover aprobaciones y registros a almacenamiento persistente y restringir el acceso a la auditoría. Si se necesita revocar de inmediato un permiso JIT firmado, la API deberá consultar un estado compartido de revocación para ese permiso. Los tiempos de las credenciales de base de datos y del permiso JIT son independientes.

## Versiones previas

La [versión de las preentregas 3 y 4](https://github.com/ivanemartinez93-cpu/coderhouse-jwt-biblioteca-demo/tree/7717f99798f2a39dfa47cc5a85ad2ff1a9620660) conserva sus pruebas separadas.
