# Modelado de amenazas STRIDE – SecureShop

**Universidad de las Fuerzas Armadas ESPE** · Departamento de Ciencias de la Computación
**Asignatura:** Desarrollo de Software Seguro · **Docente:** Ing. Geovany Cudco
**Integrantes:** _Ariel Llumiquinga_
**Fecha:** 10/12/2026

> Este documento adapta la planificación *SecureShop_Matriz_STRIDE_VFinal* a **lo que
> realmente implementa este proyecto** (`secure-shop/`). Cada amenaza conserva su ID y su
> CWE de la planificación. Además se indica, para cada una:
> - el **control implementado** y el archivo donde está;
> - la **prueba** que lo demuestra en `scripts/pruebas_e2e.py`;
> - el **estado**, con lo pendiente o residual.

**Alcance:** cliente REST, API Gateway (Nginx), User Service (NestJS), Product Service
(FastAPI) y Order Service (FastAPI). Cada servicio tiene su propia base PostgreSQL. Las 36
amenazas son escenarios de diseño, no hallazgos confirmados. Se añaden dos amenazas
nuevas: **E7** (usuarios con varios roles), **X1** (dependencias vulnerables) y **X2** (secretos en el repositorio).

**Estados:**
- **Implementado**: el control está en el código o la configuración, y una prueba automática lo verifica.
- **Heredado**: ya venía en los microservicios del docente.
- **Parcial**: falta una parte del control, indicada en la misma fila.
- **Pendiente**: el control planificado todavía no está implementado.

**Rutas abreviadas:**
- `os/` = `order-service/app/`
- `ps/` = `product-service/`
- `us/` = `user-service/`
- `gw/` = `gateway/nginx.conf`
- `odb/` = `db/orders-db/01-init.sh`
- `mig/` = `db/db-migrate/migrate.sh`

---

## 1. Spoofing (suplantación de identidad)

| ID | Amenaza | Escenario | Riesgo | CWE | Control implementado | Prueba / resultado | Estado |
|---|---|---|---|---|---|---|---|
| S1 | Suplantación de usuario | Un tercero intenta adivinar credenciales con solicitudes repetidas al login | Alto: acceso a cuentas y pedidos ajenos | CWE-307 | Argon2id con hash ficticio (misma respuesta si el usuario no existe); límite **por origen** (5/min en User Service, 10 r/m en el gateway) y **por cuenta** (5 fallos en 15 min bloquean la cuenta, aunque cambie la IP) | Contraseña incorrecta → 401; 5 fallos → 429 «cuenta bloqueada»; con la contraseña correcta sigue bloqueada; otra cuenta desde la misma IP entra | **Implementado** (`us/src/auth/auth.service.ts`). Residual: contador en memoria de una sola instancia |
| S2 | Reutilización de sesión | Un atacante presenta un token robado | Alto: acciones bajo identidad ajena | CWE-294 | JWT de 15 min; logout incrementa `tokenVersion`; cada operación protegida revalida la sesión (`/auth/me`) | Token usado después del logout → 401 | **Implementado**. Residual: un token vigente robado sirve hasta que expira |
| S3 | Gateway falso | Un cliente es dirigido a un servidor que imita al gateway | Alto: robo de credenciales | CWE-295 | **CA local** generada al iniciar (`security-init`); certificado del gateway firmado por ella con SAN `localhost`; HTTP solo redirige; HSTS. Los clientes confían en la CA del proyecto y verifican el nombre | Handshake con la CA y nombre correcto → OK; cliente sin la CA → rechazo; nombre incorrecto → rechazo | **Implementado** (`infra/security-init/gen-certs.sh`, `gw/`). Residual: la CA es de demostración |
| S4 | Suplantación de microservicio | Un proceso no autorizado se presenta como Order Service ante Product Service | Alto: acceso indebido entre servicios | CWE-306 | Credencial técnica exclusiva por destino (`X-Service-Credential`), comparada en tiempo constante (`us/src/internal/service-credential.guard.ts`, `ps/app/api/internal.py`) | Sin credencial → 401; con la credencial de otro destino → 401 | **Implementado** |
| S5 | Identidad en cabeceras falsificada | El cliente envía `X-User-Id` o `X-Roles` | Alto: suplantación de otro usuario | CWE-302 | El gateway vacía las cabeceras de identidad; los servicios toman la identidad solo del JWT validado (`os/security/dependencies.py`) | Cabeceras falsas ignoradas; rol inyectado → 403 | **Implementado** |
| S6 | Registro con identidad ajena | Un registro declara un correo ajeno | Medio: cuentas fraudulentas | CWE-290 | Alta solo por ADMIN, correo único y contraseña obligatoria para el login (`us/src/users/users.controller.ts`) | — | **Heredado**. Residual: no se verifica que el correo pertenezca al usuario |

## 2. Tampering (manipulación)

| ID | Amenaza | Escenario | Riesgo | CWE | Control implementado | Prueba / resultado | Estado |
|---|---|---|---|---|---|---|---|
| T1 | Inyección SQL | Entradas concatenadas en SQL | Alto: alteración de registros | CWE-89 | Parámetros enlazados en los 3 servicios; `CALL` parametrizado a procedimientos con SQL estático (`os/repositories/orders.py`, `ps/app/api/internal.py`, `us/src/internal/internal-users.controller.ts`) | Payloads SQL en `product_id`, `estado` e `Idempotency-Key` → 422 | **Implementado** |
| T2 | Alteración del precio | El cliente cambia el precio al crear el pedido | Alto: pérdidas económicas | CWE-602 | El cliente solo envía `product_id` y `cantidad` (`extra="forbid"`). `sp_reservar_stock` devuelve el precio vigente. `sp_crear_orden` calcula el total en la BD y Order lo verifica con `Decimal` | Enviar precio o total → 422; total = precios de `product_db` | **Implementado** |
| T3 | Modificación de productos | PATCH con campos no permitidos | Alto: cambios indebidos en el catálogo | CWE-915 | DTO con lista blanca de campos y RBAC (`ps/app/schemas/product.py`, `ps/app/security/roles.py`) | CLIENTE PATCH → 403 | **Heredado** |
| T4 | Manipulación en tránsito | Se alteran datos en un canal interno | Alto: integridad de pedidos | CWE-319 | **HTTPS entre todos los componentes**: gateway→servicios (`proxy_ssl_verify`), Order→User/Product (httpx con la CA), Product→User; credenciales técnicas en cabecera separada; Order **se niega a arrancar** con una URL `http://` | Product y User rechazan HTTP en claro; Order no arranca con URL `http://` | **Implementado** |
| T5 | Cambio directo en BDD | Una cuenta de BD comprometida modifica pedidos | Alto: corrupción de datos | CWE-732 | Cuentas de ejecución sin superusuario ni DDL; `orders_app` solo escribe importes vía `sp_crear_orden`; CHECK/FK; **ningún servicio alcanza una BD ajena** (redes `*-data`) | DDL denegado; INSERT directo y UPDATE del total denegados; Order no alcanza `users-db` ni `products-db` | **Implementado** |
| T6 | Alteración concurrente de stock | Pedidos simultáneos sobrescriben el inventario | Alto: ventas sin stock | CWE-362 | `sp_reservar_stock`: bloqueo de filas en orden de UUID, todo o nada, `stock >= 0`, reserva idempotente; confirmación y liberación idempotentes | Dos pedidos concurrentes por la última unidad → uno 201 y otro 409, stock final 0; producto inválido en el lote → no se descuenta nada | **Implementado** |

## 3. Repudiation (repudio)

| ID | Amenaza | Escenario | Riesgo | CWE | Control implementado | Prueba / resultado | Estado |
|---|---|---|---|---|---|---|---|
| R1 | Negación de creación de pedido | Un usuario niega haber creado un pedido | Alto: disputas sin evidencia | CWE-778 | `order_audit`: actor, todos sus roles, orden, resultado, `request_id`, IP y fecha UTC, en la misma transacción que la orden | Hay eventos CREAR, CONFIRMAR, RECHAZADO y DENEGADO | **Implementado** |
| R2 | Negación de cambio de producto | Un operador niega haber editado un producto | Medio | CWE-778 | Trigger `trg_product_audit` (antes y después); el actor llega por `set_config` desde `ps/app/crud/product.py` | ADMIN edita → `product_audit` guarda su UUID | **Implementado** |
| R3 | Borrado de registros | Se elimina evidencia | Alto: pérdida de trazabilidad | CWE-732 | Las cuentas de ejecución solo pueden SELECT/INSERT (órdenes) o INSERT (catálogo) en auditoría; no hay rutas de borrado | UPDATE/DELETE de auditoría → permission denied | **Implementado**. Residual: el propietario de la BD sí puede |
| R4 | Solicitudes sin correlación | Sin identificador común | Medio | CWE-223 | El gateway genera `X-Request-Id`; Order lo propaga a User y Product; los 4 componentes lo guardan en logs JSON | Una orden → el mismo `request_id` en los logs del gateway, usuarios, productos y órdenes, sin el JWT | **Implementado** |
| R5 | Registro no atribuible | No se identifica la cuenta individual | Alto | CWE-778 | Usuario único; la auditoría guarda el UUID autenticado, no un nombre enviado por el cliente | — | **Implementado** |
| R6 | Tiempos inconsistentes | Marcas sin UTC confiable | Medio | CWE-223 | `timestamptz DEFAULT now()` generado por la BD; logs ISO-8601 UTC; no se aceptan fechas externas | — | **Implementado**. Residual: el reloj del host |

## 4. Information Disclosure (divulgación)

| ID | Amenaza | Escenario | Riesgo | CWE | Control implementado | Prueba / resultado | Estado |
|---|---|---|---|---|---|---|---|
| I1 | Consulta de usuarios sin control | Datos personales a no autorizados | Alto | CWE-862 | Guards por rol; las respuestas no incluyen el hash; `sp_validar_usuario` nunca devuelve la contraseña | — | **Heredado + Implementado** |
| I2 | Exposición de pedidos ajenos | Consultar pedidos de otro por id | Alto | CWE-639 | CLIENTE: filtro por el UUID autenticado al consultar y al listar (404 con una orden ajena, 403 si filtra por otro usuario); ADMIN y OPERADOR tienen acceso global | 404 y 403 | **Implementado** |
| I3 | Datos sensibles en logs | Se registran tokens | Alto | CWE-532 | Logs JSON con lista cerrada de campos; sin `Authorization`, cuerpos ni query string | — | **Implementado** |
| I4 | Tráfico sin cifrar | Datos por HTTP | Alto | CWE-319 | HTTPS en el gateway y entre servicios; **PostgreSQL solo acepta TLS** (`pg_hba`: `hostnossl … reject`); los 3 servicios se conectan con `verify-full` y la CA local | Conexión a PostgreSQL sin TLS → rechazada; la cuenta de ejecución conecta cifrada | **Implementado** (`infra/postgres/pg_hba.conf`) |
| I5 | Errores detallados | Se devuelven SQL o trazas | Medio | CWE-209 | Respuestas genéricas; el detalle solo va al log; Swagger deshabilitado | 422 sin valores reflejados; `/docs` → 404 | **Implementado** |
| I6 | Copias de BDD expuestas | Respaldo accesible | Alto | CWE-538 | El gateway solo enruta `/api/v1/...`; las BD no publican puertos; no se montan dumps | `/backup.sql` → 404 | **Implementado** |

## 5. Denial of Service (denegación de servicio)

| ID | Amenaza | Escenario | Riesgo | CWE | Control implementado | Prueba / resultado | Estado |
|---|---|---|---|---|---|---|---|
| D1 | Saturación del gateway | Volumen excesivo | Alto | CWE-770 | `limit_req` (20 r/s; login 10 r/m), `limit_conn` (30 por IP), timeouts, respuesta 429 | Ráfaga de login → 429 | **Implementado** |
| D2 | Consultas masivas | Listados sin límite | Alto | CWE-770 | Paginación obligatoria con máximo 100 en los 3 servicios | `limit=100000` → 422 | **Implementado** |
| D3 | Agotamiento de conexiones | Se ocupan todas las conexiones | Alto | CWE-770 | Pools con máximo explícito y espera acotada en los 3 servicios (User 10; Product 10+5 y 3 s; Order 10 y 5 s), 503 genérico si se agotan; `CONNECTION LIMIT` por cuenta | — | **Implementado** (`ps/app/db/session.py`, `os/db.py`) |
| D4 | Solicitudes sobredimensionadas | Cuerpos enormes | Medio | CWE-770 | `client_max_body_size` (1 MB general, 32 KB en órdenes) y máximo 50 líneas | Más de 32 KB → 413; 51 líneas → 422 | **Implementado** |
| D5 | Fallo en cascada | Cae Product Service | Alto | CWE-754 | Timeouts, *circuit breaker*, fail-closed (sin reserva no hay orden), compensación que libera la reserva, idempotencia y **reconciliador** que cierra órdenes PENDIENTES (CONFIRMADA si la reserva sigue vigente, FALLIDA si se liberó) | Product caído → 503 sin orden; al volver, la misma clave crea la orden; reconciliador → CONFIRMADA / FALLIDA | **Implementado** (`os/services/reconciler.py`) |
| D6 | Abuso de registro | Altas automatizadas | Medio | CWE-799 | Alta solo por ADMIN, 10 altas por minuto, unicidad (409) | — | **Heredado** |

## 6. Elevation of Privilege (elevación de privilegios)

| ID | Amenaza | Escenario | Riesgo | CWE | Control implementado | Prueba / resultado | Estado |
|---|---|---|---|---|---|---|---|
| E1 | Autoasignación de rol | El alta acepta un rol privilegiado | Alto | CWE-915 | El alta **asigna CLIENTE en el servidor**; un `roleId` distinto de CLIENTE se rechaza; los demás roles solo por la ruta ADMIN `/user-roles` | Alta con ADMIN u OPERADOR → 400; alta sin rol → 201 con CLIENTE; CLIENTE no puede dar altas → 403 | **Implementado** (`us/src/users/users.service.ts`). Residual: la contraseña inicial es la cédula (diseño del docente) |
| E2 | Actualización no autorizada | CLIENTE edita productos | Alto | CWE-862 | Escritura en el catálogo solo para ADMIN y OPERADOR | CLIENTE PATCH → 403 | **Heredado** |
| E3 | Evasión del gateway | Acceso directo a un microservicio | Alto | CWE-306 | Solo el gateway publica puertos; cada servicio autentica por su cuenta; `/internal` no se enruta | Rutas internas por el gateway → 404 | **Implementado** |
| E4 | Cuenta BDD sobreprivilegiada | Credenciales con DDL o superusuario | Alto | CWE-250 | Cuentas de migración y de ejecución separadas en las 3 BD (`users_app`, `products_app`, `orders_app`) sin SUPERUSER, CREATEDB, CREATEROLE ni DDL; contenedores sin root | DDL denegado; sin superusuario | **Implementado** |
| E5 | Token con privilegios alterados | Roles aceptados sin verificar la firma | Alto | CWE-347 | Verificación de firma HS256, emisor, audiencia, expiración y `tokenVersion`; los roles no viajan en el token | `alg none` → 401 | **Heredado** |
| E6 | Acceso lateral entre servicios | Un servicio comprometido usa permisos amplios | Alto | CWE-863 | Credencial distinta por destino; Order solo valida usuarios y reserva, confirma o libera stock; nunca usa un JWT de ADMIN | Credencial de un destino usada en otro → 401 | **Implementado** |
| **E7** | **Usuario con más de un rol** | Un usuario con CLIENTE + OPERADOR mezcla permisos, crea órdenes a nombre de otro o conserva un rol retirado | Alto | CWE-863; CWE-269 | Roles explícitos por operación (denegación por defecto); dueño = usuario del token; `/orders/me` filtra por dueño; roles leídos de la BD en cada request; auditoría con todos los roles | ADMIN retira OPERADOR a `cvega` → con el **mismo token** pasa a 403 | **Implementado** |
| **X1** | Dependencias vulnerables | Librería de terceros con fallas conocidas | Alto | CWE-1395 | `npm audit fix` en User Service (de 4 vulnerabilidades de producción a 0); la imagen no incluye dependencias de desarrollo | Build: `found 0 vulnerabilities` | **Implementado**. Residual: 7 en herramientas de desarrollo |
| **X2** | Secretos en el repositorio | Contraseñas, tokens o claves escritos en archivos del proyecto quedan expuestos a cualquiera que lo reciba | Alto | CWE-798 | `security-init` genera secretos aleatorios de 256 bits al primer arranque en volúmenes Docker; cada componente recibe solo los suyos (archivos 0400 del usuario del contenedor); la clave de la CA nunca sale de su volumen | Búsqueda en el proyecto: ningún secreto; el proyecto levanta sin `.env` en una máquina limpia | **Implementado** (`infra/security-init/`, `infra/secrets/load-secrets.sh`). Residual: contraseñas de los usuarios de demostración en el seed del docente |

---

## 7. Datos y límites de acceso (implementado)

Cada servicio es dueño de su BD y **ningún servicio ejecuta SQL contra una BD ajena**. Las
redes Docker además lo impiden. Los identificadores externos (`user_id` y `product_id`
de una orden) se validan por **REST autenticado** con credencial técnica. No hay claves
foráneas entre bases; la única FK de órdenes une la cabecera con su detalle.

| Servicio / BD | Procedimientos almacenados | Dónde se invocan | Seguridad |
|---|---|---|---|
| User / `user_db` | `sp_validar_usuario(IN id, OUT resultado)`: usuario existente, activo y con roles vigentes | `GET /api/v1/internal/users/{id}/validacion` (`us/src/internal/`), llamado por Order en cada request | `CALL` con `$1`; no devuelve el hash; EXECUTE solo para `users_app` |
| Product / `product_db` | `sp_validar_producto(IN id, OUT resultado)`; `sp_reservar_stock(IN reserva, IN items, OUT resultado)`; `sp_confirmar_reserva`; `sp_liberar_reserva` | `POST /internal/v1/stock/reservations[/{id}/confirmar\|liberar]` (`ps/app/api/internal.py`) | `CALL` con binds; bloqueo ordenado; cantidad de 1 a 100; stock no negativo; idempotente por id de orden |
| Order / `order_db` | `sp_crear_orden(...)`: cabecera, detalle y total calculado en la BD | `os/repositories/orders.py`; corre como `orders_logic` (sin login) | `CALL` con binds; FK local; clave de idempotencia única por usuario; no acepta un total externo |

Los procedimientos se crean por migraciones versionadas: `us/db/procedures.sql`,
`ps/db/migrations.sql` y `odb/`. Las aplica la cuenta propietaria (job `db-migrate` o la
inicialización de `orders-db`) y se ejecutan **desde el código**.

| Rol | User Service | Product Service | Order Service |
|---|---|---|---|
| ADMIN | Crea usuarios, asigna roles, gestiona usuarios | Administra catálogo e inventario | Ve todas las órdenes; crea las propias |
| OPERADOR | Consulta usuarios; no asigna roles | Crea y actualiza productos; no elimina | Ve todas las órdenes; crea las propias |
| CLIENTE | Consulta y edita su perfil | Consulta productos | Crea y consulta **solo** sus órdenes |

**Denegación por defecto:** lo que no está en la tabla no se concede. **Identidades
técnicas:** Order Service tiene una credencial para User Service (solo validar usuarios)
y otra para Product Service (solo reservar, confirmar o liberar stock). Ningún servicio usa
un JWT de ADMIN para estas tareas.

> **Nota:** CLIENTE ve también productos **inactivos** que no están eliminados
> (comportamiento del ms del docente). No forma parte de las secciones 1–6.

## 8. Flujo de órdenes y despliegue (implementado)

**Creación de una orden** (`POST /api/v1/orders`, encabezado `Idempotency-Key`):

1. Se autentica al usuario (`/auth/me`) y se comprueba su rol.
2. Se valida su existencia y estado en `user_db` con `sp_validar_usuario`, a través de User Service.
3. Se valida el UUID y la cantidad de cada línea (DTO estricto).
4. Product Service ejecuta `sp_reservar_stock`: valida cada producto, descuenta todo o nada y devuelve los precios.
5. Order Service persiste la cabecera, el detalle y el total con `sp_crear_orden`. Si falla, **libera la reserva**.
6. Se confirma la reserva y la orden pasa a **CONFIRMADA**.
7. Se responde `201`. Si la confirmación es incierta, la orden queda PENDIENTE (`202`). Repetir con la misma clave devuelve la misma orden (`200`).

**Despliegue:** un único `docker-compose.yml` con:
- el gateway, 3 servicios y 3 PostgreSQL;
- trabajos de un solo uso: `security-init` (secretos, CA local y certificados), `users-seed`, `products-init` y `db-migrate`;
- TLS en todos los enlaces: cliente→gateway, gateway→servicios, servicio→servicio y servicio→PostgreSQL;
- solo el gateway publica puertos (8443 HTTPS);
- redes privadas por BD, volúmenes persistentes y healthchecks.

Prerrequisito: Docker con Compose v2; no hace falta Node, Python ni PostgreSQL en el
host. Se levanta con `docker compose up --build -d`.

| Demostración | Criterio | Estado |
|---|---|---|
| Arranque limpio | Desde cero, los servicios quedan sanos, con roles, ADMIN de prueba y catálogo, sin SQL manual | Cumplido |
| Flujo por roles | ADMIN crea un CLIENTE; OPERADOR crea un producto; CLIENTE crea un pedido por el gateway | Cumplido: alta de CLIENTE y pedido automatizados (la creación de producto por OPERADOR es el CRUD del docente) |
| Integridad | Un usuario o producto inexistente o inactivo impide la confirmación; detalle y total correctos; stock consistente | Cumplido |
| Aislamiento | CLIENTE no modifica el catálogo ni ve órdenes ajenas; rutas internas no públicas; ningún servicio conecta a una BD ajena | Cumplido |
| Trazabilidad | Pruebas S1–E7 con archivo, función, prueba y resultado | Cumplido: 86 pruebas automáticas |

## 9. Verificación, alcance y riesgos residuales

**Verificación:** `python scripts/pruebas_e2e.py` ejecuta 86 pruebas contra el sistema
levantado, verificando el certificado del gateway con la CA local. El 10/12/2026 dio
**86/86 OK** con volúmenes nuevos y también al reiniciar con datos existentes.

**Controles de las secciones 1–6 sin implementar:** ninguno. Los límites de cada control
aparecen como *residual* en su fila.

**Riesgos residuales aceptados:**
- Tokens vigentes robados.
- Correo sin verificar.
- Propietario de la BD comprometido.
- Reloj del host.
- Ataques distribuidos.
- Dependencias de desarrollo con vulnerabilidades (X1).
- Contraseña inicial = cédula en el alta (diseño del docente).
- Las contraseñas de los usuarios de demostración están en el seed del docente.

**Fuente CWE:** MITRE, *Common Weakness Enumeration*. Los identificadores se usan como
asociaciones de diseño, no como vulnerabilidades confirmadas.

| CWE | Debilidad | CWE | Debilidad |
|---|---|---|---|
| CWE-89 | Inyección SQL | CWE-209 | Mensajes de error con información sensible |
| CWE-223 | Omisión de información relevante para seguridad | CWE-250 | Ejecución con privilegios innecesarios |
| CWE-269 | Gestión incorrecta de privilegios | CWE-290 | Evasión de autenticación por suplantación |
| CWE-294 | Captura y repetición | CWE-295 | Validación incorrecta de certificados |
| CWE-302 | Autenticación basada en datos modificables | CWE-306 | Falta de autenticación en función crítica |
| CWE-307 | Restricción insuficiente de intentos | CWE-319 | Transmisión sin cifrar |
| CWE-347 | Verificación incorrecta de firma | CWE-362 | Condición de carrera |
| CWE-532 | Información sensible en registros | CWE-538 | Archivos sensibles accesibles externamente |
| CWE-602 | Control del servidor aplicado en el cliente | CWE-639 | Autorización evadida con identificador controlado |
| CWE-732 | Permisos incorrectos en recursos críticos | CWE-754 | Comprobación incorrecta de condiciones excepcionales |
| CWE-770 | Asignación de recursos sin límites | CWE-778 | Registro de eventos insuficiente |
| CWE-799 | Control insuficiente de frecuencia | CWE-862 | Ausencia de autorización |
| CWE-863 | Autorización incorrecta | CWE-915 | Modificación no controlada de atributos |
| CWE-1395 | Dependencia de componente vulnerable | CWE-798 | Credenciales en el código o repositorio |
