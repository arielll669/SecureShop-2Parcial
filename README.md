# SecureShop: microservicios seguros (2.º Parcial, Desarrollo de Software Seguro)

Implementación de la planificación del grupo (*SecureShop_Matriz_STRIDE_VFinal.docx*,
secciones 7 y 8): tres microservicios, **cada uno con su propia base de datos**, y un
único API Gateway.

| Componente | Tecnología | Base de datos | Origen |
|---|---|---|---|
| User Service | NestJS + TypeORM | `user_db` (PostgreSQL 18) | repo del docente + ruta interna y `sp_validar_usuario` |
| Product Service | FastAPI + SQLAlchemy | `product_db` (PostgreSQL 16) | repo del docente + reservas de stock, auditoría y Dockerfile |
| **Order Service** | FastAPI + psycopg | **`order_db`** (PostgreSQL 16) | **nuevo** |
| API Gateway | Nginx (TLS, rate limit) | — | nuevo |

```
                         ┌──────────────► User Service ─────► user_db
Cliente ─HTTPS─► Gateway ┼──────────────► Product Service ──► product_db
                 :8443   └──► Order Service ──► order_db
                                 │  REST interno + credencial técnica
                                 ├──► User Service    (sp_validar_usuario)
                                 └──► Product Service (sp_reservar_stock / confirmar / liberar)
```

**Todos los enlaces van cifrados con TLS** (cliente→gateway, gateway→servicios,
servicio→servicio y servicio→PostgreSQL). Los certificados los firma una **CA local**
que genera el contenedor `security-init` al primer arranque. Cada cliente verifica la CA *y*
el nombre del servidor.

## Reglas de datos

- Cada servicio es dueño de su BD. **Ningún servicio se conecta a la BD de otro**, y las
  redes Docker además lo impiden.
- Los identificadores externos (usuario y productos de una orden) se validan por **REST
  autenticado** contra el servicio dueño. Ese servicio ejecuta un **procedimiento
  almacenado** en su propia BD, invocado con `CALL` y parámetros enlazados.
- Procedimientos:

  | BD | Procedimiento | Qué hace |
  |---|---|---|
  | `user_db` | `sp_validar_usuario` | Comprueba que el usuario exista y esté activo, y devuelve sus roles vigentes |
  | `product_db` | `sp_validar_producto` | Comprueba que el producto exista y esté activo, y devuelve su precio y stock |
  | `product_db` | `sp_reservar_stock` | Valida **cada** producto y descuenta el stock de todo el lote o de nada |
  | `product_db` | `sp_confirmar_reserva`, `sp_liberar_reserva` | Confirman o liberan la reserva |
  | `order_db` | `sp_crear_orden` | Guarda cabecera y detalle, y calcula el total en la BD |

- En cada BD hay dos tipos de cuenta:
  - la **propietaria (migración)**, que crea el esquema;
  - la de **ejecución** (`users_app`, `products_app`, `orders_app`), que no tiene DDL ni superusuario.

## Roles

| Rol | Usuarios | Productos | Órdenes |
|---|---|---|---|
| **ADMIN** | Crea usuarios y asigna roles | Administra el catálogo | Ve todas; crea las propias |
| **OPERADOR** | Consulta usuarios | Crea y edita productos | Ve todas; crea las propias |
| **CLIENTE** | Su perfil | Consulta el catálogo | Crea y ve **solo** las suyas |

## Flujo de una compra

1. El cliente inicia sesión (`POST /api/v1/auth/login`) y consulta el catálogo (`GET /api/v1/products/`).
2. Envía `POST /api/v1/orders` con el encabezado `Idempotency-Key` y solo `product_id` y `cantidad` por línea.
3. Order Service valida el JWT con `/auth/me` y el usuario con `sp_validar_usuario` (a través de User Service).
4. Product Service ejecuta `sp_reservar_stock`: valida cada producto y descuenta el stock. Si una línea falla, no descuenta nada.
5. Order Service guarda la orden con `sp_crear_orden`, usando los precios que devolvió Product Service.
6. Confirma la reserva, marca la orden como **CONFIRMADA** y responde `201`.
7. Si algo falla después de reservar, **libera la reserva** y el stock vuelve.

Repetir la misma petición con la misma clave devuelve la misma orden (`200`) sin descontar el stock otra vez.

## Levantar el proyecto

Requisito: Docker Desktop o Docker Engine con Compose v2. **No hace falta archivo `.env`**,
ni Node, Python o PostgreSQL instalados.

```powershell
docker compose up --build -d
```

> Paso a paso para la clase: [docs/GUIA_DEMOSTRACION.md](docs/GUIA_DEMOSTRACION.md).

### Secretos

En el repositorio **no hay contraseñas, tokens ni claves**. La primera vez, el contenedor
`security-init` genera valores aleatorios de 256 bits y la CA con sus certificados, y los
guarda en volúmenes Docker. Cada componente monta **solo** sus propios secretos, que
recibe como variables de entorno a través de `infra/secrets/load-secrets.sh`. Los secretos
viven mientras existan los volúmenes; `docker compose down -v` los borra junto con los datos.

Ver el estado:

```powershell
docker compose ps -a
```

- Los 7 servicios deben estar `healthy`.
- `security-init`, `users-seed`, `products-init` y `db-migrate` deben terminar en `Exited (0)`: son trabajos de un solo uso.
- La entrada es **https://localhost:8443**, con certificado firmado por la CA local del proyecto.

Exportar la CA para que Postman, PowerShell o curl confíen en el gateway:

```powershell
docker compose exec -T gateway cat /etc/secureshop/ca/ca.crt | Set-Content -Encoding ascii .secureshop-ca.crt
```

- **Postman:** *Settings → Certificates → CA certificates* → elige `.secureshop-ca.crt` y deja activada la verificación SSL.
- **curl.exe en Windows:** `curl.exe --cacert .secureshop-ca.crt --ssl-no-revoke https://localhost:8443/health`. El `--ssl-no-revoke` hace falta porque Windows intenta comprobar la revocación de una CA local que no publica esa información.

### Contenedores

| Contenedor | Microservicio | Función | Estado normal |
|---|---|---|---|
| `security-init` | Todos | Genera los secretos, la CA local y un certificado por componente | Exited (0) |
| `gateway` | Entrada | Nginx: HTTPS, límites, enrutamiento | healthy |
| `user-service` / `users-db` | Usuarios | API de usuarios y login / PostgreSQL `user_db` | healthy |
| `users-seed` | Usuarios | Crea las tablas y los usuarios de prueba (cuenta dueña) | Exited (0) |
| `product-service` / `products-db` | Productos | API de productos y stock / PostgreSQL `product_db` | healthy |
| `products-init` | Productos | Crea las tablas y los productos de prueba (cuenta dueña) | Exited (0) |
| `order-service` / `orders-db` | Órdenes | API de órdenes / PostgreSQL `order_db` (crea su esquema al iniciar) | healthy |
| `db-migrate` | Usuarios y Productos | Instala los procedimientos y crea las cuentas de ejecución sin DDL | Exited (0) |

Apagar y conservar los datos:

```powershell
docker compose stop
```

Apagar y borrar los datos, secretos y certificados:

```powershell
docker compose down -v
```

Además borrar las imágenes construidas:

```powershell
docker compose down -v --rmi local
```

## Usuarios de prueba (contraseña: `ClaveSegura2026!`)

| Usuario | Roles |
|---|---|
| `jperez` | ADMIN |
| `mgomez`, `lcastro` | CLIENTE |
| `amendoza` | OPERADOR |
| `cvega` | CLIENTE + OPERADOR (usuario multi-rol) |

## Ejemplo en PowerShell 7

Antes, exporta la CA como se indica arriba y agrégala a los certificados de confianza de tu usuario. Para una prueba rápida puedes usar `-SkipCertificateCheck`, pero así **no** se verifica el certificado.

```powershell
$login = Invoke-RestMethod -SkipCertificateCheck -Method Post -Uri https://localhost:8443/api/v1/auth/login -ContentType 'application/json' -Body '{"identifier":"mgomez","password":"ClaveSegura2026!"}'
$h = @{ Authorization = "Bearer $($login.accessToken)"; 'Idempotency-Key' = [guid]::NewGuid().ToString() }
$productos = Invoke-RestMethod -SkipCertificateCheck -Uri "https://localhost:8443/api/v1/products/" -Headers $h
$body = @{ items = @(@{ product_id = $productos[0].id; cantidad = 2 }) } | ConvertTo-Json -Depth 4
Invoke-RestMethod -SkipCertificateCheck -Method Post -Uri https://localhost:8443/api/v1/orders -Headers $h -ContentType 'application/json' -Body $body
```

## Pruebas de seguridad automáticas

Sin instalar Python (usa un contenedor de pruebas):

```powershell
docker compose --profile pruebas run --rm pruebas
```

O con Python instalado:

```powershell
python scripts/pruebas_e2e.py
```

Demostración guiada paso a paso, para la clase:

```powershell
docker compose --profile pruebas run --rm pruebas python3 scripts/demo.py
```

El script ejecuta 86 pruebas sobre el sistema levantado y verifica el certificado del
gateway con la CA local. Cubren:
- TLS en todos los enlaces y bloqueo de login por cuenta;
- alta de usuarios con CLIENTE, tokens, precio y validación de cada producto;
- stock todo o nada, concurrencia por la última unidad, idempotencia y SQLi;
- roles e IDOR, cabeceras falsas y usuarios multi-rol;
- rutas internas, credenciales técnicas y auditoría;
- `request_id` en todos los servicios, caída de Product Service y reconciliador;
- límites, errores, logout, privilegios de BD y aislamiento de red.

Tarda unos 4 minutos porque espera a que se liberen los límites de login. Cada ejecución
crea órdenes y usuarios de prueba y consume stock de demostración.

## Documentación

- [docs/GUIA_DEMOSTRACION.md](docs/GUIA_DEMOSTRACION.md): paso a paso para levantarlo y demostrarlo en la máquina del docente.
- [docs/GUIA_POSTMAN.md](docs/GUIA_POSTMAN.md): probarlo tú mismo con Postman (colección en `docs/postman/`) y cómo mostrar el ejemplo del docente con evidencia en las BD.
- [docs/SecureShop_Matriz_STRIDE.md](docs/SecureShop_Matriz_STRIDE.md): **matriz STRIDE → CWE → control → implementación → prueba**, datos y límites de acceso, flujo de órdenes y pendientes.
- `order-service/app/security/roles.py`: matriz de roles y reglas para usuarios multi-rol.

## Estructura

```
secure-shop/
├── docker-compose.yml
├── .env.example                    # opcional: solo para cambiar puertos
├── infra/
│   ├── security-init/              # genera secretos + CA local + certificado por componente
│   ├── secrets/load-secrets.sh     # carga los secretos del componente al arrancar
│   ├── pruebas/                    # imagen opcional para correr las pruebas sin Python
│   └── postgres/pg_hba.conf        # PostgreSQL solo acepta conexiones TLS
├── gateway/                        # Nginx: TLS, rate limit, bloqueo de /internal
├── db/
│   ├── orders-db/01-init.sh        # esquema order_db + sp_crear_orden + orders_app
│   └── db-migrate/migrate.sh       # aplica procedimientos y crea users_app / products_app
├── user-service/
│   ├── db/procedures.sql           # sp_validar_usuario
│   └── src/internal/               # ruta interna + guard de credencial técnica
├── product-service/
│   ├── db/migrations.sql           # reservas, auditoría y procedimientos de stock
│   └── app/api/internal.py         # rutas internas de stock
├── order-service/app/
│   ├── api/orders.py               # endpoints
│   ├── services/orders.py          # flujo de compra y compensación
│   ├── clients.py                  # llamadas REST a User y Product Service
│   ├── repositories/orders.py      # SQL parametrizado + CALL sp_crear_orden
│   └── security/                   # JWT, roles y circuit breaker
├── scripts/
│   ├── pruebas_e2e.py              # 86 pruebas de seguridad
│   └── demo.py                     # demostración guiada para la clase
└── docs/SecureShop_Matriz_STRIDE.md   # matriz adaptada a este proyecto
```
