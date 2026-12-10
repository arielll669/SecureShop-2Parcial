# Guía para levantar y demostrar SecureShop en la máquina del docente

## Antes de la clase (en tu máquina)

1. Copia la carpeta **`secure-shop`** completa a un USB o súbela a un repositorio Git.
2. Haz un ensayo completo con los pasos de abajo, en el mismo orden.
3. Ten a mano este archivo y el documento `docs/SecureShop_Matriz_STRIDE.md`.

**Requisitos de la máquina del docente:**
- **Docker Desktop** instalado (Windows/Mac) o Docker Engine con Compose v2 (Linux).
- **Internet** la primera vez: se descargan las imágenes base y las dependencias (unos 2 GB).
- Puertos **8443** y **8080** libres. Si están ocupados, mira la sección *Problemas frecuentes*.
- **No** hace falta Node, Python ni PostgreSQL, ni crear ningún archivo `.env`.

## Paso a paso en la clase

| # | Dónde | Qué hacer |
|---|---|---|
| 1 | Menú Inicio | Abre **Docker Desktop** y espera a que abajo a la izquierda diga **Engine running** |
| 2 | Explorador | Copia la carpeta `secure-shop` al Escritorio (o `git clone <url>`) |
| 3 | Carpeta `secure-shop` | Clic derecho → **Abrir en Terminal**, o abre PowerShell y escribe `cd` + la ruta de la carpeta |
| 4 | Terminal | `docker compose up --build -d` y espera de 2 a 5 minutos |
| 5 | Terminal | `docker compose ps -a` y verifica los estados (tabla de abajo) |
| 6 | Terminal | Demostración guiada: `docker compose --profile pruebas run --rm pruebas python3 scripts/demo.py` |
| 7 | Terminal | Pruebas completas (86, unos 4 minutos): `docker compose --profile pruebas run --rm pruebas` |
| 8 | Terminal | Al terminar, apagar y limpiar la máquina del docente: `docker compose down -v --rmi local` |

**Estados correctos en el paso 5:**
- Deben estar **`healthy`**: `gateway`, `user-service`, `product-service`, `order-service`, `users-db`, `products-db` y `orders-db`.
- Deben estar **`Exited (0)`** (son trabajos de preparación que terminan solos): `security-init`, `users-seed`, `products-init` y `db-migrate`.

## Qué muestra la demostración guiada (paso 6)

El script se detiene en cada paso; presiona **Enter** para avanzar. En cada pantalla aparece
la petición, la respuesta y el **control STRIDE** que se está viendo.

| Paso | Qué ves | Qué explicar |
|---|---|---|
| 1 | Login correcto (200) e incorrecto (401) | Solo cuentas válidas; Argon2id; JWT de 15 min |
| 2 | Catálogo con precios y stock | El CLIENTE solo lee productos |
| 3 | Orden de 2 productos → **201 CONFIRMADA** y el stock baja | Flujo completo: usuario validado en `user_db` (`sp_validar_usuario`), cada producto validado y reservado en `product_db` (`sp_reservar_stock`), orden guardada con `sp_crear_orden` |
| 4 | Enviar un precio → **422** | T2: el precio lo pone el servidor |
| 5 | Un producto inexistente → **422** y el stock del válido no cambia | Validación de cada producto, todo o nada |
| 6 | Inyección SQL → **422** | T1: consultas parametrizadas |
| 7 | Otro cliente pide la orden → **404** | I2: cada cliente ve solo lo suyo |
| 8 | Un OPERADOR ve todas las órdenes | Matriz de roles |
| 9 | El ADMIN retira OPERADOR a `cvega` → **403** con el mismo token | E7: usuarios con más de un rol; roles leídos de la BD en cada petición |
| 10 | Ruta interna desde fuera → **404** | S4/E3: rutas entre servicios no expuestas |
| 11 | Últimas filas de la auditoría | R1/R3: quién hizo qué, incluso los intentos denegados |
| 12 | La app intenta cambiar el total → `permission denied` | T5/E4: mínimo privilegio en la BD |
| 13 | Secretos del servicio y conexión sin TLS rechazada | Sin secretos en el repositorio; TLS obligatorio |

## Si el docente pide ver algo más

| Pregunta | Comando |
|---|---|
| ¿Qué contenedores hay y a quién pertenecen? | `docker compose ps -a` (ver tabla en el README) |
| ¿Dónde están las contraseñas? | No están en la carpeta: `docker compose exec order-service ls /run/secureshop/secrets` |
| ¿Los servicios usan TLS? | `docker compose logs security-init` (muestra la CA y los certificados emitidos) |
| Ver la auditoría completa | `docker compose exec orders-db psql -U orders_owner -d order_db -c "SELECT accion, resultado, actor_roles, fecha FROM order_audit ORDER BY id DESC LIMIT 20;"` |
| Ver la auditoría del catálogo | `docker compose exec products-db psql -U product_user -d product_db -c "SELECT operacion, actor, fecha FROM product_audit ORDER BY id DESC LIMIT 10;"` |
| Ver los procedimientos almacenados | `docker compose exec products-db psql -U product_user -d product_db -c "\df public.sp_*"` |
| Logs de un servicio | `docker compose logs order-service --tail 20` |

## Problemas frecuentes

| Síntoma | Solución |
|---|---|
| `docker: command not found` o error de *pipe* | Docker Desktop no está abierto. Ábrelo y espera *Engine running* |
| `port is already allocated` | Crea un archivo `.env` con `GATEWAY_HTTPS_PORT=9443` y `GATEWAY_HTTP_PORT=9080`, y repite el paso 4 |
| Un servicio queda `unhealthy` o un job no termina en `Exited (0)` | `docker compose logs <servicio>`. Para empezar de cero: `docker compose down -v` y repetir el paso 4 |
| La demostración espera "61 s" | Es el límite de intentos de login por IP (control S1) funcionando; espera y continúa sola |
| Se corrió la demostración dos veces seguidas | Es normal que el stock de los productos vaya bajando; con `docker compose down -v` se reinicia todo |

## Apagar

- **Conservar los datos:** `docker compose stop` (para volver: `docker compose start`).
- **Borrar todo** (datos, secretos y certificados): `docker compose down -v`.
- **Además borrar las imágenes construidas** (dejar limpia la máquina del docente): `docker compose down -v --rmi local`.
