# Guía para probar SecureShop con Postman

Con Postman haces las peticiones tú mismo, ves cada respuesta y, al final, el *Collection
Runner* marca en verde o rojo cada control. La colección está en `docs/postman/` y fue
verificada: **30/30 peticiones con el resultado esperado**.

## 1. Preparar (una sola vez)

1. Levanta el proyecto: `docker compose up --build -d` y espera a que `docker compose ps -a` muestre todo `healthy` / `Exited (0)`.
2. **Exporta la CA del proyecto** para que Postman confíe en el HTTPS del gateway. En PowerShell, dentro de la carpeta `secure-shop`:
   ```powershell
   docker compose exec -T gateway cat /etc/secureshop/ca/ca.crt | Set-Content -Encoding ascii .secureshop-ca.crt
   ```
3. En Postman: **Settings (engranaje) → Certificates → CA certificates → ON** y selecciona el archivo `.secureshop-ca.crt`.
   Deja activada **SSL certificate verification** (Settings → General).
   > Si te falla, como alternativa rápida puedes desactivar *SSL certificate verification*. Funciona, pero entonces Postman **no** verifica el certificado (el control S3 no se está demostrando).
4. **Importa** (botón *Import*) los dos archivos:
   - `docs/postman/SecureShop.postman_collection.json`
   - `docs/postman/SecureShop.postman_environment.json`
5. Arriba a la derecha elige el entorno **SecureShop local**.

## 2. Ejecutar todo de una vez (Collection Runner)

Clic derecho en la colección **SecureShop → Run collection → Run SecureShop**. Verás cada
petición con sus pruebas en verde. Ejecútala **en orden**, porque cada paso guarda datos
(tokens, ids) que usa el siguiente.

> La colección inicia sesión 5 veces. Si la corres dos veces en menos de un minuto, el
> login responde **429**: es el límite de intentos (control S1) funcionando. Espera un
> minuto y vuelve a correrla.

## 3. Qué hace cada carpeta

| Carpeta | Peticiones | Qué demuestra |
|---|---|---|
| **0. Preparación** | Login ADMIN, catálogo, reponer stock de 2 productos | El ADMIN administra inventario; deja stock suficiente para la prueba |
| **1. Flujo del CLIENTE** | Login → ver productos → stock antes → **crear orden** → stock después → repetir la orden → mis órdenes | El ejemplo del docente (ver sección 5) |
| **2. Ataques** | Precio enviado por el cliente, producto inexistente, SQLi, sin token, rol falso por cabecera, ruta interna, CLIENTE edita precio, contraseña incorrecta | Cada control STRIDE rechazando el ataque (422 / 401 / 403 / 404) |
| **3. Roles** | Otro cliente pide la orden ajena, OPERADOR ve todas, alta de usuario con rol ADMIN (rechazada) y sin rol (recibe CLIENTE) | Matriz de roles, IDOR (I2) y alta segura (E1) |
| **4. Cierre de sesión** | Logout y reusar el token | El token revocado deja de servir (S2) |

Para probar **a mano**, abre cualquier petición y presiona **Send**. Por ejemplo:
- Cambia `"cantidad"` en **1.4** a `1000` → **422**.
- Cambia `"cantidad"` a `60` → **409** (no hay stock suficiente).
- Cambia el `product_id` por otro UUID → **422**.

## 4. Variables

| Variable | Qué es |
|---|---|
| `baseUrl` | `https://localhost:8443` (cámbiala si usas otro puerto) |
| `password` | Contraseña de los usuarios de demostración del seed |
| `tokenAdmin`, `tokenCliente`, `tokenOperador`… | Las guardan las peticiones de login |
| `productoA`, `productoB` | Los elige la petición 0.3 |
| `ordenId`, `idemKey` | La orden creada y su clave de idempotencia |

---

## 5. El ejemplo del docente: "el cliente mira productos, selecciona y crea la orden; validar su existencia a nivel de BD"

Lo que pide tu nota se ve en la carpeta **1** y se comprueba en las bases de datos. Así lo
puedes explicar si el docente lo pide:

### a) Lo que ve el cliente (Postman)

| Petición | Qué decir |
|---|---|
| **1.1 Login CLIENTE** | "Solo una cuenta válida entra; el token no lleva roles, los roles se leen de `user_db`." |
| **1.2 Ver productos** | "El cliente mira el catálogo, que vive en **otra BD** (`product_db`)." |
| **1.4 Crear orden** | "Selecciona 2 productos y envía **solo** `product_id` y `cantidad`. No envía precio ni dueño." |
| Respuesta 201 | "El total lo calculó el servidor con los precios de `product_db`; la orden queda **CONFIRMADA**." |
| **2.2 Producto inexistente** | "Si un producto del detalle no existe en `product_db`, se rechaza **toda** la orden y no se descuenta nada (2.3)." |

### b) Qué pasa por dentro (el orden de la validación)

```
CLIENTE ─► Order Service
             1) User Service  → CALL sp_validar_usuario   (en user_db: ¿existe y está activo?)
             2) Product Service → CALL sp_reservar_stock  (en product_db: ¿existe CADA producto?
                                                           ¿activo? ¿hay stock? → precio real)
             3) CALL sp_crear_orden                       (en order_db: cabecera + detalle + total)
             4) confirma la reserva → CONFIRMADA
```

- La validación se hace **a nivel de BD**: son **procedimientos almacenados** dentro de la
  BD dueña de cada dato, invocados con parámetros (consulta parametrizada).
- Order Service **no se conecta** a las BD de usuarios ni de productos; le pide a cada
  servicio que valide en su propia BD.

### c) Evidencia en las bases de datos (PowerShell, en la carpeta `secure-shop`)

Después de ejecutar la carpeta 1 en Postman:

```powershell
docker compose exec orders-db psql -U orders_owner -d order_db -c "SELECT id, estado, total, fecha_creacion FROM orders ORDER BY fecha_creacion DESC LIMIT 3;"
```

```powershell
docker compose exec products-db psql -U product_user -d product_db -c "SELECT id, estado, fecha_creacion FROM stock_reservations ORDER BY fecha_creacion DESC LIMIT 3;"
```

El **id de la orden es el mismo que el de la reserva** en `product_db`: los productos se
validaron y reservaron en su BD antes de guardar la orden.

Ver el código de los procedimientos que validan:

```powershell
docker compose exec products-db psql -U product_user -d product_db -c "\sf public.sp_validar_producto"
```

```powershell
docker compose exec users-db psql -U user_app -d user_db -c "\sf public.sp_validar_usuario"
```

Comprobar que Order Service **no puede** llegar a la BD de productos:

```powershell
docker compose exec order-service python -c "import socket; socket.create_connection(('products-db', 5432), 2)"
```

(debe fallar con un error de conexión).

### d) Si el docente pide "¿y si el usuario ya no existe?"

1. Con el token del ADMIN, da de baja a un cliente: `DELETE {{baseUrl}}/api/v1/users/<id>`.
2. Con el **mismo token** que tenía ese cliente, intenta crear una orden → **401**.
   `sp_validar_usuario` ya no lo encuentra activo en `user_db`.

(Este caso está verificado; puedes armarlo en Postman duplicando la petición 3.7 para
crear el usuario y luego iniciar sesión con su correo y su cédula como contraseña inicial.)
