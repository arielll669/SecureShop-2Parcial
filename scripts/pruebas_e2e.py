"""
Pruebas end-to-end de SecureShop a través del API Gateway.

Uso (con el stack levantado), cualquiera de las dos:
    python scripts/pruebas_e2e.py                        (si hay Python en la máquina)
    docker compose --profile pruebas run --rm pruebas    (sin instalar Python)

Solo usa la librería estándar de Python. Cada sección indica la amenaza
STRIDE (ID de la planificación) que demuestra. Las pruebas de BD, redes y
rutas internas usan `docker compose exec`.

Nota: cada ejecución crea órdenes y consume stock de demostración.
"""

import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlsplit
from decimal import Decimal

BASE = os.environ.get("SECURESHOP_URL", "https://localhost:8443")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
PASSWORD = "ClaveSegura2026!"  # contraseña de los usuarios semilla (solo desarrollo)

CA_FILE = os.path.join(ROOT, ".secureshop-ca.crt")


def export_ca() -> None:
    """Exporta la CA local del proyecto (la genera security-init) para VERIFICAR el gateway."""
    r = subprocess.run(["docker", "compose", "exec", "-T", "gateway", "cat", "/etc/secureshop/ca/ca.crt"],
                       capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0 or "BEGIN CERTIFICATE" not in r.stdout:
        print("No se pudo exportar la CA del gateway:", r.stderr)
        sys.exit(1)
    with open(CA_FILE, "w", encoding="ascii", newline="\n") as f:
        f.write(r.stdout)


export_ca()
# TLS VERIFICADO: CA del proyecto + nombre del servidor (localhost)
CTX = ssl.create_default_context(cafile=CA_FILE)

results: list[tuple[bool, str]] = []


def call(method, path, token=None, body=None, headers=None, raw=None, key=None, with_headers=False):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if key:
        req.add_header("Idempotency-Key", key)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=20) as r:
            text = r.read().decode()
            result = (r.status, (json.loads(text) if text else None))
            return result + (dict(r.headers),) if with_headers else result
    except urllib.error.HTTPError as e:
        text = e.read().decode()
        try:
            result = (e.code, json.loads(text) if text else None)
        except ValueError:
            result = (e.code, text)
        return result + (dict(e.headers),) if with_headers else result


def check(name, ok, extra=""):
    results.append((bool(ok), name))
    print(f"  [{'OK ' if ok else 'FALLA'}] {name}" + (f"  -> {extra}" if extra and not ok else ""))


def section(title):
    print(f"\n== {title}")


def login(username, password=PASSWORD):
    for _ in range(3):
        status, data = call("POST", "/api/v1/auth/login", body={"identifier": username, "password": password})
        if status == 429:
            print("    (límite de intentos de login alcanzado; esperando 61 s...)")
            time.sleep(61)
            continue
        return status, data
    return status, data


def reponer_stock(admin_token, minimo=20, nuevo=50):
    """
    Cada ejecución compra unidades de demostración. Para que las pruebas y la
    demo se puedan repetir sin límite, el ADMIN (rol autorizado a administrar
    inventario) repone el stock de los productos de prueba que queden bajos.
    El cambio queda registrado en product_audit con el UUID del ADMIN.
    """
    st, productos = call("GET", "/api/v1/products/?limit=10", token=admin_token)
    if st != 200:
        return 0
    repuestos = 0
    for p in productos:
        if p["estado"] and p["stock"] < minimo:
            if call("PATCH", f"/api/v1/products/{p['id']}", admin_token, {"stock": nuevo})[0] == 200:
                repuestos += 1
    return repuestos


def new_key():
    return f"prueba-{uuid.uuid4()}"


def stock_of(token, product_id):
    st, p = call("GET", f"/api/v1/products/{product_id}", token=token)
    return p["stock"] if st == 200 else None


def compose(*args, input_text=None):
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True,
                          cwd=ROOT, input=input_text)


def secret(service, name):
    """Lee un secreto desde el contenedor que lo usa (los genera security-init)."""
    r = compose("exec", "-T", service, "cat", f"/run/secureshop/secrets/{name}")
    if r.returncode != 0:
        print(f"No se pudo leer el secreto {name} de {service}: {r.stderr}")
        sys.exit(1)
    return r.stdout.strip()


_ENV = None


def read_env():
    """Nombres fijos + secretos leídos de los contenedores (no hay .env)."""
    global _ENV
    if _ENV is None:
        _ENV = {
            "ORDERS_DB_NAME": "order_db", "ORDERS_APP_USER": "orders_app",
            "ORDERS_APP_PASSWORD": secret("order-service", "ORDERS_DB_PASSWORD"),
            "USERS_DB_NAME": "user_db", "USERS_APP_USER": "users_app",
            "USERS_APP_PASSWORD": secret("user-service", "DB_PASSWORD"),
            "PRODUCTS_DB_NAME": "product_db", "PRODUCTS_APP_USER": "products_app",
            "PRODUCTS_APP_PASSWORD": secret("product-service", "DB_PASSWORD"),
            "ORDER_TO_USERS_TOKEN": secret("order-service", "ORDER_TO_USERS_TOKEN"),
            "ORDER_TO_PRODUCTS_TOKEN": secret("order-service", "ORDER_TO_PRODUCTS_TOKEN"),
        }
    return _ENV


GATEWAY_HOST = urlsplit(BASE).hostname


def tls_handshake(context, server_hostname):
    host, port = GATEWAY_HOST, urlsplit(BASE).port or 443
    try:
        with socket.create_connection((host, port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=server_hostname):
                return "OK"
    except ssl.SSLError as error:
        return type(error).__name__


def main():
    section("S3 · Gateway auténtico: TLS verificado con la CA local (CWE-295)")
    check(f"Handshake con la CA del proyecto y nombre '{GATEWAY_HOST}' -> OK",
          tls_handshake(ssl.create_default_context(cafile=CA_FILE), GATEWAY_HOST) == "OK")
    check("Cliente que solo confía en CAs públicas -> rechaza el certificado",
          tls_handshake(ssl.create_default_context(), GATEWAY_HOST) != "OK")
    check("Nombre de servidor incorrecto -> rechazado aunque la CA sea válida",
          tls_handshake(ssl.create_default_context(cafile=CA_FILE), "secureshop-falso.example") != "OK")

    section("S1 · Autenticación (CWE-307)")
    st, _ = login("mgomez", "ClaveIncorrecta123!")
    check("Login con contraseña incorrecta -> 401", st == 401, st)

    tokens, ids, roles = {}, {}, {}
    for u in ("mgomez", "lcastro", "cvega", "amendoza", "jperez"):
        st, data = login(u)
        if st != 200:
            print(f"No se pudo iniciar sesión con {u}: {st} {data}")
            sys.exit(1)
        tokens[u], ids[u], roles[u] = data["accessToken"], data["user"]["id"], data["user"]["roles"]
        print(f"    sesión: {u:9s} roles={roles[u]}")

    n = reponer_stock(tokens["jperez"])
    if n:
        print(f"    (preparación: el ADMIN repuso el stock de {n} producto(s) de prueba)")

    st, _ = call("GET", "/api/v1/orders/me")
    check("Sin token -> 401", st == 401, st)

    section("E5 · Token alterado (CWE-347)")
    st, _ = call("GET", "/api/v1/orders/me", token="eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.")
    check("Token sin firma (alg none) -> 401", st == 401, st)

    section("Catálogo (Product Service)")
    st, products = call("GET", "/api/v1/products/?limit=10", token=tokens["mgomez"])
    check("CLIENTE lista productos -> 200", st == 200 and len(products) >= 2, st)
    p1, p2 = products[0], products[1]
    s1, s2 = stock_of(tokens["mgomez"], p1["id"]), stock_of(tokens["mgomez"], p2["id"])

    section("T2 · Precio calculado en servidor (CWE-602 / CWE-915)")
    st, _ = call("POST", "/api/v1/orders", tokens["mgomez"],
                 {"items": [{"product_id": p1["id"], "cantidad": 1}]})
    check("Sin Idempotency-Key -> 422", st == 422, st)
    st, _ = call("POST", "/api/v1/orders", tokens["mgomez"], key=new_key(),
                 body={"items": [{"product_id": p1["id"], "cantidad": 1, "precio_unitario": 0.01}]})
    check("Enviar precio desde el cliente -> 422", st == 422, st)
    st, _ = call("POST", "/api/v1/orders", tokens["mgomez"], key=new_key(),
                 body={"items": [{"product_id": p1["id"], "cantidad": 1}], "total": 1, "user_id": ids["lcastro"]})
    check("Enviar total / user_id ajeno -> 422", st == 422, st)

    section("Validación de CADA producto en product_db (sp_reservar_stock, todo o nada)")
    st, body = call("POST", "/api/v1/orders", tokens["mgomez"], key=new_key(), body={"items": [
        {"product_id": p1["id"], "cantidad": 1},
        {"product_id": "00000000-0000-4000-8000-000000000000", "cantidad": 1}]})
    check("Un producto inexistente en el detalle -> 422", st == 422, body)
    check("...y NO se descontó stock del producto válido", stock_of(tokens["mgomez"], p1["id"]) == s1)
    st, body = call("POST", "/api/v1/orders", tokens["mgomez"], key=new_key(),
                    body={"items": [{"product_id": p1["id"], "cantidad": s1 + 1}]} if s1 < 100 else
                    {"items": [{"product_id": p1["id"], "cantidad": 100}]})
    check("Cantidad mayor al stock -> 409", st == 409 or (s1 >= 100), body)
    check("...y el stock sigue igual", stock_of(tokens["mgomez"], p1["id"]) == s1)

    section("T1 · Inyección SQL (CWE-89)")
    st, _ = call("POST", "/api/v1/orders", tokens["mgomez"], key=new_key(),
                 body={"items": [{"product_id": "1' OR '1'='1", "cantidad": 1}]})
    check("product_id con payload SQL -> 422", st == 422, st)
    st, _ = call("GET", "/api/v1/orders?estado=CONFIRMADA'%20OR%201=1--", token=tokens["mgomez"])
    check("Filtro estado con payload SQL -> 422", st == 422, st)
    st, _ = call("POST", "/api/v1/orders", tokens["mgomez"], key="x' OR '1'='1",
                 body={"items": [{"product_id": p1["id"], "cantidad": 1}]})
    check("Idempotency-Key con payload SQL -> 422", st == 422, st)

    section("Flujo completo de compra (sección 8 de la planificación)")
    key = new_key()
    body = {"items": [{"product_id": p1["id"], "cantidad": 2}, {"product_id": p2["id"], "cantidad": 1}],
            "notas": "Entregar en horario de oficina"}
    st, order = call("POST", "/api/v1/orders", tokens["mgomez"], body=body, key=key)
    expected = Decimal(p1["precio_venta"]) * 2 + Decimal(p2["precio_venta"])
    check("CLIENTE crea orden de 2 productos -> 201", st == 201, order)
    check("Estado CONFIRMADA", st == 201 and order["estado"] == "CONFIRMADA", order)
    check("Total = precios de product_db (Decimal)", st == 201 and Decimal(order["total"]) == expected,
          f"{order.get('total') if isinstance(order, dict) else order} != {expected}")
    check("Dueño = usuario del token", st == 201 and order["user_id"] == ids["mgomez"])
    check("Stock descontado en product_db",
          stock_of(tokens["mgomez"], p1["id"]) == s1 - 2 and stock_of(tokens["mgomez"], p2["id"]) == s2 - 1)
    oid = order["id"]

    section("Idempotencia (T6 / D5)")
    st, again = call("POST", "/api/v1/orders", tokens["mgomez"], body=body, key=key)
    check("Repetir la misma solicitud -> 200 y misma orden", st == 200 and again["id"] == oid, st)
    check("...sin volver a descontar stock", stock_of(tokens["mgomez"], p1["id"]) == s1 - 2)
    st, _ = call("POST", "/api/v1/orders", tokens["mgomez"], key=key,
                 body={"items": [{"product_id": p1["id"], "cantidad": 1}]})
    check("Misma clave con otro contenido -> 409", st == 409, st)

    section("E2 / I2 · Autorización por rol y por dueño (CWE-862 / CWE-639)")
    st, data = call("GET", "/api/v1/orders", token=tokens["lcastro"])
    check("CLIENTE lista órdenes -> solo las propias", st == 200 and all(o["user_id"] == ids["lcastro"] for o in data), st)
    st, _ = call("GET", f"/api/v1/orders?user_id={ids['mgomez']}", token=tokens["lcastro"])
    check("CLIENTE filtra por otro usuario -> 403", st == 403, st)
    st, _ = call("GET", f"/api/v1/orders/{oid}", token=tokens["lcastro"])
    check("CLIENTE consulta orden ajena -> 404", st == 404, st)
    st, data = call("GET", f"/api/v1/orders?user_id={ids['mgomez']}", token=tokens["amendoza"])
    check("OPERADOR consulta órdenes de cualquier usuario -> 200",
          st == 200 and any(o["id"] == oid for o in data), st)
    st, _ = call("GET", f"/api/v1/orders/{oid}", token=tokens["jperez"])
    check("ADMIN consulta cualquier orden -> 200", st == 200, st)
    st, data = call("GET", "/api/v1/orders/me", token=tokens["jperez"])
    check("/orders/me de ADMIN solo trae las suyas", st == 200 and all(o["user_id"] == ids["jperez"] for o in data))
    st, _ = call("PATCH", f"/api/v1/products/{p1['id']}", tokens["mgomez"], {"precio_venta": 0.01})
    check("CLIENTE modifica precio de producto -> 403", st == 403, st)

    section("S5 · Cabeceras de identidad falsificadas (CWE-302)")
    st, data = call("GET", "/api/v1/orders/me", token=tokens["lcastro"],
                    headers={"X-User-Id": ids["mgomez"], "X-User-Roles": "ADMIN", "X-Roles": "ADMIN"})
    check("X-User-Id / X-User-Roles ignorados", st == 200 and all(o["user_id"] == ids["lcastro"] for o in data), st)
    st, data = call("GET", f"/api/v1/orders?user_id={ids['mgomez']}", token=tokens["lcastro"],
                    headers={"X-User-Roles": "OPERADOR"})
    check("Rol inyectado por cabecera no da acceso global -> 403", st == 403, st)

    section("Usuario con varios roles (CLIENTE + OPERADOR)")
    st, mine = call("POST", "/api/v1/orders", tokens["cvega"], key=new_key(),
                    body={"items": [{"product_id": p2["id"], "cantidad": 1}]})
    check("Crea su orden y el dueño es él mismo", st == 201 and mine["user_id"] == ids["cvega"], st)
    st, data = call("GET", "/api/v1/orders/me", token=tokens["cvega"])
    check("/orders/me solo trae sus órdenes", st == 200 and all(o["user_id"] == ids["cvega"] for o in data))
    st, roles_page = call("GET", "/api/v1/roles?limit=50", token=tokens["jperez"])
    role_list = roles_page["data"] if isinstance(roles_page, dict) else roles_page
    operador = next(r["id"] for r in role_list if r["rol"] == "OPERADOR")
    st, _ = call("DELETE", f"/api/v1/user-roles/{ids['cvega']}/{operador}", token=tokens["jperez"])
    st2, _ = call("GET", f"/api/v1/orders?user_id={ids['mgomez']}", token=tokens["cvega"])
    check("ADMIN le retira OPERADOR -> acceso global denegado de inmediato con el MISMO token",
          st in (200, 204) and st2 == 403, (st, st2))
    st, _ = call("POST", "/api/v1/user-roles", tokens["jperez"], {"userId": ids["cvega"], "roleId": operador})
    st2, _ = call("GET", f"/api/v1/orders?user_id={ids['mgomez']}", token=tokens["cvega"])
    check("Al restaurar el rol vuelve el acceso", st in (200, 201) and st2 == 200, (st, st2))

    section("S4 / E3 / E6 · Rutas internas y credenciales técnicas (CWE-306 / CWE-863)")
    st, _ = call("POST", "/internal/v1/stock/reservations", tokens["jperez"],
                 {"reserva_id": str(uuid.uuid4()), "items": [{"product_id": p1["id"], "cantidad": 1}]},
                 headers={"X-Service-Credential": "adivinanza"})
    check("Ruta interna de stock por el gateway -> 404", st == 404, st)
    st, _ = call("GET", f"/api/v1/internal/users/{ids['mgomez']}/validacion", token=tokens["jperez"])
    check("Ruta interna de usuarios por el gateway -> 404", st == 404, st)
    internal_checks()

    section("R2 · Auditoría del catálogo (CWE-778)")
    st, _ = call("PATCH", f"/api/v1/products/{p2['id']}", tokens["jperez"], {"descripcion": f"Actualizado en prueba {uuid.uuid4().hex[:8]}"})
    r = compose("exec", "-T", "products-db", "sh", "-c",
                'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc '
                f"\"SELECT actor FROM product_audit WHERE product_id = '{p2['id']}' AND operacion = 'UPDATE' "
                "ORDER BY id DESC LIMIT 1\"")
    check("ADMIN edita producto -> product_audit guarda su UUID", st == 200 and r.stdout.strip() == ids["jperez"],
          (st, r.stdout.strip(), r.stderr.strip()))

    section("R1 / R3 · Auditoría de órdenes (CWE-778 / CWE-732)")
    r = compose("exec", "-T", "orders-db", "sh", "-c",
                'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc '
                "\"SELECT accion || ':' || resultado FROM order_audit ORDER BY id\"")
    acciones = set(r.stdout.split())
    check("Auditoría con CREAR, CONFIRMAR, RECHAZADO y DENEGADO",
          {"CREAR:OK", "CONFIRMAR:OK", "CREAR:RECHAZADO", "CONSULTAR:DENEGADO"} <= acciones, acciones)

    section("D2 / D4 · Límites (CWE-770)")
    big = json.dumps({"items": [{"product_id": p1["id"], "cantidad": 1}], "notas": "x" * 40000}).encode()
    st, _ = call("POST", "/api/v1/orders", tokens["mgomez"], raw=big, key=new_key())
    check("Cuerpo > 32 KB -> 413", st == 413, st)
    st, _ = call("GET", "/api/v1/orders?limit=100000", token=tokens["mgomez"])
    check("limit sin tope -> 422 (paginación obligatoria)", st == 422, st)
    many = {"items": [{"product_id": str(uuid.uuid4()), "cantidad": 1} for _ in range(51)]}
    st, _ = call("POST", "/api/v1/orders", tokens["mgomez"], body=many, key=new_key())
    check("51 líneas -> 422", st == 422, st)

    section("I5 / I6 · Errores genéricos y superficie expuesta (CWE-209 / CWE-538)")
    st, body = call("GET", "/api/v1/orders/no-es-uuid", token=tokens["mgomez"])
    check("Error de validación sin trazas ni valores reflejados", st == 422 and "input" not in json.dumps(body))
    for path in ("/docs", "/backup.sql", "/openapi.json"):
        st, _ = call("GET", path)
        check(f"{path} no expuesto -> 404", st == 404, st)

    section("E1 · Alta de usuarios: CLIENTE asignado en el servidor (CWE-915)")
    st, roles_page = call("GET", "/api/v1/roles?limit=50", token=tokens["jperez"])
    role_ids = {r["rol"]: r["id"] for r in (roles_page["data"] if isinstance(roles_page, dict) else roles_page)}
    def new_user(role_id=None):
        n = uuid.uuid4().int
        body = {"cedula": f"{n % 10**10:010d}", "nombres": "Prueba Alta", "apellidos": "Segura Test",
                "fechaNacimiento": "1999-01-01", "email": f"alta{uuid.uuid4().hex[:10]}@example.com",
                "telefono": f"09{(n // 7) % 10**8:08d}"}
        if role_id:
            body["roleId"] = role_id
        return body
    st, _ = call("POST", "/api/v1/users", tokens["jperez"], new_user(role_ids["ADMIN"]))
    check("Alta con roleId de ADMIN -> 400", st == 400, st)
    st, _ = call("POST", "/api/v1/users", tokens["jperez"], new_user(role_ids["OPERADOR"]))
    check("Alta con roleId de OPERADOR -> 400", st == 400, st)
    nuevo = new_user()
    st, created = call("POST", "/api/v1/users", tokens["jperez"], nuevo)
    roles_creado = [ur["role"]["rol"] for ur in (created or {}).get("userRoles", [])] if st == 201 else []
    check("Alta sin rol -> 201 con rol CLIENTE asignado por el servidor", st == 201 and roles_creado == ["CLIENTE"],
          (st, roles_creado))
    st, _ = call("POST", "/api/v1/users", tokens["mgomez"], new_user())
    check("CLIENTE intenta dar de alta usuarios -> 403", st == 403, st)

    section("T6 · Dos pedidos por la última unidad (CWE-362)")
    p3 = products[2]
    st, _ = call("PATCH", f"/api/v1/products/{p3['id']}", tokens["jperez"], {"stock": 1})
    codes = []
    def buy(tok):
        st, _ = call("POST", "/api/v1/orders", tok, key=new_key(),
                     body={"items": [{"product_id": p3["id"], "cantidad": 1}]})
        codes.append(st)
    threads = [threading.Thread(target=buy, args=(tokens[u],)) for u in ("mgomez", "cvega")]
    [t.start() for t in threads]
    [t.join() for t in threads]
    check("Solo uno confirmado (201) y el otro rechazado (409)", sorted(codes) == [201, 409], codes)
    check("Stock final 0 (nunca negativo)", stock_of(tokens["jperez"], p3["id"]) == 0)
    call("PATCH", f"/api/v1/products/{p3['id']}", tokens["jperez"], {"stock": 20})

    section("R4 · Un mismo request_id en gateway y los 3 servicios (CWE-223)")
    st, order_r4, hdrs = call("POST", "/api/v1/orders", tokens["mgomez"], key=new_key(), with_headers=True,
                              body={"items": [{"product_id": p2["id"], "cantidad": 1}]})
    rid = next((v for k, v in hdrs.items() if k.lower() == "x-request-id"), "")
    time.sleep(1)
    found = []
    for svc in ("gateway", "user-service", "product-service", "order-service"):
        logs = compose("logs", "--no-log-prefix", "--since", "2m", svc).stdout
        if rid and rid in logs:
            found.append(svc)
    check("El request_id aparece en los logs de gateway, usuarios, productos y órdenes",
          st == 201 and len(found) == 4, (rid, found))
    check("Los logs no contienen el JWT", tokens["mgomez"] not in compose("logs", "--no-log-prefix", "--since", "2m").stdout)

    section("D5 · Fallo de Product Service: fail-closed y reconciliación (CWE-754)")
    compose("stop", "product-service")
    key_down = new_key()
    st, _ = call("POST", "/api/v1/orders", tokens["mgomez"], key=key_down,
                 body={"items": [{"product_id": p2["id"], "cantidad": 1}]})
    check("Product Service caído -> 503 acotado y sin orden", st == 503, st)
    compose("start", "product-service")
    for _ in range(40):
        if call("GET", "/api/v1/products/?limit=1", token=tokens["mgomez"])[0] == 200:
            break
        time.sleep(2)
    st, _ = call("POST", "/api/v1/orders", tokens["mgomez"], key=key_down,
                 body={"items": [{"product_id": p2["id"], "cantidad": 1}]})
    check("Al volver, la misma clave crea la orden (201): el fallo no dejó nada a medias", st == 201, st)

    # Simula una caída de Order Service entre la reserva y la confirmación
    st, o1 = call("POST", "/api/v1/orders", tokens["mgomez"], key=new_key(),
                  body={"items": [{"product_id": p2["id"], "cantidad": 1}]})
    st, o2 = call("POST", "/api/v1/orders", tokens["mgomez"], key=new_key(),
                  body={"items": [{"product_id": p2["id"], "cantidad": 1}]})
    owner_sql("orders-db", f"UPDATE orders SET estado = 'PENDIENTE' WHERE id IN ('{o1['id']}', '{o2['id']}')")
    owner_sql("products-db", f"UPDATE stock_reservations SET estado = 'RESERVADA' WHERE id = '{o1['id']}'")
    owner_sql("products-db", f"UPDATE stock_reservations SET estado = 'LIBERADA' WHERE id = '{o2['id']}'")
    e1 = e2 = None
    for _ in range(30):
        e1 = call("GET", f"/api/v1/orders/{o1['id']}", token=tokens["mgomez"])[1]["estado"]
        e2 = call("GET", f"/api/v1/orders/{o2['id']}", token=tokens["mgomez"])[1]["estado"]
        if e1 != "PENDIENTE" and e2 != "PENDIENTE":
            break
        time.sleep(2)
    check("Reconciliador: reserva aún vigente -> orden CONFIRMADA", e1 == "CONFIRMADA", e1)
    check("Reconciliador: reserva liberada -> orden FALLIDA (nunca se confirma sin stock)", e2 == "FALLIDA", e2)

    section("S2 · Sesión revocada (CWE-294)")
    st, _ = call("POST", "/api/v1/auth/logout", token=tokens["lcastro"])
    st2, _ = call("GET", "/api/v1/orders/me", token=tokens["lcastro"])
    check("Token usado después de logout -> 401", st == 204 and st2 == 401, (st, st2))

    db_checks()
    account_lock_checks(tokens)

    total, ok = len(results), sum(1 for r in results if r[0])
    print(f"\nResultado: {ok}/{total} pruebas OK")
    sys.exit(0 if ok == total else 1)


def owner_sql(service, sql):
    return compose("exec", "-T", service, "sh", "-c", f'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "{sql}"')


def account_lock_checks(tokens):
    section("S1 · Límite de intentos fallidos POR CUENTA (CWE-307)")
    st, created = call("POST", "/api/v1/users", tokens["jperez"], {
        "cedula": f"{uuid.uuid4().int % 10**10:010d}", "nombres": "Victima Bloqueo", "apellidos": "Cuenta Prueba",
        "fechaNacimiento": "1998-02-02", "email": f"bloq{uuid.uuid4().hex[:10]}@example.com",
        "telefono": f"09{uuid.uuid4().int % 10**8:08d}"})
    if st != 201:
        check("Crear cuenta para la prueba de bloqueo", False, st)
        return
    email, cedula = created["email"], created["cedula"]  # contraseña inicial = cédula (diseño del docente)
    locked = False
    for _ in range(12):
        st, body = call("POST", "/api/v1/auth/login", body={"identifier": email, "password": "Incorrecta123!"})
        msg = json.dumps(body, ensure_ascii=False)
        if st == 429 and "bloqueada" in msg:
            locked = True
            break
        if st == 429:  # límite por IP (gateway o servicio): esperar la ventana
            time.sleep(61)
    check("Tras 5 fallos la cuenta queda bloqueada temporalmente (429)", locked)
    time.sleep(61)  # se libera el límite por IP
    st, body = call("POST", "/api/v1/auth/login", body={"identifier": email, "password": cedula})
    check("Con la contraseña CORRECTA sigue bloqueada (el bloqueo es por cuenta, no por IP)",
          st == 429 and "bloqueada" in json.dumps(body, ensure_ascii=False), (st, body))
    st, _ = login("amendoza")
    check("Otra cuenta desde la misma IP inicia sesión normalmente", st == 200, st)


def internal_checks():
    """Llama a las rutas internas desde DENTRO de la red de servicios."""
    env = read_env()
    script = r"""
import sys, ssl, urllib.request, urllib.error, json
CTX = ssl.create_default_context(cafile="/etc/secureshop/ca/ca.crt")
def post(url, token):
    req = urllib.request.Request(url, data=json.dumps({"reserva_id": "11111111-1111-4111-8111-111111111111",
        "items": [{"product_id": "22222222-2222-4222-8222-222222222222", "cantidad": 1}]}).encode(),
        method="POST", headers={"Content-Type": "application/json", **({"X-Service-Credential": token} if token else {})})
    try:
        return urllib.request.urlopen(req, timeout=5, context=CTX).status
    except urllib.error.HTTPError as e:
        return e.code
def get(url, token):
    req = urllib.request.Request(url, headers=({"X-Service-Credential": token} if token else {}))
    try:
        return urllib.request.urlopen(req, timeout=5, context=CTX).status
    except urllib.error.HTTPError as e:
        return e.code
def plain_http(url):
    try:
        urllib.request.urlopen(url, timeout=5)
        return "ACEPTADO"
    except Exception:
        return "RECHAZADO"
r = "https://product-service:8000/internal/v1/stock/reservations"
u = "https://user-service:3001/api/v1/internal/users/33333333-3333-4333-8333-333333333333/validacion"
print(post(r, None), post(r, sys.argv[1]), post(r, sys.argv[2]), get(u, None), get(u, sys.argv[2]), get(u, sys.argv[1]),
      plain_http("http://product-service:8000/health"), plain_http("http://user-service:3001/api/v1/health"))
"""
    r = compose("exec", "-T", "order-service", "python", "-c", script,
                env["ORDER_TO_USERS_TOKEN"], env["ORDER_TO_PRODUCTS_TOKEN"])
    codes = r.stdout.split()
    if len(codes) != 8:
        check("Rutas internas (ejecución)", False, r.stderr.strip()[-300:])
        return
    check("Stock interno sin credencial -> 401", codes[0] == "401", codes)
    check("Stock interno con la credencial de USUARIOS -> 401 (una credencial por destino)", codes[1] == "401", codes)
    check("Stock interno con credencial correcta (producto inexistente) -> 422", codes[2] == "422", codes)
    check("Validación de usuario sin credencial -> 401", codes[3] == "401", codes)
    check("Validación de usuario con la credencial de PRODUCTOS -> 401", codes[4] == "401", codes)
    check("Validación de usuario con credencial correcta (inexistente) -> 404", codes[5] == "404", codes)
    check("T4: Product Service no acepta HTTP en claro", codes[6] == "RECHAZADO", codes)
    check("T4: User Service no acepta HTTP en claro", codes[7] == "RECHAZADO", codes)
    r = compose("exec", "-T", "-e", "PRODUCT_SERVICE_URL=http://product-service:8000", "order-service",
                "python", "-c", "from app.config import Settings; Settings()")
    check("T4: Order Service se niega a arrancar con una URL interna http://",
          r.returncode != 0 and "https://" in r.stderr, r.stderr.strip()[-200:])


def db_checks():
    section("T5 / E4 · Mínimo privilegio y aislamiento de BD (CWE-732 / CWE-250)")
    env = read_env()

    def run(service, user, pwd, db, sql):
        return compose("exec", "-T", "-e", f"PGPASSWORD={pwd}", service,
                       "psql", "-h", "127.0.0.1", "-U", user, "-d", db, "-tAc", sql)

    denied = lambda r: r.returncode != 0 and "permission denied" in r.stderr  # noqa: E731

    o = (env["ORDERS_APP_USER"], env["ORDERS_APP_PASSWORD"], env["ORDERS_DB_NAME"])
    r = run("orders-db", *o, "INSERT INTO orders (id, user_id, idempotency_key, requested_items, total) "
                             "VALUES (gen_random_uuid(), gen_random_uuid(), 'x', '[]', 0)")
    check("orders_app NO inserta órdenes sin sp_crear_orden", denied(r), r.stderr.strip())
    r = run("orders-db", *o, "UPDATE orders SET total = 0")
    check("orders_app NO puede cambiar el total", denied(r), r.stderr.strip())
    r = run("orders-db", *o, "DELETE FROM orders")
    check("orders_app NO puede borrar órdenes", denied(r), r.stderr.strip())
    r = run("orders-db", *o, "UPDATE order_audit SET resultado = 'OK'")
    check("orders_app NO puede alterar la auditoría", denied(r), r.stderr.strip())
    r = run("orders-db", *o, "CREATE TABLE x (id int)")
    check("orders_app NO puede crear tablas (DDL)", denied(r), r.stderr.strip())

    u = (env["USERS_APP_USER"], env["USERS_APP_PASSWORD"], env["USERS_DB_NAME"])
    r = run("users-db", *u, "CREATE TABLE x (id int)")
    check("users_app (User Service) NO tiene DDL", denied(r), r.stderr.strip())
    r = run("users-db", *u, "SELECT rolsuper OR rolcreatedb OR rolcreaterole FROM pg_roles WHERE rolname = current_user")
    check("users_app sin superusuario / createdb / createrole", r.stdout.strip() == "f", r.stdout)

    p = (env["PRODUCTS_APP_USER"], env["PRODUCTS_APP_PASSWORD"], env["PRODUCTS_DB_NAME"])
    r = run("products-db", *p, "CREATE TABLE x (id int)")
    check("products_app (Product Service) NO tiene DDL", denied(r), r.stderr.strip())
    r = run("products-db", *p, "DELETE FROM product_audit")
    check("products_app NO puede borrar la auditoría del catálogo", denied(r), r.stderr.strip())

    r = compose("exec", "-T", "-e", f"PGPASSWORD={env['ORDERS_APP_PASSWORD']}", "-e", "PGSSLMODE=disable",
                "orders-db", "psql", "-h", "127.0.0.1", "-U", env["ORDERS_APP_USER"], "-d", env["ORDERS_DB_NAME"],
                "-tAc", "SELECT 1")
    check("I4: PostgreSQL rechaza conexiones sin TLS", r.returncode != 0 and "no encryption" in r.stderr,
          r.stderr.strip()[-200:])
    r = compose("exec", "-T", "-e", f"PGPASSWORD={env['ORDERS_APP_PASSWORD']}", "orders-db", "psql",
                "-h", "127.0.0.1", "-U", env["ORDERS_APP_USER"], "-d", env["ORDERS_DB_NAME"], "-tAc",
                "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
    check("I4: la conexión de la cuenta de ejecución va cifrada", r.stdout.strip() == "t", r.stdout + r.stderr)

    probe = ("import socket,sys\n"
             "for h in ('users-db','products-db'):\n"
             "    try:\n"
             "        socket.create_connection((h,5432),timeout=2); print(h,'ABIERTO')\n"
             "    except OSError: print(h,'BLOQUEADO')\n")
    r = compose("exec", "-T", "order-service", "python", "-c", probe)
    check("Order Service NO alcanza user_db ni product_db por red",
          r.stdout.count("BLOQUEADO") == 2, r.stdout.strip() or r.stderr.strip())


if __name__ == "__main__":
    main()
