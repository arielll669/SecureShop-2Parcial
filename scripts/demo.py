"""
Demostración guiada de SecureShop para la clase (paso a paso, con pausas).

    docker compose --profile pruebas run --rm pruebas python3 scripts/demo.py
    (o, si la máquina tiene Python:  python scripts/demo.py)

Cada paso muestra la petición, la respuesta y QUÉ CONTROL se está viendo.
Use --sin-pausa para ejecutarla de corrido. No imprime tokens ni secretos.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pruebas_e2e import call, compose, login, new_key, owner_sql, reponer_stock, stock_of  # noqa: E402

PAUSA = "--sin-pausa" not in sys.argv
paso_n = 0


def paso(titulo, control):
    global paso_n
    paso_n += 1
    if PAUSA and paso_n > 1:
        input("\n   [Enter] para continuar...")
    print(f"\n{'=' * 72}\n PASO {paso_n}. {titulo}\n Control: {control}\n{'=' * 72}")


def muestra(metodo, ruta, status, detalle=""):
    print(f"   {metodo:6s} {ruta}\n   -> HTTP {status}  {detalle}")


def falla(st, body, que):
    """Muestra un error comprensible en lugar de cortar la demo con una traza."""
    print(f"\n   No se pudo {que}: HTTP {st} {json.dumps(body, ensure_ascii=False)[:150]}")
    print("   Revise `docker compose ps -a`. Para reiniciar todo: docker compose down -v ; docker compose up --build -d")
    sys.exit(1)


def main():
    # Preparación: el ADMIN repone el stock de demostración (cada demo compra unidades)
    st, adm = login("jperez")
    if st != 200:
        falla(st, adm, "iniciar sesión como ADMIN")
    tok_admin = adm["accessToken"]
    if reponer_stock(tok_admin):
        print("(Preparación: el ADMIN repuso el stock de los productos de demostración)")

    paso("Inicio de sesión de un CLIENTE", "S1/S2 · solo cuentas válidas, JWT de 15 min, Argon2id")
    st, data = login("mgomez")
    if st != 200:
        falla(st, data, "iniciar sesión como mgomez")
    tok = {"mgomez": data["accessToken"]}
    muestra("POST", "/api/v1/auth/login  (mgomez)", st, f"roles={data['user']['roles']}")
    st, _ = login("mgomez", "ClaveIncorrecta123!")
    muestra("POST", "/api/v1/auth/login  (contraseña incorrecta)", st, "credenciales inválidas")

    paso("El CLIENTE mira el catálogo (Product Service)", "RBAC: CLIENTE solo lectura")
    st, productos = call("GET", "/api/v1/products/?limit=5", token=tok["mgomez"])
    muestra("GET", "/api/v1/products/", st)
    if st != 200 or len(productos) < 2:
        falla(st, productos, "consultar el catálogo")
    for p in productos[:3]:
        print(f"      - {p['nombre']:28s} ${p['precio_venta']:>9}   stock={p['stock']}")
    # Los dos productos activos con más stock
    disponibles = sorted((p for p in productos if p["estado"]), key=lambda p: p["stock"], reverse=True)
    p1, p2 = disponibles[0], disponibles[1]

    paso("Crear una orden de 2 productos", "Flujo: usuario validado en user_db, productos en product_db, sp_crear_orden")
    s1 = stock_of(tok["mgomez"], p1["id"])
    st, orden = call("POST", "/api/v1/orders", tok["mgomez"], key=new_key(), body={
        "items": [{"product_id": p1["id"], "cantidad": 2}, {"product_id": p2["id"], "cantidad": 1}]})
    if st not in (200, 201):
        falla(st, orden, "crear la orden")
    muestra("POST", "/api/v1/orders  (solo product_id y cantidad)", st,
            f"estado={orden['estado']} total=${orden['total']}")
    for it in orden["items"]:
        print(f"      - {it['nombre_producto']:28s} {it['cantidad']} x ${it['precio_unitario']} = ${it['subtotal']}")
    print(f"   Stock de '{p1['nombre']}': {s1} -> {stock_of(tok['mgomez'], p1['id'])} (descontado en product_db)")

    paso("ATAQUE: el cliente intenta fijar el precio", "T2 · CWE-602: el precio lo pone el servidor")
    st, _ = call("POST", "/api/v1/orders", tok["mgomez"], key=new_key(),
                 body={"items": [{"product_id": p1["id"], "cantidad": 1, "precio_unitario": 0.01}]})
    muestra("POST", "/api/v1/orders  {precio_unitario: 0.01}", st, "campo no permitido -> rechazado")

    paso("ATAQUE: un producto inexistente dentro del pedido", "Validación de CADA producto, todo o nada (sp_reservar_stock)")
    antes = stock_of(tok["mgomez"], p1["id"])
    st, body = call("POST", "/api/v1/orders", tok["mgomez"], key=new_key(), body={"items": [
        {"product_id": p1["id"], "cantidad": 1},
        {"product_id": "00000000-0000-4000-8000-000000000000", "cantidad": 1}]})
    muestra("POST", "/api/v1/orders  (1 válido + 1 inexistente)", st, json.dumps(body, ensure_ascii=False)[:90])
    print(f"   Stock del producto válido: {antes} -> {stock_of(tok['mgomez'], p1['id'])} (no se tocó)")

    paso("ATAQUE: inyección SQL", "T1 · CWE-89: consultas parametrizadas y tipos estrictos")
    st, _ = call("POST", "/api/v1/orders", tok["mgomez"], key=new_key(),
                 body={"items": [{"product_id": "1' OR '1'='1", "cantidad": 1}]})
    muestra("POST", "/api/v1/orders  product_id=\"1' OR '1'='1\"", st, "rechazado antes de llegar a la BD")

    paso("Otro CLIENTE intenta ver esa orden", "I2 · CWE-639: cada cliente solo ve lo suyo")
    st, data = login("lcastro")
    st, _ = call("GET", f"/api/v1/orders/{orden['id']}", token=data["accessToken"])
    muestra("GET", f"/api/v1/orders/{orden['id'][:8]}...  (lcastro)", st, "no existe para él")

    paso("Un OPERADOR consulta todas las órdenes", "Matriz de roles: ADMIN/OPERADOR ven todas")
    st, data = login("cvega")
    tok_cvega, id_cvega = data["accessToken"], data["user"]["id"]
    print(f"   cvega tiene DOS roles: {data['user']['roles']}")
    st, lista = call("GET", "/api/v1/orders?limit=5", token=tok_cvega)
    usuarios = len({o["user_id"] for o in lista})
    muestra("GET", "/api/v1/orders  (cvega, como OPERADOR)", st, f"{len(lista)} órdenes de {usuarios} usuario(s)")

    paso("Usuario con DOS roles: el ADMIN le retira OPERADOR", "E7 · roles leídos de la BD en cada petición")
    st, roles = call("GET", "/api/v1/roles?limit=50", token=tok_admin)
    lista_roles = roles["data"] if isinstance(roles, dict) else roles
    operador = next(r["id"] for r in lista_roles if r["rol"] == "OPERADOR")
    call("DELETE", f"/api/v1/user-roles/{id_cvega}/{operador}", token=tok_admin)
    st, _ = call("GET", f"/api/v1/orders?user_id={orden['user_id']}", token=tok_cvega)
    muestra("GET", "/api/v1/orders?user_id=<otro>  (MISMO token, sin OPERADOR)", st, "acceso global retirado al instante")
    call("POST", "/api/v1/user-roles", tok_admin, {"userId": id_cvega, "roleId": operador})
    print("   (el ADMIN le devuelve el rol OPERADOR)")

    paso("Rutas internas entre servicios desde fuera", "S4/E3 · solo con credencial técnica y nunca por el gateway")
    st, _ = call("POST", "/internal/v1/stock/reservations", tok_admin, {"items": []})
    muestra("POST", "/internal/v1/stock/reservations  (desde Internet)", st, "no expuesta")

    paso("Auditoría en order_db", "R1/R3 · actor, roles, resultado y request_id; la app no puede borrarla")
    r = owner_sql("orders-db", "SELECT to_char(fecha,'HH24:MI:SS') || '  ' || accion || '  ' || resultado || "
                               "'  roles=' || actor_roles FROM order_audit ORDER BY id DESC LIMIT 6")
    print("   " + r.stdout.strip().replace("\n", "\n   "))

    paso("Mínimo privilegio en la BD", "T5/E4 · la cuenta de la app no puede cambiar importes")
    pwd = compose("exec", "-T", "order-service", "cat", "/run/secureshop/secrets/ORDERS_DB_PASSWORD").stdout.strip()
    r = compose("exec", "-T", "-e", f"PGPASSWORD={pwd}", "orders-db", "psql", "-h", "127.0.0.1",
                "-U", "orders_app", "-d", "order_db", "-c", "UPDATE orders SET total = 0")
    print("   orders_app> UPDATE orders SET total = 0\n   " + (r.stderr.strip() or r.stdout.strip()))

    paso("Secretos y cifrado", "Sin secretos en el repositorio; PostgreSQL solo con TLS (I4)")
    r = compose("exec", "-T", "order-service", "ls", "/run/secureshop/secrets")
    print("   Secretos que recibe order-service (solo los suyos, generados al iniciar):")
    print("      " + "  ".join(r.stdout.split()))
    r = compose("exec", "-T", "-e", f"PGPASSWORD={pwd}", "-e", "PGSSLMODE=disable", "orders-db", "psql",
                "-h", "127.0.0.1", "-U", "orders_app", "-d", "order_db", "-c", "SELECT 1")
    print("   Conexión a PostgreSQL SIN TLS:\n   " + r.stderr.strip().splitlines()[-1])

    print("\n" + "=" * 72)
    print(" Fin de la demostración. Pruebas completas: docker compose --profile pruebas run --rm pruebas")
    print("=" * 72)


if __name__ == "__main__":
    main()
