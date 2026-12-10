"""
Acceso a order_db con la cuenta de ejecución `orders_app`.

- El alta de cabecera + detalle + total se hace SOLO con el procedimiento
  almacenado sp_crear_orden, invocado con CALL y parámetros enlazados.
- Todas las demás sentencias también son parametrizadas (%(nombre)s);
  ningún dato del usuario se concatena en el SQL (CWE-89). Los filtros
  opcionales se resuelven con parámetros, no armando SQL dinámico.
"""

from uuid import UUID

from psycopg import AsyncConnection
from psycopg.types.json import Jsonb

ORDER_COLUMNS = (
    "id, user_id, estado, total, notas, requested_items, "
    "fecha_creacion, fecha_actualizacion"
)

SQL_CREATE_ORDER = """
    CALL public.sp_crear_orden(
        %(id)s, %(user_id)s, %(key)s, %(requested)s, %(lineas)s, %(notas)s, %(request_id)s, NULL
    )
"""

SQL_FIND_BY_KEY = f"""
    SELECT {ORDER_COLUMNS} FROM orders
     WHERE user_id = %(user_id)s AND idempotency_key = %(key)s
"""

SQL_GET_ORDER = f"SELECT {ORDER_COLUMNS} FROM orders WHERE id = %(id)s"

SQL_ITEMS_FOR_ORDERS = """
    SELECT order_id, product_id, sku, nombre_producto, precio_unitario, cantidad, subtotal
      FROM order_items
     WHERE order_id = ANY(%(ids)s)
     ORDER BY nombre_producto
"""

SQL_LIST_ORDERS = f"""
    SELECT {ORDER_COLUMNS}
      FROM orders
     WHERE (%(user_id)s::uuid IS NULL OR user_id = %(user_id)s::uuid)
       AND (%(estado)s::text IS NULL OR estado = %(estado)s::text)
     ORDER BY fecha_creacion DESC, id DESC
     LIMIT %(limit)s OFFSET %(offset)s
"""

SQL_SET_STATUS = f"""
    UPDATE orders
       SET estado = %(nuevo)s, fecha_actualizacion = now()
     WHERE id = %(id)s AND estado = 'PENDIENTE'
    RETURNING {ORDER_COLUMNS}
"""

SQL_INSERT_AUDIT = """
    INSERT INTO order_audit
        (order_id, actor_id, actor_roles, accion, estado_anterior,
         estado_nuevo, resultado, detalle, request_id, ip)
    VALUES
        (%(order_id)s, %(actor_id)s, %(actor_roles)s, %(accion)s, %(estado_anterior)s,
         %(estado_nuevo)s, %(resultado)s, %(detalle)s, %(request_id)s, %(ip)s)
"""


async def create_order(conn: AsyncConnection, *, order_id: UUID, user_id: UUID, key: str,
                       requested: list[dict], lineas: list[dict], notas: str | None,
                       request_id: str | None):
    cur = await conn.execute(SQL_CREATE_ORDER, {
        "id": order_id, "user_id": user_id, "key": key,
        "requested": Jsonb(requested), "lineas": Jsonb(lineas),
        "notas": notas, "request_id": request_id,
    })
    row = await cur.fetchone()
    return row["total_orden"]


async def find_by_key(conn: AsyncConnection, user_id: UUID, key: str) -> dict | None:
    cur = await conn.execute(SQL_FIND_BY_KEY, {"user_id": user_id, "key": key})
    return await cur.fetchone()


async def get_order(conn: AsyncConnection, order_id: UUID) -> dict | None:
    cur = await conn.execute(SQL_GET_ORDER, {"id": order_id})
    return await cur.fetchone()


async def attach_items(conn: AsyncConnection, orders: list[dict]) -> list[dict]:
    if not orders:
        return orders
    cur = await conn.execute(SQL_ITEMS_FOR_ORDERS, {"ids": [o["id"] for o in orders]})
    by_order: dict[UUID, list[dict]] = {}
    for row in await cur.fetchall():
        by_order.setdefault(row.pop("order_id"), []).append(row)
    for order in orders:
        order["items"] = by_order.get(order["id"], [])
    return orders


async def list_orders(conn: AsyncConnection, *, user_id: UUID | None, estado: str | None,
                      limit: int, offset: int) -> list[dict]:
    cur = await conn.execute(
        SQL_LIST_ORDERS,
        {"user_id": user_id, "estado": estado, "limit": limit, "offset": offset},
    )
    return await cur.fetchall()


async def set_status(conn: AsyncConnection, order_id: UUID, nuevo: str) -> dict | None:
    cur = await conn.execute(SQL_SET_STATUS, {"id": order_id, "nuevo": nuevo})
    return await cur.fetchone()


async def insert_audit(conn: AsyncConnection, **values) -> None:
    await conn.execute(SQL_INSERT_AUDIT, values)
