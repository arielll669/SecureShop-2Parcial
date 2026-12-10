"""
Reconciliador de órdenes PENDIENTES (STRIDE D5, CWE-754).

Una orden queda PENDIENTE si Order Service no pudo confirmar la reserva
(caída de Product Service, timeout o reinicio entre pasos). Cada
RECONCILE_INTERVAL_SECONDS se revisan las pendientes con cierta
antigüedad y se reintenta la CONFIRMACIÓN, que es idempotente y usa el
mismo identificador (id de la orden = id de la reserva):

  * reserva CONFIRMADA          -> orden CONFIRMADA
  * reserva LIBERADA/inexistente -> orden FALLIDA (nunca se confirma sin stock)
  * Product Service no responde  -> se reintenta en la siguiente vuelta

Cada cierre queda en la auditoría con el actor SISTEMA.
"""

import asyncio
import logging
from uuid import UUID

import httpx
from psycopg_pool import AsyncConnectionPool

from app import clients
from app.config import settings
from app.repositories import orders as repo

log = logging.getLogger("order-service.reconciler")
SYSTEM_ACTOR = UUID("00000000-0000-0000-0000-000000000000")

SQL_PENDING = """
    SELECT id FROM orders
     WHERE estado = 'PENDIENTE'
       AND fecha_creacion < now() - make_interval(secs => %(age)s)
     ORDER BY fecha_creacion
     LIMIT 20
"""


async def reconcile_once(pool: AsyncConnectionPool, products: httpx.AsyncClient) -> int:
    async with pool.connection() as conn:
        cur = await conn.execute(SQL_PENDING, {"age": settings.RECONCILE_MIN_AGE_SECONDS})
        pending = [row["id"] for row in await cur.fetchall()]

    closed = 0
    for order_id in pending:
        try:
            final = await clients.finish_reservation(products, order_id, "confirmar", None)
        except clients.DependencyUnavailable:
            continue  # se reintentará
        nuevo = "CONFIRMADA" if final == "CONFIRMADA" else "FALLIDA"
        async with pool.connection() as conn:
            async with conn.transaction():
                if await repo.set_status(conn, order_id, nuevo) is not None:
                    await repo.insert_audit(
                        conn, order_id=order_id, actor_id=SYSTEM_ACTOR, actor_roles="SISTEMA",
                        accion="RECONCILIAR", estado_anterior="PENDIENTE", estado_nuevo=nuevo,
                        resultado="OK" if nuevo == "CONFIRMADA" else "FALLIDO",
                        detalle=f"reserva {final}", request_id=None, ip=None,
                    )
                    closed += 1
                    log.info("orden reconciliada order_id=%s estado=%s", order_id, nuevo)
    return closed


async def run_reconciler(pool: AsyncConnectionPool, products: httpx.AsyncClient,
                         stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await reconcile_once(pool, products)
        except Exception as error:  # nunca tumba el servicio
            log.error("reconciliador: %s", type(error).__name__)
        try:
            await asyncio.wait_for(stop.wait(), timeout=settings.RECONCILE_INTERVAL_SECONDS)
        except TimeoutError:
            pass
