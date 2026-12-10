"""
Flujo de órdenes según la planificación del grupo (sección 8):

 1) autenticar al usuario y comprobar su rol ............ dependencies.py
 2) validar existencia/estado en users_db vía User Service (sp_validar_usuario)
 3) validar UUID y cantidad de cada línea ................ schemas.py
 4) Product Service valida y RESERVA todos los productos en product_db
    (sp_reservar_stock) y devuelve los precios autorizados
 5) Order calcula/persiste cabecera + detalle con sp_crear_orden
 6) confirma la reserva y marca la orden CONFIRMADA
 7) responde 201

Compensación: si falla el paso 5, se LIBERA la reserva (se devuelve el
stock). Si el resultado del paso 6 es incierto, la orden queda PENDIENTE
y se informa con 202. Nunca se confirma una orden sin stock confirmado.
"""

import logging
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal
from uuid import UUID, uuid4

import httpx
from fastapi import HTTPException, status
from psycopg import errors as pg_errors
from psycopg_pool import AsyncConnectionPool

from app import clients
from app.repositories import orders as repo
from app.schemas import OrderCreate
from app.security.auth_client import CurrentUser
from app.security.roles import GLOBAL_READ_ROLES

log = logging.getLogger("order-service.audit")
CENT = Decimal("0.01")


@dataclass(frozen=True)
class RequestContext:
    request_id: str | None
    ip: str | None


@dataclass(frozen=True)
class Deps:
    pool: AsyncConnectionPool
    users: httpx.AsyncClient
    products: httpx.AsyncClient


@dataclass(frozen=True)
class CreateResult:
    order: dict
    created: bool


def _not_found() -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, "Orden no encontrada")


def _audit_values(actor: CurrentUser, ctx: RequestContext, **values) -> dict:
    base = {
        "order_id": None,
        "actor_id": actor.user_id,
        "actor_roles": ",".join(sorted(actor.roles)),   # todos los roles del actor
        "estado_anterior": None,
        "estado_nuevo": None,
        "detalle": None,
        "request_id": ctx.request_id,
        "ip": ctx.ip,
    }
    base.update(values)
    log.info(
        "audit accion=%s resultado=%s order_id=%s actor=%s request_id=%s",
        base["accion"], base["resultado"], base["order_id"], base["actor_id"], base["request_id"],
    )
    return base


async def _audit(deps: Deps, actor: CurrentUser, ctx: RequestContext, **values) -> None:
    """Auditoría en transacción propia: queda aunque luego se responda error."""
    async with deps.pool.connection() as conn:
        await repo.insert_audit(conn, **_audit_values(actor, ctx, **values))


async def _load(deps: Deps, order_id: UUID) -> dict | None:
    async with deps.pool.connection() as conn:
        order = await repo.get_order(conn, order_id)
        if order is not None:
            await repo.attach_items(conn, [order])
    return order


# ======================================================================
# CREAR ORDEN
# ======================================================================
async def create_order(deps: Deps, actor: CurrentUser, payload: OrderCreate,
                       key: str, ctx: RequestContext) -> CreateResult:
    requested = payload.canonical()

    # Idempotencia: misma clave + mismo contenido -> misma orden;
    # misma clave + otro contenido -> 409.
    async with deps.pool.connection() as conn:
        existing = await repo.find_by_key(conn, actor.user_id, key)
    if existing is not None:
        if existing["requested_items"] != requested:
            raise HTTPException(status.HTTP_409_CONFLICT, "La clave de idempotencia pertenece a otra solicitud")
        return CreateResult(await _load(deps, existing["id"]), created=False)

    order_id = uuid4()

    # Paso 4: reserva atómica en Product Service (valida cada producto).
    try:
        reservation = await clients.reserve_stock(deps.products, order_id, requested, ctx.request_id)
    except HTTPException as error:
        if error.status_code in (409, 422):
            await _audit(deps, actor, ctx, accion="CREAR", resultado="RECHAZADO",
                         detalle=f"reserva rechazada ({error.status_code})")
        raise

    lineas = [
        {
            "product_id": str(l.product_id), "sku": l.sku, "nombre": l.nombre,
            "precio_unitario": str(l.precio_unitario.quantize(CENT, ROUND_HALF_UP)),
            "cantidad": l.cantidad,
        }
        for l in reservation.items
    ]
    expected_total = sum(
        (Decimal(l["precio_unitario"]) * l["cantidad"] for l in lineas), Decimal("0")
    ).quantize(CENT, ROUND_HALF_UP)

    # Paso 5: cabecera + detalle + total con sp_crear_orden (y auditoría)
    try:
        async with deps.pool.connection() as conn:
            async with conn.transaction():
                total = await repo.create_order(
                    conn, order_id=order_id, user_id=actor.user_id, key=key,
                    requested=requested, lineas=lineas, notas=payload.notas,
                    request_id=ctx.request_id,
                )
                if Decimal(total).quantize(CENT) != expected_total:
                    # Doble comprobación con Decimal: aborta la transacción
                    raise RuntimeError("total inconsistente")
                await repo.insert_audit(conn, **_audit_values(
                    actor, ctx, order_id=order_id, accion="CREAR",
                    estado_nuevo="PENDIENTE", resultado="OK",
                    detalle=f"items={len(lineas)} total={total}",
                ))
    except Exception as error:
        await _compensate(deps, order_id, ctx)
        if getattr(error, "sqlstate", None) == "SS409" or isinstance(error, pg_errors.UniqueViolation):
            # Otra solicitud con la misma clave ganó la carrera
            async with deps.pool.connection() as conn:
                winner = await repo.find_by_key(conn, actor.user_id, key)
            if winner and winner["requested_items"] == requested:
                return CreateResult(await _load(deps, winner["id"]), created=False)
            raise HTTPException(status.HTTP_409_CONFLICT, "La clave de idempotencia pertenece a otra solicitud") from None
        log.error("persistencia de orden fallida order_id=%s error=%s", order_id, type(error).__name__)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "No se pudo registrar la orden") from None

    # Paso 6: confirmar la reserva y cerrar la orden
    try:
        final = await clients.finish_reservation(deps.products, order_id, "confirmar", ctx.request_id)
        nuevo = "CONFIRMADA" if final == "CONFIRMADA" else "FALLIDA"
    except clients.DependencyUnavailable:
        nuevo = None  # resultado incierto: queda PENDIENTE (riesgo residual documentado)

    if nuevo is not None:
        async with deps.pool.connection() as conn:
            async with conn.transaction():
                await repo.set_status(conn, order_id, nuevo)
                await repo.insert_audit(conn, **_audit_values(
                    actor, ctx, order_id=order_id, accion="CONFIRMAR",
                    estado_anterior="PENDIENTE", estado_nuevo=nuevo,
                    resultado="OK" if nuevo == "CONFIRMADA" else "FALLIDO",
                ))
    return CreateResult(await _load(deps, order_id), created=True)


async def _compensate(deps: Deps, order_id: UUID, ctx: RequestContext) -> None:
    """Libera la reserva para devolver el stock. Idempotente."""
    try:
        await clients.finish_reservation(deps.products, order_id, "liberar", ctx.request_id)
    except Exception:
        log.error("no se pudo liberar la reserva order_id=%s (requiere conciliación)", order_id)


# ======================================================================
# CONSULTAS
# ======================================================================
async def list_orders(deps: Deps, actor: CurrentUser, *, requested_user: UUID | None,
                      estado: str | None, limit: int, offset: int, ctx: RequestContext) -> list[dict]:
    if actor.has_any(*GLOBAL_READ_ROLES):
        owner = requested_user                      # ADMIN / OPERADOR: global
    else:
        if requested_user is not None and requested_user != actor.user_id:
            await _audit(deps, actor, ctx, accion="LISTAR", resultado="DENEGADO",
                         detalle="filtro por otro usuario")
            raise HTTPException(status.HTTP_403_FORBIDDEN, "El usuario solicitado queda fuera de su alcance")
        owner = actor.user_id                       # CLIENTE: solo propias
    async with deps.pool.connection() as conn:
        orders = await repo.list_orders(conn, user_id=owner, estado=estado, limit=limit, offset=offset)
        return await repo.attach_items(conn, orders)


async def get_order(deps: Deps, actor: CurrentUser, order_id: UUID, ctx: RequestContext) -> dict:
    order = await _load(deps, order_id)
    if order is None:
        raise _not_found()
    # Control a nivel de objeto (anti IDOR, CWE-639). A un tercero se le
    # responde 404 para no confirmar que la orden existe.
    if order["user_id"] != actor.user_id and not actor.has_any(*GLOBAL_READ_ROLES):
        await _audit(deps, actor, ctx, order_id=order_id, accion="CONSULTAR",
                     resultado="DENEGADO", detalle="orden de otro usuario")
        raise _not_found()
    return order
