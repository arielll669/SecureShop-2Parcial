from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request, Response, status

from app.schemas import IDEMPOTENCY_KEY_PATTERN, OrderCreate, OrderOut, OrderStatus
from app.security.auth_client import CurrentUser
from app.security.dependencies import require_roles
from app.security.roles import ORDER_ROLES
from app.services import orders as service

router = APIRouter(prefix="/orders", tags=["Orders"])


def _deps(request: Request) -> service.Deps:
    s = request.app.state
    return service.Deps(pool=s.pool, users=s.users_client, products=s.products_client)


def _ctx(request: Request) -> service.RequestContext:
    ip = request.headers.get("x-forwarded-for") or (request.client.host if request.client else None)
    return service.RequestContext(
        request_id=getattr(request.state, "request_id", None),
        ip=(ip or "")[:64] or None,
    )


# Paginación obligatoria con tope (STRIDE D2, CWE-770)
def _page(page: int = Query(1, ge=1, le=10_000), limit: int = Query(20, ge=1, le=100)) -> tuple[int, int]:
    return limit, (page - 1) * limit


@router.post("", response_model=OrderOut, status_code=status.HTTP_201_CREATED)
async def create_order(
    payload: OrderCreate,
    request: Request,
    response: Response,
    idempotency_key: str = Header(alias="Idempotency-Key", pattern=IDEMPOTENCY_KEY_PATTERN),
    user: CurrentUser = Depends(require_roles(*ORDER_ROLES)),
):
    """
    Crea una orden PROPIA. Body: solo product_id y cantidad.
    201 = CONFIRMADA (nueva) · 200 = repetición idempotente · 202 = PENDIENTE.
    """
    result = await service.create_order(_deps(request), user, payload, idempotency_key, _ctx(request))
    order = result.order
    response.headers["Location"] = f"/api/v1/orders/{order['id']}"
    if not result.created:
        response.status_code = status.HTTP_200_OK
    elif order["estado"] == "PENDIENTE":
        response.status_code = status.HTTP_202_ACCEPTED
    return order


@router.get("/me", response_model=list[OrderOut])
async def my_orders(
    request: Request,
    estado: OrderStatus | None = None,
    page: tuple[int, int] = Depends(_page),
    user: CurrentUser = Depends(require_roles(*ORDER_ROLES)),
):
    limit, offset = page
    return await service.list_orders(_deps(request), user, requested_user=user.user_id,
                                     estado=estado, limit=limit, offset=offset, ctx=_ctx(request))


@router.get("", response_model=list[OrderOut])
async def list_orders(
    request: Request,
    estado: OrderStatus | None = None,
    user_id: UUID | None = None,
    page: tuple[int, int] = Depends(_page),
    user: CurrentUser = Depends(require_roles(*ORDER_ROLES)),
):
    """ADMIN/OPERADOR: todas (filtro opcional user_id). CLIENTE: solo las propias."""
    limit, offset = page
    return await service.list_orders(_deps(request), user, requested_user=user_id,
                                     estado=estado, limit=limit, offset=offset, ctx=_ctx(request))


@router.get("/{order_id}", response_model=OrderOut)
async def get_order(
    order_id: UUID,
    request: Request,
    user: CurrentUser = Depends(require_roles(*ORDER_ROLES)),
):
    return await service.get_order(_deps(request), user, order_id, _ctx(request))
