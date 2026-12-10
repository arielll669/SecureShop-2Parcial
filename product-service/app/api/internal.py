"""
[SecureShop] Rutas INTERNAS de stock para Order Service.

- No pasan por el API Gateway (este responde 404 a /internal).
- Se autentican con una credencial técnica exclusiva de Order Service
  (X-Service-Credential), comparada en tiempo constante (STRIDE S4/E6).
- La credencial SOLO sirve para estas tres operaciones: no permite
  crear, editar ni borrar productos (mínimo privilegio entre servicios).
- Toda la lógica vive en procedimientos almacenados de product_db,
  invocados con CALL y parámetros enlazados (CWE-89).
"""

import hashlib
import hmac
import json
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.core.config import settings


def require_order_service(
    x_service_credential: str | None = Header(default=None),
) -> None:
    expected = settings.INTERNAL_ORDER_TOKEN
    if not expected or not x_service_credential:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Credencial de servicio requerida")
    received = hashlib.sha256(x_service_credential.encode()).digest()
    if not hmac.compare_digest(received, hashlib.sha256(expected.encode()).digest()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Credencial de servicio inválida")


router = APIRouter(
    prefix="/internal/v1/stock",
    tags=["Internal"],
    dependencies=[Depends(require_order_service)],
    include_in_schema=False,
)


class ReservationItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    product_id: UUID
    cantidad: int = Field(ge=1, le=100)


class ReservationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reserva_id: UUID
    items: list[ReservationItem] = Field(min_length=1, max_length=50)


SQL_RESERVE = text("CALL public.sp_reservar_stock(CAST(:reserva AS uuid), CAST(:items AS jsonb), NULL)")
SQL_CONFIRM = text("CALL public.sp_confirmar_reserva(CAST(:reserva AS uuid), NULL)")
SQL_RELEASE = text("CALL public.sp_liberar_reserva(CAST(:reserva AS uuid), NULL)")

_ERRORS = {
    "SS404": status.HTTP_422_UNPROCESSABLE_ENTITY,
    "SS409": status.HTTP_409_CONFLICT,
    "SS422": status.HTTP_422_UNPROCESSABLE_ENTITY,
}


def _call(db: Session, statement, params: dict) -> dict:
    try:
        row = db.execute(statement, params).mappings().one()
        db.commit()
        return dict(row)
    except DBAPIError as error:
        db.rollback()
        sqlstate = getattr(error.orig, "sqlstate", None)
        if sqlstate not in _ERRORS:
            raise
        diag = getattr(error.orig, "diag", None)
        detail: dict = {"message": getattr(diag, "message_primary", None) or "Operación rechazada"}
        if diag is not None and diag.message_detail:
            try:
                detail["productos"] = json.loads(diag.message_detail)
            except ValueError:
                pass
        # Reserva inexistente en confirmar/liberar -> 404
        code = status.HTTP_404_NOT_FOUND if sqlstate == "SS404" and "Reserva" in detail["message"] else _ERRORS[sqlstate]
        raise HTTPException(code, detail) from None


@router.post("/reservations")
def reserve(payload: ReservationIn, db: Session = Depends(get_db)):
    items = [{"product_id": str(i.product_id), "cantidad": i.cantidad} for i in payload.items]
    row = _call(db, SQL_RESERVE, {"reserva": str(payload.reserva_id), "items": json.dumps(items)})
    return row["resultado"]


@router.post("/reservations/{reserva_id}/confirmar")
def confirm(reserva_id: UUID, db: Session = Depends(get_db)):
    row = _call(db, SQL_CONFIRM, {"reserva": str(reserva_id)})
    return {"reserva_id": str(reserva_id), "estado": row["estado_final"]}


@router.post("/reservations/{reserva_id}/liberar")
def release(reserva_id: UUID, db: Session = Depends(get_db)):
    row = _call(db, SQL_RELEASE, {"reserva": str(reserva_id)})
    return {"reserva_id": str(reserva_id), "estado": row["estado_final"]}
