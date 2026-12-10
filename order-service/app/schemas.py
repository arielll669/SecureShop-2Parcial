"""
DTOs de entrada/salida.

extra="forbid": cualquier campo no declarado (p. ej. "precio_unitario",
"total", "user_id", "estado", "roles") provoca 422. El cliente solo envía
product_id y cantidad; no puede fijar precios, dueño ni estado
(CWE-602 / CWE-915).
"""

import re
from datetime import datetime
from decimal import Decimal
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.config import settings

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

OrderStatus = Literal["PENDIENTE", "CONFIRMADA", "FALLIDA"]
IDEMPOTENCY_KEY_PATTERN = r"^[A-Za-z0-9._:-]{1,128}$"


class OrderItemIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product_id: UUID
    cantidad: int = Field(ge=1, le=settings.MAX_QTY_PER_ITEM)


class OrderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[OrderItemIn] = Field(min_length=1, max_length=settings.MAX_ITEMS_PER_ORDER)
    notas: str | None = Field(default=None, max_length=500)

    @field_validator("items")
    @classmethod
    def no_duplicates(cls, items: list[OrderItemIn]) -> list[OrderItemIn]:
        ids = [i.product_id for i in items]
        if len(ids) != len(set(ids)):
            raise ValueError("Un producto no puede repetirse en el detalle; use 'cantidad'")
        return items

    @field_validator("notas")
    @classmethod
    def clean_notes(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if _CONTROL_CHARS.search(value):
            raise ValueError("Las notas contienen caracteres no permitidos")
        return value or None

    def canonical(self) -> list[dict]:
        """Forma canónica (ordenada) para comparar repeticiones idempotentes."""
        return [
            {"product_id": str(i.product_id), "cantidad": i.cantidad}
            for i in sorted(self.items, key=lambda i: str(i.product_id))
        ]


class OrderItemOut(BaseModel):
    product_id: UUID
    sku: str
    nombre_producto: str
    precio_unitario: Decimal
    cantidad: int
    subtotal: Decimal


class OrderOut(BaseModel):
    id: UUID
    user_id: UUID
    estado: OrderStatus
    total: Decimal
    notas: str | None
    fecha_creacion: datetime
    fecha_actualizacion: datetime
    items: list[OrderItemOut] = []
