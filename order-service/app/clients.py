"""
Clientes REST hacia los servicios propietarios de los datos externos.

- User Service    GET  /api/v1/internal/users/{id}/validacion  -> sp_validar_usuario
- Product Service POST /internal/v1/stock/reservations          -> sp_reservar_stock
                  POST /internal/v1/stock/reservations/{id}/confirmar
                  POST /internal/v1/stock/reservations/{id}/liberar

Cada destino tiene su propia credencial técnica (X-Service-Credential).
Timeouts acotados y circuit breaker por dependencia (STRIDE D5).
Los precios llegan como texto y se convierten a Decimal (sin floats).
"""

from decimal import Decimal, InvalidOperation
from uuid import UUID

import httpx
from fastapi import HTTPException, status
from pydantic import BaseModel, Field, ValidationError

from app.config import settings
from app.security.auth_client import CircuitBreaker


class DependencyUnavailable(Exception):
    """La dependencia no respondió o respondió con error de servidor."""


class ReservedLine(BaseModel):
    product_id: UUID
    sku: str = Field(min_length=1, max_length=50)
    nombre: str = Field(min_length=1, max_length=150)
    precio_unitario: Decimal = Field(ge=0, max_digits=10, decimal_places=2)
    cantidad: int = Field(ge=1, le=100)


class Reservation(BaseModel):
    reserva_id: UUID
    estado: str
    items: list[ReservedLine] = Field(min_length=1, max_length=50)


users_breaker = CircuitBreaker(settings.CB_FAILURE_THRESHOLD, settings.CB_RESET_SECONDS)
products_breaker = CircuitBreaker(settings.CB_FAILURE_THRESHOLD, settings.CB_RESET_SECONDS)


def _unavailable(name: str) -> HTTPException:
    return HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, f"{name} temporalmente no disponible")


async def _request(client: httpx.AsyncClient, breaker: CircuitBreaker, name: str,
                   method: str, path: str, token: str, request_id: str | None,
                   json: dict | None = None) -> httpx.Response:
    if not breaker.allow():
        raise DependencyUnavailable(name)
    headers = {"X-Service-Credential": token}
    if request_id:
        headers["X-Request-Id"] = request_id[:64]
    try:
        response = await client.request(method, path, json=json, headers=headers)
    except httpx.RequestError:
        breaker.failure()
        raise DependencyUnavailable(name) from None
    if response.status_code >= 500 or response.status_code == 429:
        breaker.failure()
        raise DependencyUnavailable(name)
    breaker.success()
    return response


# ======================================================================
# User Service
# ======================================================================
async def validate_user(client: httpx.AsyncClient, user_id: UUID, request_id: str | None) -> dict:
    """Paso 2 del flujo: el usuario existe, está activo y tiene roles vigentes."""
    try:
        response = await _request(
            client, users_breaker, "Servicio de usuarios", "GET",
            f"/api/v1/internal/users/{user_id}/validacion",
            settings.ORDER_TO_USERS_TOKEN, request_id,
        )
    except DependencyUnavailable:
        raise _unavailable("Servicio de usuarios") from None
    if response.status_code == 404:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Usuario inexistente o inactivo",
                            headers={"WWW-Authenticate": "Bearer"})
    if response.status_code != 200:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Respuesta inesperada del servicio de usuarios")
    data = response.json()
    if str(data.get("userId")) != str(user_id) or data.get("activo") is not True:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Respuesta inválida del servicio de usuarios")
    return data


# ======================================================================
# Product Service
# ======================================================================
async def reserve_stock(client: httpx.AsyncClient, reserva_id: UUID, items: list[dict],
                        request_id: str | None) -> Reservation:
    """Paso 4: valida CADA producto y descuenta stock atómicamente (todo o nada)."""
    try:
        response = await _request(
            client, products_breaker, "Servicio de productos", "POST",
            "/internal/v1/stock/reservations", settings.ORDER_TO_PRODUCTS_TOKEN, request_id,
            json={"reserva_id": str(reserva_id), "items": items},
        )
    except DependencyUnavailable:
        raise _unavailable("Servicio de productos") from None

    if response.status_code in (409, 422):
        detail = response.json().get("detail")
        raise HTTPException(response.status_code, detail)
    if response.status_code != 200:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Respuesta inesperada del servicio de productos")
    try:
        reservation = Reservation.model_validate_json(response.content)
    except (ValidationError, InvalidOperation):
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Respuesta inválida del servicio de productos") from None

    # La reserva debe corresponder EXACTAMENTE a lo pedido
    received = sorted((str(l.product_id), l.cantidad) for l in reservation.items)
    expected = sorted((i["product_id"], i["cantidad"]) for i in items)
    if reservation.reserva_id != reserva_id or received != expected:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "La reserva no corresponde a la orden")
    return reservation


async def finish_reservation(client: httpx.AsyncClient, reserva_id: UUID, action: str,
                             request_id: str | None) -> str:
    """action = 'confirmar' | 'liberar'. Devuelve el estado final de la reserva."""
    response = await _request(
        client, products_breaker, "Servicio de productos", "POST",
        f"/internal/v1/stock/reservations/{reserva_id}/{action}",
        settings.ORDER_TO_PRODUCTS_TOKEN, request_id,
    )
    if response.status_code == 409:
        # confirmar una LIBERADA o liberar una CONFIRMADA
        return "LIBERADA" if action == "confirmar" else "CONFIRMADA"
    if response.status_code == 404:
        return "INEXISTENTE"  # nunca hubo reserva: no se puede confirmar
    if response.status_code != 200:
        raise DependencyUnavailable("Servicio de productos")
    return response.json()["estado"]
