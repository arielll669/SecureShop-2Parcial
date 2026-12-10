"""
Validación de sesión contra User Service (GET /api/v1/auth/me).

User Service verifica firma HS256, issuer, audience, expiración y
tokenVersion (logout), y devuelve los roles LEÍDOS DE SU BD, no del
token (CWE-347 / CWE-613). Order Service nunca confía en roles o
identidades enviados por el cliente en cabeceras o en el cuerpo
(CWE-290).

Incluye un circuit breaker para que una caída del User Service no
deje a Order Service colgado esperando (STRIDE DoS-5, CWE-1088).
"""

import time
from dataclasses import dataclass
from uuid import UUID

import httpx
from fastapi import HTTPException, status
from pydantic import BaseModel, Field, ValidationError, field_validator

from app.config import settings


class AuthenticatedUser(BaseModel):
    userId: UUID
    username: str
    email: str
    roles: list[str] = Field(default_factory=list)

    @field_validator("roles")
    @classmethod
    def normalize(cls, values: list[str]) -> list[str]:
        return sorted({r.strip().upper() for r in values if r and r.strip()})


@dataclass(frozen=True)
class CurrentUser:
    user_id: UUID
    username: str
    roles: frozenset[str]

    def has_any(self, *roles: str) -> bool:
        return bool(self.roles & {r.upper() for r in roles})


class CircuitBreaker:
    """Abierto tras N fallos consecutivos; se reintenta tras reset_seconds."""

    def __init__(self, threshold: int, reset_seconds: int):
        self.threshold = threshold
        self.reset_seconds = reset_seconds
        self.failures = 0
        self.opened_at: float | None = None

    def allow(self) -> bool:
        if self.opened_at is None:
            return True
        if time.monotonic() - self.opened_at >= self.reset_seconds:
            return True  # half-open: dejamos pasar una prueba
        return False

    def success(self) -> None:
        self.failures = 0
        self.opened_at = None

    def failure(self) -> None:
        self.failures += 1
        if self.failures >= self.threshold:
            self.opened_at = time.monotonic()


breaker = CircuitBreaker(settings.CB_FAILURE_THRESHOLD, settings.CB_RESET_SECONDS)


def _unavailable() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Servicio de autenticación no disponible",
    )


async def validate_token(
    client: httpx.AsyncClient,
    token: str,
    request_id: str | None,
    forwarded_for: str | None,
) -> AuthenticatedUser:
    if not breaker.allow():
        raise _unavailable()

    headers = {"Authorization": f"Bearer {token}"}
    if request_id:
        headers["X-Request-Id"] = request_id[:64]
    if forwarded_for:
        # Permite que el rate limit del User Service se aplique por
        # cliente real y no por la IP de este servicio.
        headers["X-Forwarded-For"] = forwarded_for[:100]

    try:
        response = await client.get(settings.USER_SERVICE_AUTH_ME_PATH, headers=headers)
    except httpx.RequestError:
        breaker.failure()
        raise _unavailable()

    if response.status_code >= 500 or response.status_code == 429:
        breaker.failure()
        raise _unavailable()

    breaker.success()

    if response.status_code == 401:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido o sesión expirada",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if response.status_code == 403:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Acceso denegado")
    if response.status_code != 200:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Respuesta inesperada de autenticación")

    try:
        return AuthenticatedUser.model_validate(response.json())
    except (ValueError, ValidationError):
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Respuesta inválida de autenticación")
