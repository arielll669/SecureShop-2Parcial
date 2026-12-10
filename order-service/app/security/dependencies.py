from collections.abc import Callable

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.clients import validate_user
from app.security.auth_client import CurrentUser, validate_token

bearer_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    bearerFormat="JWT",
    description="JWT emitido por User Service (POST /api/v1/auth/login)",
    auto_error=False,
)


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
) -> CurrentUser:
    """
    1) Exige Bearer token (solo cuentas válidas pueden operar).
    2) User Service valida firma/exp/tokenVersion y devuelve roles de BD.
    3) Se valida en users_db, A TRAVÉS de User Service (ruta interna con
       credencial técnica + procedimiento sp_validar_usuario), que el
       usuario existe, está activo y no fue eliminado. Order Service no
       se conecta a la BD de usuarios.

    La identidad sale ÚNICAMENTE del token validado; cualquier cabecera
    tipo X-User-Id que mande el cliente se ignora (CWE-290).
    """
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized("Se requiere un token de acceso")

    auth_user = await validate_token(
        client=request.app.state.users_client,
        token=credentials.credentials,
        request_id=getattr(request.state, "request_id", None),
        forwarded_for=request.headers.get("x-forwarded-for"),
    )

    await validate_user(
        request.app.state.users_client,
        auth_user.userId,
        getattr(request.state, "request_id", None),
    )

    user = CurrentUser(
        user_id=auth_user.userId,
        username=auth_user.username,
        roles=frozenset(auth_user.roles),
    )
    request.state.user_id = str(user.user_id)
    return user


def require_roles(*allowed_roles: str) -> Callable:
    """Autorización por operación: basta con tener UNO de los roles listados."""

    async def dependency(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if not user.has_any(*allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="No posee los roles requeridos para esta operación",
            )
        return user

    return dependency
