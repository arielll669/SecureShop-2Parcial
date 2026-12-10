from contextlib import (
    asynccontextmanager,
)

import json
import ssl
import time
from datetime import datetime, timezone

import httpx

from fastapi import FastAPI

from app.api.v1.api import (
    api_router,
)

from app.core.config import (
    settings,
)

from app.db.init_db import (
    init_db,
)

from app.db.seed import (
    seed_database,
)


@asynccontextmanager
async def lifespan(
    app: FastAPI,
):

    print("🚀 Iniciando Product Service...")

    # ========================================
    # Base de datos
    # ========================================

    init_db()

    if settings.ENABLE_SEED:

        seed_database()

    # ========================================
    # Cliente HTTP compartido para
    # comunicación con User Service
    # ========================================

    timeout = httpx.Timeout(
        settings.USER_SERVICE_TIMEOUT_SECONDS,
        connect=2.0,
    )

    # [SecureShop] HTTPS verificado con la CA local (STRIDE T4)
    verify = (
        ssl.create_default_context(cafile=settings.TLS_CA_FILE)
        if settings.TLS_CA_FILE
        else True
    )

    app.state.user_service_client = httpx.AsyncClient(
        base_url=(settings.USER_SERVICE_URL.rstrip("/")),
        timeout=timeout,
        follow_redirects=False,
        verify=verify,
        trust_env=False,
    )

    print("✅ Product Service inicializado")

    try:

        yield

    finally:

        await app.state.user_service_client.aclose()

        print("🛑 Product Service detenido")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=("Microservicio de gestión " "de productos y categorías"),
    lifespan=lifespan,
)


# ============================================
# [SecureShop] STRIDE R4 / I3: log estructurado con
# request_id; sin cabeceras, cuerpos ni query string.
# STRIDE D3: pool agotado -> 503 genérico.
# ============================================

from fastapi import Request  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from sqlalchemy.exc import TimeoutError as PoolTimeoutError  # noqa: E402


@app.middleware("http")
async def request_log(request: Request, call_next):
    request_id = request.headers.get("x-request-id", "")[:64] or None
    started = time.perf_counter()
    response = await call_next(request)
    print(json.dumps({
        "ts": datetime.now(timezone.utc).isoformat(),
        "service": "product-service",
        "request_id": request_id,
        "method": request.method,
        "path": request.url.path,
        "status": response.status_code,
        "duration_ms": round((time.perf_counter() - started) * 1000, 1),
    }), flush=True)
    return response


@app.exception_handler(PoolTimeoutError)
async def pool_exhausted(request: Request, exc: PoolTimeoutError):
    return JSONResponse({"detail": "Servicio temporalmente no disponible"}, status_code=503)


# ============================================
# Health público
# ============================================


@app.get(
    "/health",
    tags=["Health"],
)
def health():

    return {
        "status": "ok",
        "service": settings.APP_NAME,
    }


# ============================================
# API
# ============================================

app.include_router(
    api_router,
    prefix=settings.API_V1_STR,
)

# [SecureShop] Rutas internas de stock (solo Order Service)
from app.api.internal import router as internal_router  # noqa: E402

app.include_router(internal_router)
