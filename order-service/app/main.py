import asyncio
import json
import logging
import re
import ssl
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg import Error as PsycopgError
from psycopg_pool import PoolTimeout
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.orders import router as orders_router
from app.config import settings
from app.db import build_pool
from app.services.reconciler import run_reconciler


# ======================================================================
# Logs estructurados en UTC, con request_id. Nunca se registran
# cabeceras, tokens ni cuerpos (CWE-532).
# ======================================================================
class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key in ("request_id", "method", "path", "status", "duration_ms", "user_id"):
            if hasattr(record, key):
                data[key] = getattr(record, key)
        return json.dumps(data, ensure_ascii=False)


_handler = logging.StreamHandler()
_handler.setFormatter(JsonFormatter())
logging.basicConfig(level=logging.INFO, handlers=[_handler], force=True)
log = logging.getLogger("order-service")

REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.pool = build_pool()
    await app.state.pool.open(wait=False)
    limits = httpx.Limits(max_connections=50, max_keepalive_connections=10)
    # HTTPS verificando CA y nombre de cada servicio (STRIDE T4)
    verify = ssl.create_default_context(cafile=settings.TLS_CA_FILE) if settings.TLS_CA_FILE else True
    app.state.users_client = httpx.AsyncClient(
        base_url=settings.USER_SERVICE_URL.rstrip("/"),
        timeout=httpx.Timeout(settings.USER_SERVICE_TIMEOUT_SECONDS, connect=2.0),
        follow_redirects=False, trust_env=False, limits=limits, verify=verify,
    )
    app.state.products_client = httpx.AsyncClient(
        base_url=settings.PRODUCT_SERVICE_URL.rstrip("/"),
        timeout=httpx.Timeout(settings.PRODUCT_SERVICE_TIMEOUT_SECONDS, connect=2.0),
        follow_redirects=False, trust_env=False, limits=limits, verify=verify,
    )
    stop = asyncio.Event()
    reconciler = asyncio.create_task(
        run_reconciler(app.state.pool, app.state.products_client, stop)
    )
    log.info("Order Service iniciado")
    try:
        yield
    finally:
        stop.set()
        await reconciler
        await app.state.users_client.aclose()
        await app.state.products_client.aclose()
        await app.state.pool.close()
        log.info("Order Service detenido")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Microservicio de órdenes de SecureShop",
    lifespan=lifespan,
    docs_url="/docs" if settings.ENABLE_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.ENABLE_DOCS else None,
)


# ======================================================================
# Middleware: request-id, límite de tamaño y log de acceso
# ======================================================================
@app.middleware("http")
async def request_context(request: Request, call_next):
    received = request.headers.get("x-request-id", "")
    request_id = received if REQUEST_ID_RE.match(received) else str(uuid.uuid4())
    request.state.request_id = request_id

    # Rechazar cuerpos demasiado grandes antes de procesarlos (CWE-770)
    length = request.headers.get("content-length")
    if length and (not length.isdigit() or int(length) > settings.MAX_BODY_BYTES):
        return JSONResponse({"detail": "Cuerpo de la solicitud demasiado grande"}, status_code=413,
                            headers={"X-Request-Id": request_id})

    start = time.perf_counter()
    response = await call_next(request)
    response.headers["X-Request-Id"] = request_id
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    log.info(
        "request",
        extra={
            "request_id": request_id,
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
            "duration_ms": round((time.perf_counter() - start) * 1000, 1),
            "user_id": getattr(request.state, "user_id", None),
        },
    )
    return response


# ======================================================================
# Manejo de errores: respuestas genéricas, detalle solo en logs (CWE-209)
# ======================================================================
@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    # No se devuelve el valor recibido ("input") para no reflejar datos.
    errors = [
        {"loc": list(e.get("loc", [])), "msg": e.get("msg", "inválido")}
        for e in exc.errors()
    ]
    return JSONResponse({"detail": errors}, status_code=422)


@app.exception_handler(StarletteHTTPException)
async def http_handler(request: Request, exc: StarletteHTTPException):
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)


@app.exception_handler(PoolTimeout)
async def pool_timeout_handler(request: Request, exc: PoolTimeout):
    log.error("pool timeout", extra={"request_id": getattr(request.state, "request_id", None)})
    return JSONResponse({"detail": "Servicio temporalmente no disponible"}, status_code=503)


@app.exception_handler(PsycopgError)
async def db_error_handler(request: Request, exc: PsycopgError):
    log.error(
        "db error: %s", type(exc).__name__,
        extra={"request_id": getattr(request.state, "request_id", None)},
    )
    return JSONResponse({"detail": "Error interno"}, status_code=500)


@app.exception_handler(Exception)
async def unhandled_handler(request: Request, exc: Exception):
    log.exception("unhandled error", extra={"request_id": getattr(request.state, "request_id", None)})
    return JSONResponse({"detail": "Error interno"}, status_code=500)


@app.get("/health", tags=["Health"])
async def health():
    return {"status": "ok", "service": settings.APP_NAME}


app.include_router(orders_router, prefix=settings.API_V1_STR)
