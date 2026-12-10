"""
Conexión a la ÚNICA base de datos del Order Service: order_db.

Order Service no se conecta a user_db ni a product_db (planificación,
sección 7): los usuarios y productos se validan por REST autenticado
contra su servicio propietario, que usa sus propios procedimientos
almacenados. Las redes Docker además impiden llegar a esas bases.

Pool acotado, timeout de conexión y statement_timeout (CWE-400 / CWE-770).
"""

from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from app.config import settings


def build_pool() -> AsyncConnectionPool:
    conninfo = make_conninfo(
        host=settings.ORDERS_DB_HOST,
        port=settings.ORDERS_DB_PORT,
        dbname=settings.ORDERS_DB_NAME,
        user=settings.ORDERS_DB_USER,
        password=settings.ORDERS_DB_PASSWORD,
        connect_timeout=settings.DB_CONNECT_TIMEOUT_SECONDS,
        application_name=settings.APP_NAME,
        options=f"-c statement_timeout={settings.DB_STATEMENT_TIMEOUT_MS}",
        # TLS verificando CA y nombre del servidor (STRIDE I4)
        **({"sslmode": settings.DB_SSLMODE, "sslrootcert": settings.TLS_CA_FILE}
           if settings.TLS_CA_FILE else {}),
    )
    return AsyncConnectionPool(
        conninfo=conninfo,
        name="orders",
        min_size=settings.DB_POOL_MIN,
        max_size=settings.DB_POOL_MAX,
        timeout=settings.DB_POOL_WAIT_SECONDS,
        kwargs={"row_factory": dict_row},
        open=False,
    )
