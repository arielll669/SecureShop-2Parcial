from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Toda la configuración llega por variables de entorno
    (docker-compose / .env). No hay secretos en el código
    (CWE-798).
    """

    APP_NAME: str = "order-service"
    APP_VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"

    # Swagger deshabilitado por defecto (CWE-200)
    ENABLE_DOCS: bool = False

    # ==========================================================
    # BD propia: order_db (la ÚNICA base a la que se conecta).
    # Cuenta orders_app: EXECUTE sp_crear_orden, SELECT, y UPDATE
    # solo de estado. Sin DELETE ni DDL (CWE-250).
    # ==========================================================
    ORDERS_DB_HOST: str
    ORDERS_DB_PORT: int = 5432
    ORDERS_DB_NAME: str
    ORDERS_DB_USER: str
    ORDERS_DB_PASSWORD: str = Field(min_length=12)

    # Pool acotado y timeouts (CWE-400 / CWE-770)
    DB_POOL_MIN: int = 1
    DB_POOL_MAX: int = 10
    DB_POOL_WAIT_SECONDS: float = 5.0
    DB_CONNECT_TIMEOUT_SECONDS: int = 5
    DB_STATEMENT_TIMEOUT_MS: int = 5000

    # ==========================================================
    # User Service: validación de sesión (JWT + tokenVersion
    # + roles leídos de BD)
    # ==========================================================
    USER_SERVICE_URL: str = "http://user-service:3001"
    USER_SERVICE_AUTH_ME_PATH: str = "/api/v1/auth/me"
    USER_SERVICE_TIMEOUT_SECONDS: float = 3.0

    # ==========================================================
    # Product Service: rutas internas de reserva de stock
    # ==========================================================
    PRODUCT_SERVICE_URL: str = "http://product-service:8000"
    PRODUCT_SERVICE_TIMEOUT_SECONDS: float = 5.0

    # Credenciales técnicas distintas por destino (STRIDE S4 / E6).
    # Order Service NO usa JWT de ADMIN para hablar con otros servicios.
    ORDER_TO_USERS_TOKEN: str = Field(min_length=32)
    ORDER_TO_PRODUCTS_TOKEN: str = Field(min_length=32)

    # ==========================================================
    # TLS (STRIDE T4 / I4): CA local para verificar CA + nombre de
    # User Service, Product Service y PostgreSQL (verify-full).
    # ==========================================================
    TLS_CA_FILE: str | None = None
    REQUIRE_TLS: bool = True
    DB_SSLMODE: str = "verify-full"

    # Reconciliador de órdenes PENDIENTES (STRIDE D5)
    RECONCILE_INTERVAL_SECONDS: int = 10
    RECONCILE_MIN_AGE_SECONDS: int = 15

    # Circuit breaker (STRIDE DoS-5: fallo en cascada)
    CB_FAILURE_THRESHOLD: int = 5
    CB_RESET_SECONDS: int = 30

    # Límites de negocio / tamaño (CWE-770)
    MAX_ITEMS_PER_ORDER: int = 50
    MAX_QTY_PER_ITEM: int = 100
    MAX_BODY_BYTES: int = 32_768

    @model_validator(mode="after")
    def tls_required(self):
        # T4: un cliente interno nunca acepta HTTP en claro
        if self.REQUIRE_TLS:
            for name in ("USER_SERVICE_URL", "PRODUCT_SERVICE_URL"):
                if not getattr(self, name).lower().startswith("https://"):
                    raise ValueError(f"{name} debe usar https:// (TLS obligatorio)")
            if not self.TLS_CA_FILE:
                raise ValueError("TLS_CA_FILE es obligatorio cuando REQUIRE_TLS=true")
        return self

    model_config = SettingsConfigDict(
        env_file=".env",
        case_sensitive=True,
        extra="ignore",
    )


settings = Settings()
