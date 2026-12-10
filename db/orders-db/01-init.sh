#!/bin/sh
# ==========================================================================
# Migración de order_db (BD propia del Order Service).
#
# - Esquema y procedimiento creados por la cuenta propietaria (migración),
#   nunca por la aplicación.
# - La aplicación se conecta como ORDERS_APP_USER (ejecución) con mínimo
#   privilegio (CWE-250 / CWE-732):
#     * EXECUTE sp_crear_orden (alta de cabecera + detalle + total)
#     * SELECT en orders / order_items, SELECT/INSERT en order_audit
#     * UPDATE solo de (estado, fecha_actualizacion) en orders
#     * sin DELETE, sin UPDATE de auditoría ni de importes, sin DDL
# - Sin claves foráneas hacia otras BD: user_id y product_id son
#   referencias externas validadas por REST antes de persistir.
# ==========================================================================
set -eu

# La contraseña de la cuenta de ejecución la genera security-init
ORDERS_APP_PASSWORD="${ORDERS_APP_PASSWORD:-$(tr -d '\r\n' < /run/secureshop/secrets/ORDERS_APP_PASSWORD)}"

psql -v ON_ERROR_STOP=1 \
     --username "$POSTGRES_USER" \
     --dbname "$POSTGRES_DB" \
     -v db="$POSTGRES_DB" \
     -v app_user="$ORDERS_APP_USER" \
     -v app_pass="$ORDERS_APP_PASSWORD" <<'EOSQL'

REVOKE CONNECT ON DATABASE :"db" FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE TABLE orders (
    id                  UUID PRIMARY KEY,                -- también es el id de la reserva de stock
    user_id             UUID          NOT NULL,          -- validado en users_db vía User Service
    idempotency_key     VARCHAR(128)  NOT NULL,
    requested_items     JSONB         NOT NULL,          -- forma canónica del pedido
    estado              VARCHAR(20)   NOT NULL DEFAULT 'PENDIENTE',
    total               NUMERIC(12,2) NOT NULL,
    notas               VARCHAR(500),
    request_id          VARCHAR(64),
    fecha_creacion      TIMESTAMPTZ   NOT NULL DEFAULT now(),
    fecha_actualizacion TIMESTAMPTZ   NOT NULL DEFAULT now(),
    CONSTRAINT chk_orders_estado CHECK (estado IN ('PENDIENTE','CONFIRMADA','FALLIDA')),
    CONSTRAINT chk_orders_total  CHECK (total >= 0),
    CONSTRAINT uq_orders_user_key UNIQUE (user_id, idempotency_key)
);
CREATE INDEX idx_orders_user   ON orders (user_id);
CREATE INDEX idx_orders_estado ON orders (estado);

CREATE TABLE order_items (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    order_id         UUID          NOT NULL REFERENCES orders(id) ON DELETE RESTRICT,  -- única FK: local
    product_id       UUID          NOT NULL,             -- validado en product_db vía Product Service
    sku              VARCHAR(50)   NOT NULL,             -- copia histórica
    nombre_producto  VARCHAR(150)  NOT NULL,             -- copia histórica
    precio_unitario  NUMERIC(10,2) NOT NULL,             -- precio autorizado por Product Service
    cantidad         INTEGER       NOT NULL,
    subtotal         NUMERIC(12,2) NOT NULL,
    CONSTRAINT chk_items_precio   CHECK (precio_unitario >= 0),
    CONSTRAINT chk_items_cantidad CHECK (cantidad BETWEEN 1 AND 100),
    CONSTRAINT chk_items_subtotal CHECK (subtotal = precio_unitario * cantidad),
    CONSTRAINT uq_items_order_product UNIQUE (order_id, product_id)
);

CREATE TABLE order_audit (
    id              BIGSERIAL PRIMARY KEY,
    order_id        UUID,
    actor_id        UUID         NOT NULL,
    actor_roles     VARCHAR(200) NOT NULL,
    accion          VARCHAR(40)  NOT NULL,
    estado_anterior VARCHAR(20),
    estado_nuevo    VARCHAR(20),
    resultado       VARCHAR(20)  NOT NULL,
    detalle         VARCHAR(300),
    request_id      VARCHAR(64),
    ip              VARCHAR(64),
    fecha           TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_order ON order_audit (order_id);

-- --------------------------------------------------------------------------
-- sp_crear_orden: guarda cabecera PENDIENTE + detalle con los precios
-- autorizados por Product Service y calcula el total EN LA BD.
-- No acepta total externo. SS409 = clave de idempotencia ya usada.
-- --------------------------------------------------------------------------
CREATE PROCEDURE public.sp_crear_orden(
    IN  p_id          uuid,
    IN  p_user        uuid,
    IN  p_key         text,
    IN  p_requested   jsonb,
    IN  p_lineas      jsonb,
    IN  p_notas       text,
    IN  p_request_id  text,
    OUT total_orden   numeric
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $procedure$
DECLARE
    v_lineas integer;
BEGIN
    IF p_id IS NULL OR p_user IS NULL
       OR p_key IS NULL OR p_key !~ '^[A-Za-z0-9._:-]{1,128}$'
       OR jsonb_typeof(p_lineas) IS DISTINCT FROM 'array' THEN
        RAISE SQLSTATE 'SS422' USING MESSAGE = 'Orden inválida';
    END IF;

    v_lineas := jsonb_array_length(p_lineas);
    IF v_lineas NOT BETWEEN 1 AND 50
       OR v_lineas <> jsonb_array_length(p_requested) THEN
        RAISE SQLSTATE 'SS422' USING MESSAGE = 'Detalle inválido';
    END IF;

    IF EXISTS (SELECT 1 FROM public.orders WHERE user_id = p_user AND idempotency_key = p_key) THEN
        RAISE SQLSTATE 'SS409' USING MESSAGE = 'Clave de idempotencia ya utilizada';
    END IF;

    INSERT INTO public.orders (id, user_id, idempotency_key, requested_items, estado, total, notas, request_id)
    VALUES (p_id, p_user, p_key, p_requested, 'PENDIENTE', 0, p_notas, p_request_id);

    INSERT INTO public.order_items
        (order_id, product_id, sku, nombre_producto, precio_unitario, cantidad, subtotal)
    SELECT p_id, l.product_id, l.sku, l.nombre, l.precio_unitario, l.cantidad,
           l.precio_unitario * l.cantidad
      FROM jsonb_to_recordset(p_lineas)
           AS l(product_id uuid, sku text, nombre text, precio_unitario numeric(10,2), cantidad integer);

    SELECT COALESCE(sum(subtotal), 0) INTO total_orden FROM public.order_items WHERE order_id = p_id;

    -- El total se fija aquí; la cuenta de ejecución NO puede escribir
    -- importes directamente (no tiene INSERT ni UPDATE(total)).
    UPDATE public.orders SET total = total_orden WHERE id = p_id;
END;
$procedure$;

-- El procedimiento corre como SECURITY DEFINER de un rol SIN login y SIN
-- superusuario (orders_logic) que solo puede insertar órdenes/detalle y
-- fijar el total. Así la app escribe importes únicamente a través de él.
CREATE ROLE orders_logic NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT USAGE ON SCHEMA public TO orders_logic;
GRANT SELECT, INSERT ON orders, order_items TO orders_logic;
GRANT UPDATE (total) ON orders TO orders_logic;
ALTER PROCEDURE public.sp_crear_orden(uuid, uuid, text, jsonb, jsonb, text, text) OWNER TO orders_logic;
ALTER PROCEDURE public.sp_crear_orden(uuid, uuid, text, jsonb, jsonb, text, text) SECURITY DEFINER;
REVOKE ALL ON PROCEDURE public.sp_crear_orden(uuid, uuid, text, jsonb, jsonb, text, text) FROM PUBLIC;

-- Cuenta de ejecución
CREATE ROLE :"app_user" LOGIN PASSWORD :'app_pass'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 30;
ALTER ROLE :"app_user" SET statement_timeout = '5s';

GRANT CONNECT ON DATABASE :"db" TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";
GRANT SELECT ON orders, order_items TO :"app_user";
GRANT SELECT, INSERT ON order_audit TO :"app_user";
GRANT UPDATE (estado, fecha_actualizacion) ON orders TO :"app_user";
GRANT USAGE ON SEQUENCE order_audit_id_seq TO :"app_user";
GRANT EXECUTE ON PROCEDURE public.sp_crear_orden(uuid, uuid, text, jsonb, jsonb, text, text) TO :"app_user";
EOSQL

echo "order_db: esquema, sp_crear_orden y cuenta de ejecución creados."
