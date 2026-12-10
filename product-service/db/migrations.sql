-- ==========================================================================
-- [SecureShop] Migración de product_db (la aplica el job db-migrate con la
-- cuenta propietaria; el servicio en ejecución solo tiene DML y EXECUTE).
--
--  * stock_reservations ........ reservas de stock por orden (idempotentes)
--  * product_audit ............. auditoría antes/después del catálogo (R2)
--  * sp_validar_producto ....... existencia, estado, precio y stock de 1 producto
--  * sp_reservar_stock ......... valida TODOS los productos y descuenta stock
--                                 en una sola transacción (todo o nada)
--  * sp_confirmar_reserva / sp_liberar_reserva
-- ==========================================================================

CREATE TABLE IF NOT EXISTS public.stock_reservations (
    id                  uuid PRIMARY KEY,                -- = id de la orden
    estado              varchar(20) NOT NULL,
    items_solicitados   jsonb       NOT NULL,
    resultado           jsonb       NOT NULL,
    fecha_creacion      timestamptz NOT NULL DEFAULT now(),
    fecha_actualizacion timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT chk_reserva_estado CHECK (estado IN ('RESERVADA', 'CONFIRMADA', 'LIBERADA'))
);

CREATE TABLE IF NOT EXISTS public.product_audit (
    id          bigserial PRIMARY KEY,
    product_id  uuid        NOT NULL,
    operacion   varchar(10) NOT NULL,
    actor       varchar(100),
    antes       jsonb,
    despues     jsonb,
    fecha       timestamptz NOT NULL DEFAULT now()
);

-- --------------------------------------------------------------------------
-- Auditoría del catálogo: el actor llega desde la aplicación con
-- set_config('secureshop.actor', <uuid>, true) dentro de la transacción.
-- --------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.fn_product_audit()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $function$
BEGIN
    INSERT INTO public.product_audit (product_id, operacion, actor, antes, despues)
    VALUES (
        COALESCE(NEW.id, OLD.id),
        TG_OP,
        NULLIF(current_setting('secureshop.actor', true), ''),
        CASE WHEN TG_OP <> 'INSERT' THEN to_jsonb(OLD) END,
        CASE WHEN TG_OP <> 'DELETE' THEN to_jsonb(NEW) END
    );
    RETURN NULL;
END;
$function$;

DROP TRIGGER IF EXISTS trg_product_audit ON public.products;
CREATE TRIGGER trg_product_audit
AFTER INSERT OR UPDATE OR DELETE ON public.products
FOR EACH ROW EXECUTE FUNCTION public.fn_product_audit();

-- --------------------------------------------------------------------------
-- sp_validar_producto(IN id, OUT resultado)
-- NULL si no existe, está inactivo o eliminado.
-- --------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE public.sp_validar_producto(
    IN  p_product_id uuid,
    OUT resultado    jsonb
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $procedure$
BEGIN
    SELECT jsonb_build_object(
               'product_id',   p.id,
               'sku',          p.sku,
               'nombre',       p.nombre,
               'precio_venta', p.precio_venta::text,
               'stock',        p.stock
           )
      INTO resultado
      FROM public.products p
     WHERE p.id = p_product_id
       AND p.estado
       AND p.fecha_eliminacion IS NULL;
END;
$procedure$;

-- --------------------------------------------------------------------------
-- sp_reservar_stock(IN reserva, IN items, OUT resultado)
--   items = [{"product_id": "<uuid>", "cantidad": n}, ...]
--   * Idempotente por id de reserva (= id de la orden).
--   * Bloquea las filas en orden de UUID (evita interbloqueos, CWE-362).
--   * Valida CADA producto con sp_validar_producto.
--   * Si una línea falla se lanza excepción y NO se descuenta nada.
--   * Devuelve el precio vigente de cada producto (fuente de verdad).
-- Códigos: SS422 formato inválido, SS404 producto inexistente/inactivo,
--          SS409 stock insuficiente o reserva repetida con otro contenido.
-- --------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE public.sp_reservar_stock(
    IN  p_reserva   uuid,
    IN  p_items     jsonb,
    OUT resultado   jsonb
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $procedure$
DECLARE
    v_item       record;
    v_producto   jsonb;
    v_existente  public.stock_reservations%ROWTYPE;
    v_solicitado jsonb;
    v_lineas     jsonb := '[]'::jsonb;
    v_faltantes  jsonb := '[]'::jsonb;
    v_sin_stock  jsonb := '[]'::jsonb;
    v_total      integer;
    v_distintos  integer;
BEGIN
    IF p_reserva IS NULL OR jsonb_typeof(p_items) IS DISTINCT FROM 'array' THEN
        RAISE SQLSTATE 'SS422' USING MESSAGE = 'Reserva inválida';
    END IF;

    v_total := jsonb_array_length(p_items);
    IF v_total NOT BETWEEN 1 AND 50 OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(p_items) e
         WHERE jsonb_typeof(e->'product_id') IS DISTINCT FROM 'string'
            OR jsonb_typeof(e->'cantidad')   IS DISTINCT FROM 'number'
            OR (e->>'cantidad')::numeric NOT BETWEEN 1 AND 100
            OR (e->>'cantidad')::numeric <> trunc((e->>'cantidad')::numeric)
    ) THEN
        RAISE SQLSTATE 'SS422' USING MESSAGE = 'Artículos inválidos';
    END IF;

    SELECT jsonb_agg(jsonb_build_object('product_id', x.product_id::text, 'cantidad', x.cantidad)
                     ORDER BY x.product_id),
           count(DISTINCT x.product_id)
      INTO v_solicitado, v_distintos
      FROM jsonb_to_recordset(p_items) AS x(product_id uuid, cantidad integer);

    IF v_distintos <> v_total THEN
        RAISE SQLSTATE 'SS422' USING MESSAGE = 'Productos repetidos';
    END IF;

    -- Idempotencia: la misma orden no reserva dos veces
    SELECT * INTO v_existente FROM public.stock_reservations WHERE id = p_reserva FOR UPDATE;
    IF FOUND THEN
        IF v_existente.items_solicitados <> v_solicitado THEN
            RAISE SQLSTATE 'SS409' USING MESSAGE = 'La reserva ya existe con otro contenido';
        END IF;
        resultado := v_existente.resultado || jsonb_build_object('estado', v_existente.estado);
        RETURN;
    END IF;

    -- Bloqueo ordenado de las filas involucradas
    PERFORM 1
       FROM public.products p
      WHERE p.id IN (SELECT (e->>'product_id')::uuid FROM jsonb_array_elements(p_items) e)
      ORDER BY p.id
        FOR UPDATE;

    FOR v_item IN
        SELECT x.product_id, x.cantidad
          FROM jsonb_to_recordset(p_items) AS x(product_id uuid, cantidad integer)
         ORDER BY x.product_id
    LOOP
        CALL public.sp_validar_producto(v_item.product_id, v_producto);

        IF v_producto IS NULL THEN
            v_faltantes := v_faltantes || to_jsonb(v_item.product_id::text);
        ELSIF (v_producto->>'stock')::integer < v_item.cantidad THEN
            v_sin_stock := v_sin_stock || to_jsonb(v_producto->>'sku');
        ELSE
            v_lineas := v_lineas || jsonb_build_object(
                'product_id',      v_item.product_id::text,
                'sku',             v_producto->>'sku',
                'nombre',          v_producto->>'nombre',
                'precio_unitario', v_producto->>'precio_venta',
                'cantidad',        v_item.cantidad
            );
        END IF;
    END LOOP;

    IF jsonb_array_length(v_faltantes) > 0 THEN
        RAISE SQLSTATE 'SS404'
              USING MESSAGE = 'Productos inexistentes o inactivos', DETAIL = v_faltantes::text;
    END IF;
    IF jsonb_array_length(v_sin_stock) > 0 THEN
        RAISE SQLSTATE 'SS409'
              USING MESSAGE = 'Stock insuficiente', DETAIL = v_sin_stock::text;
    END IF;

    PERFORM set_config('secureshop.actor', 'order-service:reserva:' || p_reserva::text, true);

    UPDATE public.products p
       SET stock = p.stock - l.cantidad,
           fecha_actualizacion = now()
      FROM jsonb_to_recordset(v_lineas) AS l(product_id uuid, cantidad integer)
     WHERE p.id = l.product_id;

    resultado := jsonb_build_object('reserva_id', p_reserva::text, 'items', v_lineas);

    INSERT INTO public.stock_reservations (id, estado, items_solicitados, resultado)
    VALUES (p_reserva, 'RESERVADA', v_solicitado, resultado);

    resultado := resultado || jsonb_build_object('estado', 'RESERVADA');
END;
$procedure$;

-- --------------------------------------------------------------------------
-- sp_confirmar_reserva(IN reserva, OUT estado_final)   (idempotente)
-- --------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE public.sp_confirmar_reserva(
    IN  p_reserva uuid,
    OUT estado_final text
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $procedure$
DECLARE
    v_actual text;
BEGIN
    SELECT r.estado INTO v_actual FROM public.stock_reservations r WHERE r.id = p_reserva FOR UPDATE;
    IF NOT FOUND THEN
        RAISE SQLSTATE 'SS404' USING MESSAGE = 'Reserva no encontrada';
    END IF;
    IF v_actual = 'LIBERADA' THEN
        RAISE SQLSTATE 'SS409' USING MESSAGE = 'La reserva fue liberada';
    END IF;
    UPDATE public.stock_reservations
       SET estado = 'CONFIRMADA', fecha_actualizacion = now()
     WHERE id = p_reserva AND estado = 'RESERVADA';
    estado_final := 'CONFIRMADA';
END;
$procedure$;

-- --------------------------------------------------------------------------
-- sp_liberar_reserva(IN reserva, OUT estado_final)   (compensación, idempotente)
-- Devuelve el stock. Una reserva CONFIRMADA no se puede liberar.
-- --------------------------------------------------------------------------
CREATE OR REPLACE PROCEDURE public.sp_liberar_reserva(
    IN  p_reserva uuid,
    OUT estado_final text
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $procedure$
DECLARE
    v_reserva public.stock_reservations%ROWTYPE;
BEGIN
    SELECT * INTO v_reserva FROM public.stock_reservations WHERE id = p_reserva FOR UPDATE;
    IF NOT FOUND THEN
        RAISE SQLSTATE 'SS404' USING MESSAGE = 'Reserva no encontrada';
    END IF;
    IF v_reserva.estado = 'CONFIRMADA' THEN
        RAISE SQLSTATE 'SS409' USING MESSAGE = 'La reserva ya fue confirmada';
    END IF;
    IF v_reserva.estado = 'RESERVADA' THEN
        PERFORM set_config('secureshop.actor', 'order-service:liberacion:' || p_reserva::text, true);
        UPDATE public.products p
           SET stock = p.stock + l.cantidad,
               fecha_actualizacion = now()
          FROM jsonb_to_recordset(v_reserva.resultado->'items') AS l(product_id uuid, cantidad integer)
         WHERE p.id = l.product_id;
        UPDATE public.stock_reservations
           SET estado = 'LIBERADA', fecha_actualizacion = now()
         WHERE id = p_reserva;
    END IF;
    estado_final := 'LIBERADA';
END;
$procedure$;

REVOKE ALL ON PROCEDURE public.sp_validar_producto(uuid)        FROM PUBLIC;
REVOKE ALL ON PROCEDURE public.sp_reservar_stock(uuid, jsonb)   FROM PUBLIC;
REVOKE ALL ON PROCEDURE public.sp_confirmar_reserva(uuid)       FROM PUBLIC;
REVOKE ALL ON PROCEDURE public.sp_liberar_reserva(uuid)         FROM PUBLIC;
REVOKE ALL ON FUNCTION  public.fn_product_audit()               FROM PUBLIC;
