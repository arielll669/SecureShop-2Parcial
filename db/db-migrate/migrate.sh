#!/bin/sh
# ==========================================================================
# Job de MIGRACIÓN (contenedor de un solo uso). Corre con la cuenta
# propietaria de cada BD, DESPUÉS de que se creó el esquema y el seed:
#
#   users_db   -> procedimiento sp_validar_usuario
#                 + cuenta de ejecución USERS_APP_USER (solo DML, sin DDL)
#   product_db -> reservas, auditoría, sp_validar_producto, sp_reservar_stock,
#                 sp_confirmar_reserva, sp_liberar_reserva
#                 + cuenta de ejecución PRODUCTS_APP_USER (solo DML, sin DDL)
#
# Separa roles de migración (propietario) y de ejecución (STRIDE E4,
# CWE-250). Es idempotente: puede ejecutarse en cada arranque.
# Order Service NO recibe ningún acceso a estas bases.
# ==========================================================================
set -eu

run_sql() {   # host user pass db [psql args...]
  host="$1"; user="$2"; pass="$3"; db="$4"; shift 4
  PGPASSWORD="$pass" psql -v ON_ERROR_STOP=1 -q -h "$host" -U "$user" -d "$db" "$@"
}

runtime_role_sql() {
  cat <<'EOSQL'
SELECT format('CREATE ROLE %I LOGIN', :'app_user')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') \gexec
ALTER ROLE :"app_user" WITH LOGIN PASSWORD :'app_pass'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 30;
ALTER ROLE :"app_user" SET statement_timeout = '5s';
REVOKE CONNECT ON DATABASE :"db" FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";
EOSQL
}

# ------------------------------------------------------------------ users_db
echo "== users_db: procedimientos y cuenta de ejecución =="
run_sql users-db "$USERS_DB_OWNER" "$USERS_DB_OWNER_PASSWORD" "$USERS_DB_NAME" \
  -f /migrations/users/procedures.sql
{ runtime_role_sql; cat <<'EOSQL'
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"app_user";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_user";
GRANT EXECUTE ON PROCEDURE public.sp_validar_usuario(uuid) TO :"app_user";
EOSQL
} | run_sql users-db "$USERS_DB_OWNER" "$USERS_DB_OWNER_PASSWORD" "$USERS_DB_NAME" \
      -v db="$USERS_DB_NAME" -v app_user="$USERS_APP_USER" -v app_pass="$USERS_APP_PASSWORD"

# ---------------------------------------------------------------- product_db
echo "== product_db: reservas, auditoría, procedimientos y cuenta de ejecución =="
run_sql products-db "$PRODUCTS_DB_OWNER" "$PRODUCTS_DB_OWNER_PASSWORD" "$PRODUCTS_DB_NAME" \
  -f /migrations/products/migrations.sql
{ runtime_role_sql; cat <<'EOSQL'
GRANT SELECT, INSERT, UPDATE, DELETE ON public.products, public.categories, public.product_categories TO :"app_user";
GRANT SELECT, INSERT, UPDATE ON public.stock_reservations TO :"app_user";
GRANT INSERT ON public.product_audit TO :"app_user";              -- auditoría: solo insertar
GRANT USAGE ON SEQUENCE public.product_audit_id_seq TO :"app_user";
GRANT EXECUTE ON FUNCTION  public.fn_product_audit()             TO :"app_user";
GRANT EXECUTE ON PROCEDURE public.sp_validar_producto(uuid)      TO :"app_user";
GRANT EXECUTE ON PROCEDURE public.sp_reservar_stock(uuid, jsonb) TO :"app_user";
GRANT EXECUTE ON PROCEDURE public.sp_confirmar_reserva(uuid)     TO :"app_user";
GRANT EXECUTE ON PROCEDURE public.sp_liberar_reserva(uuid)       TO :"app_user";
EOSQL
} | run_sql products-db "$PRODUCTS_DB_OWNER" "$PRODUCTS_DB_OWNER_PASSWORD" "$PRODUCTS_DB_NAME" \
      -v db="$PRODUCTS_DB_NAME" -v app_user="$PRODUCTS_APP_USER" -v app_pass="$PRODUCTS_APP_PASSWORD"

echo "Migraciones aplicadas correctamente."
