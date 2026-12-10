#!/bin/sh
# ==========================================================================
# Generación automática de SECRETOS (ningún secreto vive en el repositorio).
#
# La primera vez crea valores aleatorios de 256 bits en el volumen maestro
# (solo lo monta este job). En cada arranque copia a cada componente
# ÚNICAMENTE los secretos que necesita, con el nombre de la variable de
# entorno que espera, dueño = usuario del contenedor y permiso 0400.
#
#   maestro                    -> consumidores
#   USERS_DB_PASSWORD          -> users-db, users-seed, db-migrate
#   USERS_APP_PASSWORD         -> user-service, db-migrate
#   PRODUCTS_DB_PASSWORD       -> products-db, products-init, db-migrate
#   PRODUCTS_APP_PASSWORD      -> product-service, db-migrate
#   ORDERS_DB_PASSWORD         -> orders-db
#   ORDERS_APP_PASSWORD        -> orders-db, order-service
#   JWT_SECRET                 -> user-service, users-seed
#   ORDER_TO_USERS_TOKEN       -> user-service, order-service
#   ORDER_TO_PRODUCTS_TOKEN    -> product-service, order-service
#
# Importante: los secretos se conservan con los volúmenes. Para empezar de
# cero se usa `docker compose down -v` (borra datos y secretos juntos).
# ==========================================================================
set -eu

MASTER=/out/secrets/master

for name in USERS_DB_PASSWORD USERS_APP_PASSWORD PRODUCTS_DB_PASSWORD PRODUCTS_APP_PASSWORD \
            ORDERS_DB_PASSWORD ORDERS_APP_PASSWORD JWT_SECRET \
            ORDER_TO_USERS_TOKEN ORDER_TO_PRODUCTS_TOKEN; do
  if [ ! -s "$MASTER/$name" ]; then
    openssl rand -hex 32 > "$MASTER/$name"
    echo "Secreto generado: $name"
  fi
done
chmod 600 "$MASTER"/*

# put <consumidor> <uid:gid> VARIABLE=SECRETO_MAESTRO ...
put() {
  consumer="$1"; owner="$2"; shift 2
  dir="/out/secrets/$consumer"
  rm -f "$dir"/*
  for pair in "$@"; do
    cp "$MASTER/${pair#*=}" "$dir/${pair%%=*}"
  done
  chown "$owner" "$dir"/*
  chmod 400 "$dir"/*
}

put users-db        70:70       POSTGRES_PASSWORD=USERS_DB_PASSWORD
put users-seed      1000:1000   DB_PASSWORD=USERS_DB_PASSWORD JWT_SECRET=JWT_SECRET
put user-service    1000:1000   DB_PASSWORD=USERS_APP_PASSWORD JWT_SECRET=JWT_SECRET \
                                INTERNAL_ORDER_TOKEN=ORDER_TO_USERS_TOKEN
put products-db     70:70       POSTGRES_PASSWORD=PRODUCTS_DB_PASSWORD
put products-init   10001:10001 DB_PASSWORD=PRODUCTS_DB_PASSWORD
put product-service 10001:10001 DB_PASSWORD=PRODUCTS_APP_PASSWORD \
                                INTERNAL_ORDER_TOKEN=ORDER_TO_PRODUCTS_TOKEN
put orders-db       70:70       POSTGRES_PASSWORD=ORDERS_DB_PASSWORD ORDERS_APP_PASSWORD=ORDERS_APP_PASSWORD
put order-service   10001:10001 ORDERS_DB_PASSWORD=ORDERS_APP_PASSWORD \
                                ORDER_TO_USERS_TOKEN=ORDER_TO_USERS_TOKEN \
                                ORDER_TO_PRODUCTS_TOKEN=ORDER_TO_PRODUCTS_TOKEN
put db-migrate      0:0         USERS_DB_OWNER_PASSWORD=USERS_DB_PASSWORD USERS_APP_PASSWORD=USERS_APP_PASSWORD \
                                PRODUCTS_DB_OWNER_PASSWORD=PRODUCTS_DB_PASSWORD \
                                PRODUCTS_APP_PASSWORD=PRODUCTS_APP_PASSWORD

echo "Secretos distribuidos."
