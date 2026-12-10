#!/bin/sh
# Carga como variables de entorno los secretos del componente
# (/run/secureshop/secrets/<VARIABLE>) y ejecuta el proceso indicado.
# Los secretos los generó security-init; no existen en el repositorio.
set -eu
for file in /run/secureshop/secrets/*; do
  [ -f "$file" ] || continue
  name=$(basename "$file")
  case "$name" in
    *[!A-Z0-9_]*) continue ;;   # solo nombres de variable válidos
  esac
  export "$name=$(tr -d '\r\n' < "$file")"
done
exec "$@"
