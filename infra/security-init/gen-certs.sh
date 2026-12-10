#!/bin/sh
# ==========================================================================
# security-init: crea una CA local de demostración y un certificado por
# componente (STRIDE S3 / T4 / I4).
#
#  /out/issuer  -> ca.key       (clave de la CA: SOLO la monta este job)
#  /out/ca      -> ca.crt       (pública: la montan todos para verificar)
#  /out/<comp>  -> server.crt + server.key (cada componente monta SOLO el suyo)
#
# Cada certificado incluye en el SAN el nombre Docker del componente, de
# modo que los clientes verifican CA *y* nombre (verify-full).
# Idempotente: reutiliza la CA y solo reemite certificados inválidos o
# que vencen en menos de 30 días. Ninguna clave va en Git ni en imágenes.
# ==========================================================================
set -eu

CA_DIR=/out/ca
ISSUER_DIR=/out/issuer
umask 077

if [ ! -s "$ISSUER_DIR/ca.key" ] || [ ! -s "$CA_DIR/ca.crt" ]; then
  echo "Creando CA local de SecureShop..."
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 825 \
    -subj "/CN=SecureShop Demo CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$ISSUER_DIR/ca.key" -out "$CA_DIR/ca.crt" 2>/dev/null
fi
chmod 600 "$ISSUER_DIR/ca.key"
chmod 644 "$CA_DIR/ca.crt"

# issue <nombre> <uid:gid> <modo-clave> <SAN>
issue() {
  name="$1"; owner="$2"; mode="$3"; san="$4"
  dir="/out/$name"
  if [ -s "$dir/server.crt" ] && [ -s "$dir/server.key" ] \
     && openssl verify -CAfile "$CA_DIR/ca.crt" "$dir/server.crt" >/dev/null 2>&1 \
     && openssl x509 -checkend 2592000 -noout -in "$dir/server.crt" >/dev/null 2>&1; then
    echo "Certificado vigente: $name"
  else
    echo "Emitiendo certificado: $name ($san)"
    openssl req -newkey rsa:2048 -nodes -sha256 -subj "/CN=$name" \
      -keyout "$dir/server.key" -out "/tmp/$name.csr" 2>/dev/null
    printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' \
      "$san" > "/tmp/$name.ext"
    openssl x509 -req -sha256 -days 365 -in "/tmp/$name.csr" \
      -CA "$CA_DIR/ca.crt" -CAkey "$ISSUER_DIR/ca.key" \
      -set_serial "0x$(openssl rand -hex 16)" \
      -extfile "/tmp/$name.ext" -out "$dir/server.crt" 2>/dev/null
  fi
  chown "$owner" "$dir/server.crt" "$dir/server.key"
  chmod 644 "$dir/server.crt"
  chmod "$mode" "$dir/server.key"
}

# Gateway (nginx master corre como root)
issue gateway         0:0         600 "DNS:localhost,DNS:gateway,IP:127.0.0.1"
# Servicios (usuarios no root de cada imagen)
issue user-service    1000:1000   400 "DNS:user-service,DNS:localhost,IP:127.0.0.1"
issue product-service 10001:10001 400 "DNS:product-service,DNS:localhost,IP:127.0.0.1"
issue order-service   10001:10001 400 "DNS:order-service,DNS:localhost,IP:127.0.0.1"
# PostgreSQL (uid 70 en imágenes alpine; exige clave 0600 del dueño)
issue users-db        70:70       600 "DNS:users-db,DNS:localhost,IP:127.0.0.1"
issue products-db     70:70       600 "DNS:products-db,DNS:localhost,IP:127.0.0.1"
issue orders-db       70:70       600 "DNS:orders-db,DNS:localhost,IP:127.0.0.1"

echo "PKI lista."
