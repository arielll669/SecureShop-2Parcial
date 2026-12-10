#!/bin/sh
# security-init: job de un solo uso que prepara los secretos y la PKI local.
set -eu
sh /opt/security-init/gen-secrets.sh
sh /opt/security-init/gen-certs.sh
