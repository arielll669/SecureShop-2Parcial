FROM alpine:3.20
RUN apk add --no-cache openssl
COPY init.sh gen-secrets.sh gen-certs.sh /opt/security-init/
# Quitar CRLF por si el repo se copió desde Windows
RUN sed -i 's/\r$//' /opt/security-init/*.sh
ENTRYPOINT ["sh", "/opt/security-init/init.sh"]
