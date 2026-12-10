FROM nginx:1.27-alpine

COPY nginx.conf /etc/nginx/nginx.conf

# Quitar CRLF por si el repo se clonó en Windows
RUN sed -i 's/\r$//' /etc/nginx/nginx.conf

# Los certificados NO van en la imagen: los genera tls-init en volúmenes
#   /etc/secureshop/tls  -> server.crt / server.key del gateway
#   /etc/secureshop/ca   -> ca.crt para verificar a los microservicios

EXPOSE 8080 8443

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/health || exit 1
