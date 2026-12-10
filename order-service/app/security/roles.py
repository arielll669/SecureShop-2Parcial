"""
Matriz de autorización del Order Service, según la planificación del
grupo (sección 7). Denegación por defecto: lo que no está aquí no se
permite.

| Operación                     | ADMIN      | OPERADOR   | CLIENTE              |
|-------------------------------|------------|------------|----------------------|
| POST /orders  (crear)         | propia     | propia     | propia               |
| GET  /orders  (listar)        | todas      | todas      | solo propias (*)     |
| GET  /orders/me               | propias    | propias    | propias              |
| GET  /orders/{id}             | cualquiera | cualquiera | solo propia (404)    |

(*) Un CLIENTE que pide ?user_id de otro usuario recibe 403.

Usuarios con MÁS DE UN ROL (p. ej. CLIENTE + OPERADOR):
- Cada operación declara explícitamente sus roles; no existe un "rol
  superior" implícito.
- El dueño de una orden SIEMPRE es el usuario del token: ningún rol
  permite crear órdenes a nombre de otro.
- /orders/me filtra siempre por el usuario del token.
- Los roles se leen de users_db en cada solicitud: si ADMIN retira un
  rol, el cambio aplica de inmediato aunque el JWT siga vigente.
- La auditoría guarda TODOS los roles del actor en cada acción.
"""

ROLE_ADMIN = "ADMIN"
ROLE_OPERATOR = "OPERADOR"
ROLE_CLIENT = "CLIENTE"

ORDER_ROLES = (ROLE_ADMIN, ROLE_OPERATOR, ROLE_CLIENT)
GLOBAL_READ_ROLES = (ROLE_ADMIN, ROLE_OPERATOR)
