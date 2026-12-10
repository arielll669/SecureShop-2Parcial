-- ==========================================================================
-- [SecureShop] Migración de users_db (la aplica el job db-migrate con la
-- cuenta propietaria; el servicio solo tiene EXECUTE).
--
-- sp_validar_usuario(IN id, OUT resultado):
--   comprueba que el usuario exista, esté activo, no esté eliminado y
--   devuelve sus roles vigentes. Nunca devuelve contraseña ni hash.
-- ==========================================================================

CREATE OR REPLACE PROCEDURE public.sp_validar_usuario(
    IN  p_user_id uuid,
    OUT resultado jsonb
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $procedure$
BEGIN
    SELECT jsonb_build_object(
               'userId',   u.id,
               'username', u.username,
               'activo',   true,
               'roles',    COALESCE((
                   SELECT jsonb_agg(DISTINCT r.rol)
                     FROM public.user_roles ur
                     JOIN public.roles r ON r.id = ur.role_id
                    WHERE ur.user_id = u.id
                      AND ur.estado
                      AND r.estado
                      AND r.fecha_eliminacion IS NULL
               ), '[]'::jsonb)
           )
      INTO resultado
      FROM public.users u
     WHERE u.id = p_user_id
       AND u.estado
       AND u.fecha_eliminacion IS NULL;
END;
$procedure$;

REVOKE ALL ON PROCEDURE public.sp_validar_usuario(uuid) FROM PUBLIC;
