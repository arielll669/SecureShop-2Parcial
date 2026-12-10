import {
  Controller,
  Get,
  NotFoundException,
  Param,
  ParseUUIDPipe,
  UseGuards,
} from '@nestjs/common';
import { SkipThrottle } from '@nestjs/throttler';
import { DataSource } from 'typeorm';
import { Public } from '../auth/decorators/public/public.decorator.js';
import { ServiceCredentialGuard } from './service-credential.guard.js';

/*
 * [SecureShop] Ruta INTERNA (el API Gateway la bloquea).
 *
 * Order Service valida aquí que el usuario de la orden exista, esté
 * activo y con roles vigentes. La validación se hace en users_db con el
 * procedimiento almacenado sp_validar_usuario, invocado con CALL y
 * parámetro enlazado ($1), nunca concatenado (CWE-89).
 *
 * No usa JWT de usuario (@Public) porque la llama un servicio: se
 * protege con la credencial técnica de Order Service.
 */
@Public()
@SkipThrottle()
@UseGuards(ServiceCredentialGuard)
@Controller('internal/users')
export class InternalUsersController {
  constructor(private readonly dataSource: DataSource) {}

  @Get(':id/validacion')
  async validate(
    @Param('id', new ParseUUIDPipe({ version: '4' }))
    id: string,
  ) {
    const rows: Array<{ resultado: unknown }> = await this.dataSource.query(
      'CALL public.sp_validar_usuario($1, NULL)',
      [id],
    );

    const resultado = rows?.[0]?.resultado;

    if (!resultado) {
      throw new NotFoundException('Usuario inexistente o inactivo');
    }

    return resultado;
  }
}
