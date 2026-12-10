import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Request } from 'express';
import { createHash, timingSafeEqual } from 'node:crypto';

/*
 * [SecureShop] Autenticación de servicio a servicio (STRIDE S4 / E6).
 *
 * Solo Order Service conoce INTERNAL_ORDER_TOKEN. La comparación se
 * hace sobre hashes de igual longitud con timingSafeEqual para no
 * filtrar información por tiempo de respuesta (CWE-208).
 */
@Injectable()
export class ServiceCredentialGuard implements CanActivate {
  private readonly expected: Buffer | null;

  constructor(config: ConfigService) {
    const token = config.get<string>('INTERNAL_ORDER_TOKEN');
    this.expected = token ? createHash('sha256').update(token).digest() : null;
  }

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<Request>();
    const received = request.header('x-service-credential');

    if (!this.expected || !received) {
      throw new UnauthorizedException('Credencial de servicio requerida');
    }

    const digest = createHash('sha256').update(received).digest();

    if (!timingSafeEqual(digest, this.expected)) {
      throw new UnauthorizedException('Credencial de servicio inválida');
    }

    return true;
  }
}
