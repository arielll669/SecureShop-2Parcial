import {
  HttpException,
  HttpStatus,
  Injectable,
  OnModuleInit,
  UnauthorizedException,
} from '@nestjs/common';

import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import * as argon2 from 'argon2';
import { randomBytes } from 'node:crypto';
import { UsersService } from '../users/users.service.js';
import { LoginDto } from './dto/login.dto/login.dto.js';
import { JwtPayload } from './interfaces/jwt-payload/jwt-payload.interface.js';

@Injectable()
export class AuthService implements OnModuleInit {
  private dummyHash = '';

  /*
   * [SecureShop] STRIDE S1 (CWE-307): ventana de intentos fallidos
   * POR CUENTA (identificador normalizado), además del límite por IP.
   * Se cuenta también para identificadores inexistentes, para no
   * revelar qué cuentas existen. Mapa acotado en memoria.
   */
  private readonly failures = new Map<string, { count: number; first: number }>();
  private static readonly MAX_TRACKED = 10_000;

  constructor(
    private readonly usersService: UsersService,

    private readonly jwtService: JwtService,

    private readonly configService: ConfigService,
  ) {}

  async onModuleInit(): Promise<void> {
    /*
     * Hash ficticio para reducir
     * diferencias temporales entre:
     *
     * usuario inexistente
     * contraseña incorrecta.
     */
    this.dummyHash = await argon2.hash(randomBytes(32).toString('hex'), {
      type: argon2.argon2id,
    });
  }

  private accountKey(identifier: string): string {
    return identifier.trim().toLowerCase();
  }

  private assertNotLocked(key: string): void {
    const entry = this.failures.get(key);
    if (!entry) return;
    const windowMs = Number(this.configService.get('LOGIN_LOCK_WINDOW_MS') ?? 900000);
    const max = Number(this.configService.get('LOGIN_MAX_FAILED_PER_ACCOUNT') ?? 5);
    if (Date.now() - entry.first > windowMs) {
      this.failures.delete(key);
      return;
    }
    if (entry.count >= max) {
      throw new HttpException(
        'Cuenta bloqueada temporalmente por intentos fallidos',
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }
  }

  private registerFailure(key: string): void {
    const entry = this.failures.get(key);
    if (entry) {
      entry.count += 1;
      return;
    }
    if (this.failures.size >= AuthService.MAX_TRACKED) {
      const oldest = this.failures.keys().next().value;
      if (oldest !== undefined) this.failures.delete(oldest);
    }
    this.failures.set(key, { count: 1, first: Date.now() });
  }

  async login(dto: LoginDto) {
    const accountKey = this.accountKey(dto.identifier);
    this.assertNotLocked(accountKey);

    const user = await this.usersService.findForAuthentication(dto.identifier);

    /*
     * Aunque no exista el usuario,
     * ejecutamos argon2.verify()
     * contra un hash ficticio.
     */
    const hash = user?.passwordHash ?? this.dummyHash;

    const validPassword = await argon2.verify(hash, dto.password);

    if (!user || !validPassword) {
      this.registerFailure(accountKey);
      throw new UnauthorizedException('Credenciales inválidas');
    }

    this.failures.delete(accountKey);

    /*
     * IMPORTANTE:
     *
     * El JWT solamente identifica
     * al usuario.
     *
     * NO almacena roles.
     */
    const payload: JwtPayload = {
      sub: user.id,
      username: user.username,
      tokenVersion: user.tokenVersion,
      typ: 'access',
    };

    const accessToken = await this.jwtService.signAsync(payload);

    /*
     * Los roles que retornamos al cliente
     * también salen de PostgreSQL.
     */
    const currentUser = await this.usersService.findActiveWithRoles(user.id);

    const roles =
      currentUser?.userRoles

        ?.filter((userRole) => userRole.estado && userRole.role?.estado)

        .map((userRole) => userRole.role.rol) ?? [];

    return {
      accessToken,

      tokenType: 'Bearer',

      expiresIn:
        this.configService.get<number>('JWT_EXPIRES_IN_SECONDS') ?? 900,

      user: {
        id: user.id,

        username: user.username,

        email: user.email,

        roles: [...new Set(roles)],
      },
    };
  }

  async logout(userId: string): Promise<void> {
    await this.usersService.incrementTokenVersion(userId);
  }
}
