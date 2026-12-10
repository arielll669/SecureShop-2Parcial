import { Injectable, NestMiddleware } from '@nestjs/common';

import { NextFunction, Request, Response } from 'express';

import { randomUUID } from 'node:crypto';

type RequestWithId = Request & {
  requestId?: string;
};

@Injectable()
export class RequestIdMiddleware implements NestMiddleware {
  use(req: RequestWithId, res: Response, next: NextFunction): void {
    const received = req.header('x-request-id');

    const isValid = received && /^[A-Za-z0-9._-]{1,64}$/.test(received);

    const requestId = isValid ? received : randomUUID();

    req.requestId = requestId;

    res.setHeader('X-Request-Id', requestId);

    /*
     * [SecureShop] STRIDE R4: registro estructurado con el
     * identificador de correlación. Sin cabeceras, cuerpos
     * ni query string (STRIDE I3).
     */
    const started = Date.now();
    res.on('finish', () => {
      console.log(
        JSON.stringify({
          ts: new Date().toISOString(),
          service: 'user-service',
          request_id: requestId,
          method: req.method,
          path: req.path,
          status: res.statusCode,
          duration_ms: Date.now() - started,
        }),
      );
    });

    next();
  }
}
