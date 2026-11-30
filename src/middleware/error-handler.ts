import type { ErrorRequestHandler, RequestHandler } from 'express';
import { ZodError } from 'zod';
import { ColmenaError } from '../core/errors.js';
import type { Logger } from '../core/logger.js';
export const notFoundHandler: RequestHandler = (req, res) => {
  res.status(404).json({
    error: 'NO_ENCONTRADO',
    code: 'NOT_FOUND',
    message: `Ruta no encontrada: ${req.method} ${req.path}`,
  });
};

export function errorHandler(logger: Logger): ErrorRequestHandler {
  return (error, req, res, next) => {
    if (res.headersSent) {
      next(error);
      return;
    }

    if (error instanceof ZodError) {
      res.status(400).json({
        error: 'VALIDACION',
        code: 'BAD_REQUEST',
        message: 'Cuerpo de la petición inválido.',
        issues: error.issues.map((issue) => ({
          path: issue.path.join('.'),
          message: issue.message,
        })),
      });
      return;
    }

    if (
      error instanceof SyntaxError &&
      'body' in error &&
      (error as SyntaxError & { status?: number }).status === 400
    ) {
      res.status(400).json({
        error: 'VALIDACION',
        code: 'BAD_JSON',
        message: 'JSON malformado en el cuerpo de la petición.',
      });
      return;
    }

    if (error instanceof ColmenaError) {
      res.status(error.status).json({
        error: 'BLOQUEO_COLMENA',
        code: error.code,
        message: error.message,
        ...(error.details ? { details: error.details } : {}),
      });
      return;
    }

    logger.error('Error no controlado', {
      path: req.path,
      method: req.method,
      message: error instanceof Error ? error.message : String(error),
      stack: error instanceof Error ? error.stack : undefined,
    });

    res.status(500).json({
      error: 'ERROR_INTERNO',
      code: 'INTERNAL_ERROR',
      message: 'Error interno del servidor.',
    });
  };
}
