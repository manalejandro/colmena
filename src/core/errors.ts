export class ColmenaError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(
    status: number,
    code: string,
    message: string,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = 'ColmenaError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function badRequest(message: string, details?: Record<string, unknown>): ColmenaError {
  return new ColmenaError(400, 'BAD_REQUEST', message, details);
}

export function unauthorized(message = 'Credenciales ausentes o inválidas.'): ColmenaError {
  return new ColmenaError(401, 'UNAUTHORIZED', message);
}

export function forbidden(message = 'Acción no permitida por la política Colmena.'): ColmenaError {
  return new ColmenaError(403, 'FORBIDDEN', message);
}

export function notFound(message = 'Recurso no encontrado.'): ColmenaError {
  return new ColmenaError(404, 'NOT_FOUND', message);
}

export function conflict(message: string, details?: Record<string, unknown>): ColmenaError {
  return new ColmenaError(409, 'CONFLICT', message, details);
}
