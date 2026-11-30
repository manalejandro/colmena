import type { RequestHandler } from 'express';

/** Cabeceras de seguridad para una API que no sirve HTML ni recursos. */
export function securityHeaders(): RequestHandler {
  return (_req, res, next) => {
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('x-frame-options', 'DENY');
    res.setHeader('referrer-policy', 'no-referrer');
    res.setHeader('content-security-policy', "default-src 'none'; frame-ancestors 'none'");
    res.setHeader('cache-control', 'no-store');
    res.setHeader('permissions-policy', 'geolocation=(), microphone=(), camera=()');
    next();
  };
}
