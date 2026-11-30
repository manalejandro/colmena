import { Router } from 'express';
import { z } from 'zod';
import { newId } from '../core/ids.js';
import type { ColmenaServices } from '../services.js';
import type { ColmenaRequest } from '../http/types.js';

const transactionSchema = z.object({
  account: z.string().min(4).max(64),
  amount: z.number().positive().max(1_000_000),
  currency: z.enum(['EUR', 'USD', 'GBP']).default('EUR'),
  concept: z.string().max(140).optional(),
});

const TRANSACTIONS = [
  { id: 'tx_9f31a', account: 'ES91****0001', amount: 1_250.0, currency: 'EUR', status: 'LIQUIDADA' },
  { id: 'tx_77c2b', account: 'ES76****4412', amount: 89.95, currency: 'EUR', status: 'PENDIENTE' },
  { id: 'tx_2a10d', account: 'ES12****7733', amount: 14_300.0, currency: 'EUR', status: 'REVISAR' },
];

export function coreRouter(services: ColmenaServices): Router {
  const router = Router();

  router.get('/transactions', (req, res) => {
    const typed = req as ColmenaRequest;
    res.json({
      zone: typed.colmena.context.zone,
      subject: typed.colmena.claims?.sub,
      items: TRANSACTIONS,
      total: TRANSACTIONS.length,
    });
  });

  router.post('/transactions', (req, res) => {
    const typed = req as ColmenaRequest;
    const body = transactionSchema.parse(req.body);
    const transaction = {
      id: newId('tx'),
      account: body.account,
      amount: body.amount,
      currency: body.currency,
      concept: body.concept ?? '',
      status: 'ACEPTADA',
      acceptedAt: services.clock(),
      acceptedBy: typed.colmena.claims?.sub ?? 'unknown',
    };
    services.audit.append('transaction.accepted', {
      id: transaction.id,
      amount: transaction.amount,
      currency: transaction.currency,
      subject: transaction.acceptedBy,
    });
    res.status(201).json(transaction);
  });

  return router;
}
