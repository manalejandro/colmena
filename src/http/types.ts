import type { Request } from 'express';
import type { Zone } from '../vertices/v1-isolation/isolation-manager.js';
import type { SwarmAssessment } from '../vertices/v3-defensive-ai/swarm-detector.js';
import type { TokenClaims } from '../vertices/v2-zero-trust/token-service.js';

export interface RequestContext {
  requestId: string;
  ip: string;
  subnet: string;
  asn: string;
  zone: Zone;
  mtlsVerified: boolean;
  userAgentHash: string;
  chainDepth: number;
  method: string;
  path: string;
  startedAt: number;
}

export interface ColmenaRequestState {
  context: RequestContext;
  claims?: TokenClaims;
  assessment?: SwarmAssessment;
  tarpitMs?: number;
}

export type ColmenaRequest = Request & { colmena: ColmenaRequestState };
