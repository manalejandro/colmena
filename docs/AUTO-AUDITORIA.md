# Auto-auditoría FASE 4 — Verificación contra enjambres

Comprobación exigida por la especificación antes de dar el sistema por
terminado. Cada casilla incluye **evidencia verificable**, no una afirmación.

---

## ✅ ¿Puede un enjambre saltar de la zona pública al núcleo sin pasar por un proxy autenticado?

**NO.**

### Evidencia

| Capa | Fichero | Qué lo impide |
| --- | --- | --- |
| Aplicación | `src/vertices/v1-isolation/isolation-manager.ts` | No existe regla `public → core`. `canCommunicate` devuelve `default-deny`. El único camino es `public → dmz` vía `api-gateway` y `dmz → core` vía `proxy-inspeccion:8443`. |
| Aplicación | `src/vertices/v2-zero-trust/route-policies.ts` | `/api/v1/core/*` exige zona `dmz`, mTLS verificado, MFA y scope de núcleo. La zona la inyecta la pasarela, no el cliente. |
| Middleware | `src/middleware/colmena-guard.ts` | El guardián aplica V1 (cuarentena) y V2 (política) antes de llegar a la ruta. |
| Red | `infra/k8s/networkpolicy.yaml` | `colmena-default-deny` cierra el namespace del núcleo. `colmena-aislamiento-nucleo` solo acepta ingreso desde `zone: dmz` con `role: proxy-inspeccion` por 8443. |
| Borde | `infra/nginx/colmena.conf` | `/api/v1/core/` exige `ssl_client_verify = SUCCESS`; sin certificado responde `403`. |

### Pruebas

```bash
npm run cli -- flow --from public --to core
# { "allowed": false, "rule": "default-deny", ... }

npm test -- tests/isolation.test.ts tests/policy-engine.test.ts
```

---

## ✅ ¿Existen credenciales estáticas o sin caducidad rápida?

**NO** en el camino de autenticación de la aplicación.

### Evidencia

| Aspecto | Implementación |
| --- | --- |
| Formato | Tokens HMAC con `iat`/`exp` explícitos (`src/vertices/v2-zero-trust/token-service.ts`). |
| TTL por defecto | 300 s. |
| TTL máximo | **900 s, límite duro**. `loadConfig` lanza error si se configura más (`src/config.ts`). |
| Caducidad | `policy-engine.ts` rechaza `exp <= now`. |
| Rotación | `rotateKeys()` invalida al instante todos los tokens anteriores. |
| Revocación | Por sujeto (`revokeSubject`) y por `jti` (`revokeToken`). |
| Secretos de arranque | En producción `COLMENA_TOKEN_SECRET` y `COLMENA_OOB_SECRET` son obligatorios (≥ 16 caracteres) o el proceso no arranca. |
| Modo demo | Solo activo fuera de producción; en producción se fuerza `false` y se advierte si se intenta. |

### Matices honestos

- El **secreto OOB** es estático por diseño: es la raíz de confianza fuera de
  banda. Debe rotarse por procedimiento (PB-06) y almacenarse en un gestor de
  secretos, no en el repositorio.
- El **secreto de pasarela** también es estático; se inyecta desde un Secret de
  Kubernetes (`infra/nginx/colmena.conf` usa el marcador
  `__COLMENA_GATEWAY_SECRET__`).
- Los tokens de demostración (`POST /api/v1/auth/token`) solo existen en modo
  demo y emiten TTL de 120 s con el único scope `public:stats:read`.

### Pruebas

```bash
npm test -- tests/token-service.test.ts tests/policy-engine.test.ts
```

---

## ✅ ¿Existe fricción automática ante peticiones masivas distribuidas?

**SÍ.**

### Evidencia

| Mecanismo | Fichero | Comportamiento |
| --- | --- | --- |
| Detección de coordinación | `src/vertices/v3-defensive-ai/swarm-detector.ts` | Combina ráfaga, entropía de endpoints, subredes distintas, ASN distintos, cadencia (CV) y ventana larga. No depende de una sola IP. |
| Acción `MONITOR` | `colmena-guard.ts` | Tarpit mínimo y registro. |
| Acción `FRICTION` | `colmena-guard.ts` | Responde `428` con reto PoW de dificultad creciente; al resolverlo aplica tarpit proporcional. |
| Acción `ISOLATE` | `colmena-guard.ts` | `403 ENJAMBRE_DETECTADO` y cuarentena de **IP y subred** durante `isolationSeconds`. |
| Límites multinivel | `src/vertices/v4-friction/rate-limiter.ts` | Token bucket por IP, ASN y token, con coste distinto por ruta. |
| Cuota de errores | `src/vertices/v4-friction/rate-limiter.ts` | Bloquea enumeración tras 20 errores 4xx por IP en 60 s. |
| Borde NGINX | `infra/nginx/colmena.conf` | `limit_req` por IP, token y ASN; bots triviales reciben `429` con `Retry-After`, no `403`. |
| Borde Cloudflare | `infra/terraform/cloudflare.tf` | Rate limiting IP/token/ASN, fricción 429, mTLS de núcleo, cabeceras, fallback estático y deny-by-default. |

### Pruebas

```bash
npm test -- tests/swarm-detector.test.ts tests/friction.test.ts
npm run demo   # sección [6]: enjambre multi-subred → ISOLATE
```

---

## ✅ ¿Existe un Kill Switch fuera de banda que no dependa de la propia IA atacada?

**SÍ.**

### Evidencia

| Vía | Dónde | Independencia |
| --- | --- | --- |
| API OOB | `POST /admin/killswitch/level` con `x-colmena-oob-key` | Secreto distinto del de los agentes; el middleware `oob-guard.ts` lo exige antes de tocar el Kill Switch. |
| Fichero trigger | `COLMENA_KILLSWITCH_TRIGGER`, sondeado por `kill-switch.ts` | No requiere API, ni orquestador, ni credenciales de agente. Solo escritura en el volumen de operación. |
| CLI | `npm run cli -- kill ... --file` | Escribe el trigger directamente en disco. |
| Scripts | `scripts/waf_enable_static_fallback.sh --trigger-only` | Funciona con la API caída o comprometida. |
| Red | `infra/nginx/colmena.conf` | `/admin/` solo existe en el listener `9443`, restringido a `10.99.0.0/24` y mTLS estricto; el listener público devuelve `404`. |
| Plataforma | `infra/k8s/networkpolicy.yaml` | Namespace `colmena-oob` separado, sin acceso desde DMZ ni sandboxes. |

### Persistencia y reversibilidad

- El estado se guarda de forma atómica y **se re-aplica al arrancar**: reiniciar
  no desactiva el corte.
- Niveles 1, 2 y 3 con impacto creciente; L2 y L3 son los que usa la spec.
- `deactivate` limpia solo las cuarentenas de origen `kill-switch`; las del
  detector de enjambre se mantienen.

### Pruebas

```bash
npm test -- tests/kill-switch.test.ts
npm run demo   # sección [9]: L2 bloquea escritura y rota claves
```

---

## Resumen

| Pregunta | Respuesta | Evidencia principal |
| --- | --- | --- |
| ¿Salto público → núcleo sin proxy? | **NO** | V1 + V2 + NetworkPolicy + NGINX mTLS |
| ¿Credenciales estáticas o sin caducidad? | **NO** | Tokens HMAC ≤ 900 s, rotación y revocación |
| ¿Fricción automática distribuida? | **SÍ** | V3 + V4 + NGINX/Cloudflare rate limiting |
| ¿Kill Switch fuera de banda? | **SÍ** | OOB API + trigger en disco + listener 9443 aislado |

## Riesgos residuales aceptados

Estos puntos no invalidan la auditoría, pero deben conocerse:

1. **Estado en memoria.** El detector, las cuotas y las revocaciones no se
   comparten entre réplicas. En multi-réplica hay que externalizarlos.
2. **WORM simulado.** La inmutabilidad local es lógica (rechazo de borrado); la
   garantía criptográfica real la aporta S3 Object Lock (`infra/terraform`).
3. **mTLS delegado.** Cloudflare o NGINX validan el certificado y la aplicación
   confía en la cabecera de la pasarela. Si la pasarela se compromete, la
   confianza se rompe; por eso el secreto de pasarela debe rotarse y el acceso
   al borde debe auditarse.
4. **Auditoría local.** La cadena detecta manipulación, pero no impide el
   borrado del fichero completo. En producción debe replicarse a un almacén
   inmutable externo.
