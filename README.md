# ⬡ Colmena

**Defensa hexagonal contra enjambres de agentes de IA autónomos.**

**Licencia:** MIT.

Colmena no intenta ganar una carrera de velocidad contra un enjambre. Cambia la
economía del ataque: aísla, exige identidad criptográfica, detecta coordinación,
introduce fricción y conserva la capacidad de cortar el sistema fuera de banda.

Este repositorio es una **implementación de referencia** de los seis vértices
de Colmena. Incluye una API HTTP, una CLI de operación, tests deterministas, una
demostración end-to-end y artefactos de infraestructura para Kubernetes, NGINX,
OPA, AWS y Cloudflare.

> La intención es que el diseño sea fácil de leer, ejecutar y adaptar. No es un
> producto llave en mano: las decisiones de despliegue, las claves reales y los
> proveedores externos quedan en manos de quien opera el sistema.

---

## Arranque rápido

Requisitos: **Node.js ≥ 20** y npm.

```bash
npm install
cp .env.example .env          # ajusta secretos
npm run dev                   # API en http://127.0.0.1:8443
```

Comprobación completa:

```bash
npm run typecheck             # TypeScript estricto
npm test                      # 58 tests
npm run build                 # compila a dist/
npm run demo                  # recorrido de los 6 vértices
npm run cli -- status         # estado consolidado del hexágono
```

En `development` y `test` los secretos que falten se generan aleatoriamente y
`COLMENA_DEMO_MODE` está activo por defecto. En `production` el proceso **se
niega a arrancar** sin `COLMENA_TOKEN_SECRET` y `COLMENA_OOB_SECRET` (mínimo 16
caracteres), y el modo demo se desactiva.

---

## Qué hay dentro

| Pieza | Para qué sirve |
| --- | --- |
| `src/` | Implementación de los seis vértices, API HTTP, middleware y CLI. |
| `tests/` | Pruebas deterministas con `FakeClock` y `silentLogger`. |
| `infra/` | Kubernetes, OPA, NGINX, Terraform AWS y Terraform Cloudflare. |
| `docs/` | Arquitectura, playbooks de operación y auto-auditoría. |
| `scripts/` | Demostración y procedimientos fuera de banda. |

---

## Los seis vértices

| Vértice | Principio | Implementación |
| --- | --- | --- |
| **V1 Aislamiento** | La capa pública nunca alcanza el núcleo sin un proxy autenticado. Microsegmentación deny-by-default. | `src/vertices/v1-isolation/` |
| **V2 Confianza Cero** | Nada es de confianza por estar dentro. mTLS, tokens efímeros (≤ 900 s), MFA, scopes mínimos, delegación ≤ 3. | `src/vertices/v2-zero-trust/` |
| **V3 IA Defensiva** | Detección de coordinación, no de IPs sueltas: ráfagas, entropía, subredes/ASN, cadencia. | `src/vertices/v3-defensive-ai/` |
| **V4 Fricción y Límites** | No se bloquea de inmediato: se encarece. Token bucket multinivel, cuota de errores, PoW y tarpit. | `src/vertices/v4-friction/` |
| **V5 Resiliencia** | 3-2-1-1-0: tres copias, dos medios, una offsite, una inmutable, cero errores de verificación. | `src/vertices/v5-resilience/` |
| **V6 Kill Switch** | Corte por niveles desde un plano fuera de banda, independiente del plano de control de los agentes. | `src/vertices/v6-kill-switch/` |

> Los identificadores `V1`–`V6` nombran los vértices de la arquitectura.

### Orden de aplicación por petición

`colmena-guard.ts` evalúa siempre en este orden, y **corta en el primer veto**:

```
V6 Kill Switch → V1 Cuarentena → V4 Cuotas → V3 Enjambre/Fricción → V2 Política → ruta
```

Cada petición termina en la auditoría append-only, incluso las bloqueadas.

---

## API

### Público / DMZ

| Método | Ruta | Requisitos |
| --- | --- | --- |
| `GET` | `/healthz` | Ninguno. Único endpoint que no pasa por el guardián. |
| `GET` | `/api/v1/public/stats` | mTLS + token con `public:stats:read`, zona `public` o `dmz`. |
| `GET` | `/api/v1/public/status` | mTLS + token con `public:stats:read`. |
| `POST` | `/api/v1/auth/token` | **Solo en modo demo**. Emite token de la capa pública. |

### Núcleo (solo DMZ + mTLS + MFA)

| Método | Ruta | Requisitos |
| --- | --- | --- |
| `GET` | `/api/v1/core/transactions` | `core:transactions:read`, MFA, zona `dmz`. |
| `POST` | `/api/v1/core/transactions` | `core:transactions:write`, MFA, zona `dmz`. |

### Administración (plano OOB)

Todas exigen la cabecera `x-colmena-oob-key` con el secreto fuera de banda.
Sin ella: `401 OOB_REQUERIDO`.

| Grupo | Rutas |
| --- | --- |
| Estado | `GET /admin/status`, `GET /admin/swarm`, `GET /admin/isolation` |
| Kill Switch | `GET /admin/killswitch`, `POST /admin/killswitch/level`, `POST /admin/killswitch/deactivate` |
| Tokens | `POST /admin/tokens`, `POST /admin/tokens/rotate`, `POST /admin/tokens/revoke`, `POST /admin/tokens/introspect` |
| Backups | `POST /admin/backup/run`, `GET /admin/backup`, `POST /admin/backup/prune`, `DELETE /admin/backup/:id` |
| Auditoría | `GET /admin/audit`, `GET /admin/audit/verify` |
| Aislamiento | `POST /admin/isolation/check`, `POST /admin/isolation/sandbox`, `POST /admin/isolation/sandbox/:id/egress`, `POST /admin/isolation/quarantine`, `DELETE /admin/isolation/quarantine/:target` |
| Simulación | `POST /admin/swarm/simulate`, `POST /admin/swarm/reset`, `POST /admin/sandbox/self-test` |

### Cabeceras del contrato de pasarela

La API **no confía** en el cliente. En producción solo acepta estas cabeceras
si vienen firmadas por la pasarela (`x-colmena-gateway` = `COLMENA_GATEWAY_SECRET`):

| Cabecera | Significado |
| --- | --- |
| `x-colmena-zone` | Zona lógica (`public`, `dmz`, `core`, `admin`). |
| `x-colmena-mtls` | `true` si el certificado de cliente fue verificado. |
| `x-colmena-asn` | ASN de origen, calculado por la pasarela. |
| `x-colmena-gateway` | Secreto compartido con la pasarela. |

En modo demo, `x-colmena-zone` y `x-colmena-mtls` se aceptan directamente para
poder probar la API sin desplegar NGINX.

---

## CLI de operación

```bash
npm run cli -- status
npm run cli -- token --subject svc-nucleo --role servicio \
  --scope core:transactions:read --mfa --ttl 300
npm run cli -- audit
npm run cli -- backup
npm run cli -- simulate --requests 80 --subnets 20
npm run cli -- flow --from public --to core
npm run cli -- kill --level 2 --reason "enjambre activo" \
  --oob "$COLMENA_OOB_SECRET"
npm run cli -- kill --level 2 --reason "enjambre activo" --oob "$COLMENA_OOB_SECRET" --file
```

`--file` escribe el trigger en disco en lugar de aplicar el corte en el proceso
actual: el servicio en ejecución lo detecta en el siguiente sondeo
(`COLMENA_TRIGGER_POLL_MS`).

---

## Scripts fuera de banda

Los dos procedimientos críticos están implementados como scripts ejecutables y
**no dependen del plano de control de los agentes**:

```bash
# Paso 1 del Kill Switch L2: rota la clave de firma y revoca todas las sesiones.
COLMENA_OOB_SECRET=... ./scripts/rotate_jwt_signing_keys.sh --force

# Paso 2: congela escrituras y sirve la copia estática inmutable.
COLMENA_OOB_SECRET=... ./scripts/waf_enable_static_fallback.sh

# Si la API no es alcanzable, escribe el trigger OOB en disco:
./scripts/waf_enable_static_fallback.sh --trigger-only
```

Ambos soportan `--dry-run`. El primero acepta `--force` por compatibilidad con
los playbooks: en Colmena la rotación **siempre** es forzosa e inmediata.

---

## Configuración

Todas las variables están documentadas en `.env.example`. Estas son las
principales:

| Variable | Por defecto | Efecto |
| --- | --- | --- |
| `COLMENA_ENV` | `development` | `development`, `test` o `production`. |
| `COLMENA_PORT` | `8443` | Puerto HTTP. |
| `COLMENA_DEMO_MODE` | `true` salvo producción | Confía en cabeceras `x-colmena-*`. **Nunca en producción.** |
| `COLMENA_TOKEN_TTL_SECONDS` | `300` | TTL de tokens emitidos. |
| `COLMENA_TOKEN_MAX_TTL_SECONDS` | `900` | Límite duro; el proceso rechaza valores superiores. |
| `COLMENA_OOB_SECRET` | aleatorio en dev | Secreto del plano fuera de banda. |
| `COLMENA_GATEWAY_SECRET` | vacío | Secreto compartido con la pasarela. |
| `COLMENA_SWARM_MAX_BURST` | `50` | Umbral de ráfaga en ventana rápida. |
| `COLMENA_SWARM_SUBNET_THRESHOLD` | `15` | Subredes distintas que disparan cuarentena. |
| `COLMENA_POW_DIFFICULTY` | `3` | Dificultad base de la prueba de trabajo. |
| `COLMENA_BACKUP_RETENTION_DAYS` | `30` | Retención WORM de las copias. |

---

## Infraestructura

`infra/` contiene la capa de plataforma que aterriza los mismos contratos:

- `infra/k8s/networkpolicy.yaml` — V1: deny-by-default, núcleo solo por proxy
  de inspección, sandboxes sin egreso a Internet.
- `infra/opa/colmena.rego` — V2: política equivalente al motor local.
- `infra/nginx/colmena.conf` — V4 + V6: rate limiting, fricción 429, mTLS y
  fallback estático; `/admin/` solo existe en el listener OOB `9443`.
- `infra/terraform/cloudflare.tf` — V4 + V6: rate limiting IP/token/ASN,
  fricción 429, mTLS de núcleo, cabeceras de seguridad, fallback estático L2 y
  deny-by-default en el borde.
- `infra/terraform/worm.tf` — V5: S3 Object Lock en `COMPLIANCE`, réplica
  offsite y rol de backup sin permisos de borrado.

El proveedor Cloudflare toma el token de `CLOUDFLARE_API_TOKEN`. Los IDs de
cuenta y zona se pasan como variables no secretas (`TF_VAR_cloudflare_account_id`
y `TF_VAR_cloudflare_zone_id`) o se descubren por nombre. La zona DNS
(`cloudflare_zone_name`) y el hostname público (`cloudflare_hostname`) son
variables distintas; nunca se versionan credenciales. Consulta `infra/README.md`
para los comandos de validación y el contrato de mTLS/fallback.

---

## Tests

```bash
npm test
```

Cobertura por vértice:

| Fichero | Qué prueba |
| --- | --- |
| `tests/token-service.test.ts` | TTL, firma, manipulación, rotación y revocación. |
| `tests/policy-engine.test.ts` | mTLS, MFA, scopes, zonas, delegación y deny-by-default. |
| `tests/swarm-detector.test.ts` | Ráfagas, entropía, subredes/ASN y transiciones de acción. |
| `tests/friction.test.ts` | Token bucket, cuota de errores, PoW y tarpit. |
| `tests/isolation.test.ts` | Flujos permitidos/denegados y cuarentena. |
| `tests/kill-switch.test.ts` | Niveles, persistencia, trigger OOB y desactivación. |
| `tests/backup.test.ts` | 3-2-1-1-0, WORM, verificación y prune. |
| `tests/audit-log.test.ts` | Cadena SHA-256, manipulación y verificación. |
| `tests/api.test.ts` | End-to-end HTTP de los seis vértices. |

Los tests usan `FakeClock` y `silentLogger`: son deterministas y no dependen de
la hora real ni de la red.

---

## Documentación

- `docs/ARQUITECTURA.md` — modelo de confianza, flujo de una petición y detalle
  de cada vértice.
- `docs/PLAYBOOKS.md` — procedimientos de operación para incidentes, rotación,
  backups y Kill Switch.
- `docs/AUTO-AUDITORIA.md` — evidencias verificables de las garantías del
  sistema.
- `infra/README.md` — inventario de infraestructura y validación local.

---

## Estructura

```
src/
  config.ts                 Configuración tipada y validada
  app.ts / index.ts         Composición HTTP y arranque
  cli.ts                    CLI de operación
  services.ts               Construcción e interconexión de los vértices
  core/                     Reloj, logger, hash, IDs, auditoría, hexágono
  http/                     Contexto de petición y tipos
  middleware/               Guardián, OOB, cabeceras, errores
  routes/                   health, public, core, auth, admin
  vertices/                 V1..V6
scripts/
  demo.ts                   Demostración end-to-end
  rotate_jwt_signing_keys.sh
  waf_enable_static_fallback.sh
infra/                      K8s, OPA, NGINX, Terraform
docs/                       Arquitectura y playbooks
data/                       Datos de ejemplo
tests/                      Vitest
```

---

## Principios de diseño

1. **Deny-by-default.** Sin política aplicable no hay acceso.
2. **Identidad, no ubicación.** Estar dentro de la red no otorga confianza.
3. **Fricción antes que bloqueo.** El 429 y el PoW cuestan más que un 403 seco
   y no regalan al atacante una señal binaria.
4. **Auditoría append-only.** Cada entrada encadena el hash de la anterior.
5. **Corte fuera de banda.** El Kill Switch no depende de la API que protege.
6. **Inmutabilidad verificable.** Las copias se firman, se cifran y se verifican.

---

## Limitaciones conocidas

- El WORM, el mTLS y el PoW son **implementaciones locales de referencia**. En
  producción se apoyan en S3 Object Lock, una CA real y el borde
  Cloudflare/NGINX. Terraform cubre los controles de borde documentados; el PoW
  de aplicación no se implementa en Terraform.
- La auditoría es un fichero encadenado, no un ledger distribuido. Para
  multi-réplica hace falta un servicio de logs inmutable externo.
- El modo demo confía en cabeceras de pasarela; está desactivado en producción.
- El despliegue real necesita credenciales y una revisión de capacidad de los
  proveedores externos. Los tests y `terraform validate` no sustituyen un
  `plan`/`apply` controlado.

---

## Licencia

MIT. Consulta el fichero `LICENSE` para el texto completo.
