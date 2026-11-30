# Arquitectura de Colmena v2.0

Documento de referencia para quien opera, audita o extiende el sistema.
Complementa al `README.md` con el detalle interno de cada vértice, sus
contratos y las decisiones que no son obvias leyendo el código.

---

## 1. Modelo de confianza

Colmena parte de tres supuestos incómodos:

1. **El enjambre ya está dentro del perímetro lógico.** Los agentes usan
   credenciales legítimas, APIs públicas y flujos válidos. La ubicación de red
   no es una frontera de confianza.
2. **La velocidad no se gana.** Un enjambre escala horizontalmente más rápido
   de lo que un equipo humano puede responder. La defensa no es ser más rápido,
   sino **cambiar la economía**: identidad cara, fricción creciente, cortes
   rápidos y reversibles.
3. **El plano de control puede estar comprometido.** Por eso el Kill Switch y
   la rotación de claves viven en un plano fuera de banda (OOB) que no depende
   de la API, del orquestador de agentes ni de sus credenciales.

### Fronteras

| Zona | Confianza | Puede hablar con |
| --- | --- | --- |
| `public` | Ninguna | `dmz` solo vía `api-gateway` |
| `dmz` | Baja | `core` solo vía `proxy-inspeccion:8443` |
| `core` | Alta, pero verificada | `core` con mTLS |
| `admin` | Fuera de banda | `core` vía `admin-oob` |
| `sandbox` | Ninguna | Solo consigo misma; sin egreso |

La tabla se materializa dos veces: en `IsolationManager` (en proceso) y en
`infra/k8s/networkpolicy.yaml` (plataforma). Si divergen, la de Kubernetes
manda en producción.

---

## 2. Flujo de una petición

```
                    ┌──────────────────────────────┐
  cliente ──TLS──▶  │  NGINX / WAF (infra/nginx)   │
                    │  · rate limit IP/ASN/token   │
                    │  · mTLS de núcleo            │
                    │  · inyecta x-colmena-*       │
                    └──────────────┬───────────────┘
                                   │
                    ┌──────────────▼───────────────┐
                    │  Express · contextMiddleware │
                    │  IP, subred, ASN, zona, UA   │
                    └──────────────┬───────────────┘
                                   │
                    ┌──────────────▼───────────────┐
                    │  colmenaGuard                │
                    │  V6 → V1 → V4 → V3 → V2      │
                    └──────────────┬───────────────┘
                                   │
              ┌────────────────────┼────────────────────┐
              ▼                    ▼                    ▼
         403/428/429           ruta válida         auditoría
         (corta aquí)          (claims)            (finish)
```

### Orden y por qué

| Paso | Vértice | Motivo del orden |
| --- | --- | --- |
| 1 | V6 Kill Switch | Si el sistema está cortado, nada más importa. Debe ser el primero y no depender de estado de sesión. |
| 2 | V1 Cuarentena | Un objetivo ya aislado no debe consumir CPU de detección ni de política. |
| 3 | V4 Cuotas | Rechazar barato antes de calcular detección y PoW. |
| 4 | V3 Enjambre | Necesita la petición normalizada (IP, subred, ASN, endpoint, UA) y puede pedir fricción. |
| 5 | V2 Política | La decisión más cara (verificación de token, scopes, MFA, zona). Solo para peticiones que han pasado lo anterior. |
| 6 | Auditoría | Se registra en `finish`, incluido el motivo de bloqueo y el tiempo en tarpit. |

---

## 3. V1 — Aislamiento

**Ficheros:** `quarantine-registry.ts`, `isolation-manager.ts`.

### Contrato

```ts
canCommunicate({ from, to, via?, port?, target? }): FlowDecision
```

- Reglas positivas explícitas (lista blanca de flujos).
- Todo lo no listado → `default-deny`.
- Si `target` está en cuarentena → denegado con `rule: 'quarantine'`.
- Si la zona de origen está aislada (`zone:<zona>`) → denegado.

### Cuarentena

`QuarantineRegistry` es un mapa `objetivo → { reason, source, expiresAt }`.
Acepta IPs, subredes, ASNs, `zone:<zona>` y nombres de sandbox. Tiene TTL y se
purga de forma perezosa en cada lectura.

**Orígenes** de cuarentena: `admin`, `swarm-detector`, `kill-switch`.

### Sandboxes

Un sandbox nace con `networkEnabled: false` y una allowlist de egreso vacía.
`checkEgress` deniega todo salvo coincidencia explícita. El TTL es obligatorio
en la práctica: un sandbox sin caducidad es deuda de seguridad.

### Decisión de diseño

La cuarentena se consulta **antes** que la política. Un atacante con un token
válido pero cuya subred ya fue aislada no debe poder seguir ejercitando el
motor de tokens. El coste de comprobar un `Map` es despreciable.

---

## 4. V2 — Confianza Cero

**Ficheros:** `token-service.ts`, `route-policies.ts`, `policy-engine.ts`.

### Tokens

Formato: `c1.<kid>.<payloadB64url>.<sigB64url>`

- `payload` = claims canónicos en JSON.
- `sig` = HMAC-SHA256 sobre `c1.<kid>.<payloadB64url>`.
- `kid` identifica la clave; la rotación crea una nueva y **invalida la
  anterior de inmediato**.
- Comparación de firmas con `timingSafeEqual`.
- TTL por defecto 300 s, máximo duro 900 s.

### Claims

```ts
{
  sub: string;          // sujeto
  role: string;
  scopes: string[];
  iat: number;          // ms
  exp: number;          // ms
  jti: string;
  mfa: boolean;
  chainDepth: number;   // profundidad de delegación
  origin: string;       // quién emitió el token
}
```

### Revocación

- **Rotación de clave:** revoca *todos* los tokens al instante. Es el mecanismo
  del Kill Switch L2.
- **Revocación por sujeto o `jti`:** lista de revocados en memoria. Para
  multi-réplica esto debe vivir en un almacén compartido (Redis, etc.).

### Política

`route-policies.ts` es el catálogo. `resolveRoutePolicy` hace coincidencia por
método y prefijo exacto. **Cualquier ruta `/api/*` sin entrada se deniega** con
`sin_politica_aplicable`.

Cada política declara: scopes, MFA, zonas permitidas y sensibilidad. El motor
comprueba además `chainDepth <= 3`: un agente no puede delegar indefinidamente
para diluir la responsabilidad.

### Equivalencia con OPA

`infra/opa/colmena.rego` reproduce el mismo contrato para despliegues con
sidecar. Si cambias una regla en TypeScript, cámbiala también allí y añade un
caso a `tests/policy-engine.test.ts`.

---

## 5. V3 — IA defensiva

**Fichero:** `swarm-detector.ts`.

No detecta "IPs malas". Detecta **coordinación**, que es lo que distingue a un
enjambre de usuarios legítimos.

### Señales

| Señal | Qué mide | Por qué importa |
| --- | --- | --- |
| Ráfaga en ventana corta | Peticiones en `windowSeconds` | Un enjambre golpea en paralelo. |
| Entropía de endpoints | Dispersión de rutas | Un escáner barre; un humano repite. |
| Subredes distintas | Diversidad de `/24` | Un enjambre distribuido rota origen. |
| ASNs distintos | Diversidad de red | Rotación de proxies/nubes. |
| Coeficiente de variación de inter-arrival | Regularidad temporal | Los bots tienen cadencia; los humanos no. |
| Ventana larga | Persistencia | Un enjambre no se cansa en 10 s. |

### Acciones

| Acción | Disparo típico | Respuesta |
| --- | --- | --- |
| `ALLOW` | Actividad normal | Pasa. |
| `MONITOR` | Señal débil | Pasa con tarpit mínimo y se registra. |
| `FRICTION` | Coordinación moderada | `428` con PoW; resuelto el reto, tarpit proporcional. |
| `ISOLATE` | Ráfaga + diversidad + persistencia | `403 ENJAMBRE_DETECTADO` y cuarentena de IP y subred. |

### Fricción, no bloqueo

`FRICTION` emite un reto PoW (`x-colmena-pow-id`, `x-colmena-pow-nonce`). La
dificultad escala con el riesgo hasta `powMaxDifficulty`. Un usuario legítimo
puede resolverlo; un enjambre que hace miles de peticiones paga un coste lineal
que destruye su ventaja.

### Aislamiento

`ISOLATE` añade a cuarentena **la IP y la subred** durante
`isolationSeconds`. La subred es deliberada: un enjambre rota IPs dentro del
mismo bloque, y aislar solo la IP es un parche de un solo uso.

### Estado

Ventanas deslizantes en memoria. Para multi-réplica, este estado debe ser
compartido (o cada réplica mantiene su propia ventana y se acepta un sesgo).
El detector expone `snapshot()` y `reset()` para operación.

---

## 6. V4 — Fricción y límites

**Ficheros:** `rate-limiter.ts`, `proof-of-work.ts`, `tarpit.ts`.

### Token bucket multinivel

Tres cubos independientes, cada uno con capacidad y recarga por segundo:

| Nivel | Clave | Capacidad | Recarga |
| --- | --- | --- | --- |
| IP | `ip:<addr>` | 20 | 5/s |
| ASN | `asn:<asn>` | 200 | 50/s |
| Token | `tok:<sha256(auth)>` | 40 | 20/s |

El coste no es uniforme: `POST /core/transactions` cuesta 10, `GET` 5,
`/auth` 2, el resto 1. Así una operación crítica agota la cuota más rápido.

### Cuota de errores 4xx

`ErrorQuota` cuenta los 4xx por IP en una ventana. Superar `maxErrors` (20)
devuelve `429 CUOTA_ERRORES_EXCEDIDA`. Objetivo: encarecer la enumeración de
rutas, IDs y estados. **Los 429 no cuentan**, para no castigar a quien ya está
siendo limitado.

### Prueba de trabajo

Reto = `sha256(challenge + nonce)` con `difficulty` ceros hexadecimales
iniciales. `solveChallenge` es la implementación de referencia para clientes y
tests. Los retos caducan y son de un solo uso.

### Tarpit

Retraso controlado (`delayMs` base) proporcional al riesgo. No bloquea el event
loop: usa `setTimeout` promisificado. Se aplica tras resolver el PoW o en
`MONITOR`, nunca antes de responder al reto.

---

## 7. V5 — Resiliencia e inmutabilidad

**Fichero:** `backup-manager.ts`.

### Regla 3-2-1-1-0

| Requisito | Implementación local | Implementación de producción |
| --- | --- | --- |
| 3 copias | versión + réplica + retención | versionado S3 + réplica + Object Lock |
| 2 medios | disco local + directorio WORM | S3 estándar + S3 STANDARD_IA |
| 1 offsite | copia marcada `offsite` | réplica en otra región |
| 1 inmutable | directorio WORM con permisos de solo lectura | Object Lock `COMPLIANCE` |
| 0 errores | verificación SHA-256 de cada fichero | verificación + métricas |

### Manifiesto

Cada copia genera un `BackupManifest` con:

- `id`, `createdAt`, `sourceDir`, `retentionDays`, `lockedUntil`.
- Lista de copias con `media`, `offsite`, `immutable` y hashes por fichero.
- Bloque `compliance` calculado, no declarado: el sistema **deriva** si cumple
  3-2-1-1-0 en lugar de confiar en una etiqueta.

### Borrado

`delete(id)` se niega mientras `lockedUntil > now`. Es el WORM simulado. En
producción lo garantiza Object Lock: ni root puede borrar antes del plazo, y
`terraform destroy` falla por diseño.

### Verificación

`verify(id)` recalcula el SHA-256 de cada fichero y compara con el manifiesto.
Cualquier discrepancia es un error de compliance. La verificación se ejecuta
tras cada copia y puede repetirse en cualquier momento desde `/admin/backup`.

---

## 8. V6 — Kill Switch

**Fichero:** `kill-switch.ts`.

### Niveles

| Nivel | Nombre | Efecto |
| --- | --- | --- |
| 0 | OPERATIVO | Sin corte. |
| 1 | CUARENTENA_QUIRURGICA | Aísla objetivos concretos (IP, subred, ASN, zona) sin parar el resto. |
| 2 | MODO_ESTATICO | Solo lectura + copia estática inmutable + sin integraciones externas. |
| 3 | AIRGAP | Corte total. Todo responde `503` salvo `/healthz`. |

### Activación

Tres vías, todas fuera del plano de control de los agentes:

1. **API OOB:** `POST /admin/killswitch/level` con `x-colmena-oob-key` y
   `confirm: "ACTIVAR"`.
2. **Fichero trigger:** el proceso sondea `COLMENA_KILLSWITCH_TRIGGER` cada
   `triggerPollMs`. Útil si la API está comprometida o inaccesible.
3. **CLI:** `npm run cli -- kill ... --file` escribe el trigger sin hablar con
   la API.

### Persistencia

El estado se escribe de forma atómica (`tmp` + `rename`) en
`COLMENA_KILLSWITCH_STATE`. Al arrancar, el proceso **re-aplica** el estado: un
reinicio no desactiva el corte.

### Desactivación

`deactivate()` limpia primero las cuarentenas cuyo `source === 'kill-switch'` y
luego vuelve a nivel 0. Las cuarentenas del detector de enjambre **no** se
borran: el enjambre puede seguir activo aunque el operador desactive el corte
manual.

### Por qué el trigger en disco

Si el enjambre compromete la API o el orquestador, la vía HTTP puede estar
caída o interceptada. Un fichero en un volumen que solo escribe la red de
operación sigue funcionando. Es deliberadamente simple: menos superficie, menos
dependencias, menos formas de fallar.

---

## 9. Auditoría

**Fichero:** `core/audit-log.ts`.

Cada entrada:

```ts
{
  seq: number;
  ts: number;
  type: string;
  source: string;
  data: unknown;
  prevHash: string;
  hash: string;   // sha256(canonical({seq, ts, type, source, data, prevHash}))
}
```

- **Append-only:** se escribe con `appendFileSync`; no hay API de borrado.
- **Encadenada:** `prevHash` enlaza con la entrada anterior. Alterar una entrada
  invalida todas las siguientes.
- **Canónica:** el JSON se serializa con claves ordenadas para que el hash sea
  reproducible entre procesos.
- **Verificable:** `verify()` recorre la cadena y devuelve el primer `seq`
  corrupto.

Esto no sustituye a un ledger externo. Su función es hacer **detectable** la
manipulación local y dar evidencia ordenada a un SIEM.

---

## 10. Decisiones y compromisos

| Decisión | Alternativa descartada | Motivo |
| --- | --- | --- |
| HMAC propio en vez de JWT/JOSE | `jsonwebtoken` | Menos dependencias, formato explícito, control total de la rotación y del TTL. |
| Estado en memoria | Redis desde el día 1 | Simplicidad y determinismo en tests. La interfaz está aislada para sustituirlo. |
| Cuarentena por subred además de IP | Solo IP | Un enjambre rota IPs dentro del mismo bloque. |
| Fricción antes que 403 | Bloqueo binario | El 403 confirma al atacante que fue detectado; la fricción no. |
| Trigger en fichero | Solo API OOB | La API puede estar comprometida o caída. |
| WORM simulado | Solo documentación | Permite probar la lógica de retención sin AWS. |

### Qué falta para producción real

- Sustituir el almacén en memoria por Redis/etcd para multi-réplica.
- Emitir tokens desde un IdP real con FIDO2/WebAuthn.
- Mover la auditoría a un almacén inmutable externo (S3 Object Lock, ledger).
- Integrar PoW con el WAF (hoy es de aplicación).
- Añadir observabilidad (OpenTelemetry) y alertas de burn rate.
- Pruebas de carga del detector con tráfico realista.
