# Playbooks de operación — Colmena v2.0

Procedimientos para las situaciones que el sistema está diseñado para
provocar. Cada playbook es ejecutable: comandos reales, criterios de decisión y
verificación posterior. No hay pasos "consultar con el equipo" sin dueño.

---

## 0. Convenciones

### Variables de entorno del operador

```bash
export COLMENA_URL="https://colmena.interno:8443"
export COLMENA_OOB_SECRET="..."        # secreto fuera de banda
export COLMENA_OOB_HEADER="x-colmena-oob-key"
```

### Cabecera OOB

Toda llamada a `/admin/*` lleva `x-colmena-oob-key`. Sin ella la API responde
`401 OOB_REQUERIDO` y **no** ejecuta la acción.

```bash
oob() {
  curl -fsS --max-time 10 \
    -H "${COLMENA_OOB_HEADER}: ${COLMENA_OOB_SECRET}" \
    -H 'content-type: application/json' "$@"
}
```

### Niveles de severidad

| Nivel | Significado | Tiempo de respuesta |
| --- | --- | --- |
| **SEV-1** | Núcleo transaccional comprometido o datos en riesgo. | Inmediato. |
| **SEV-2** | Enjambre activo con impacto en disponibilidad o integridad. | < 15 min. |
| **SEV-3** | Actividad coordinada contenida o intento fallido. | < 1 h. |
| **SEV-4** | Anomalía sin impacto confirmado. | Siguiente turno. |

### Regla de oro

**Primero se contiene, luego se investiga.** En un enjambre, cada minuto de
análisis sin contención es capacidad de ataque gratuita. La evidencia ya está
en la auditoría append-only: no hace falta preservarla a mano antes de cortar.

---

## PB-01 — Enjambre detectado (V3)

### Señales

- `GET /admin/status` → `swarm.last.action` es `FRICTION` o `ISOLATE`.
- Aumento de `429`, `428` o `403 ENJAMBRE_DETECTADO` en la auditoría.
- Alerta de latencia o de cuota de errores.

### Diagnóstico (2 minutos)

```bash
# Estado del detector y última evaluación
oob "$COLMENA_URL/admin/swarm" | jq

# Cuarentenas activas y su origen
oob "$COLMENA_URL/admin/isolation" | jq '.quarantine'

# Últimas peticiones bloqueadas
oob "$COLMENA_URL/admin/audit?limit=100" \
  | jq '.entries[] | select(.data.status >= 400) | {ts, type, data}'
```

Interpreta:

| Observación | Lectura |
| --- | --- |
| `action: FRICTION`, riesgo medio, subredes pocas | Enjambre pequeño o bot torpe. Deja que la fricción trabaje. |
| `action: ISOLATE`, muchas subredes/ASN | Enjambre distribuido. Contención en curso. |
| Cuarentenas con `source: swarm-detector` creciendo | El aislamiento automático funciona; no intervengas aún. |
| Cuarentenas sin crecer pero tráfico alto | El enjambre rota más rápido que el detector. Sube a PB-02/L2. |

### Acción

1. **No desactives el detector.** La fricción es la respuesta correcta para
   `FRICTION`; bloquea más si cortas.
2. Si el aislamiento automático contiene el ataque, **observa 10 minutos** y
   confirma que la cuarentena se renueva.
3. Si el enjambre supera el aislamiento (tráfico sostenido, error rate alto):

   ```bash
   # Aísla la zona pública manteniendo el núcleo operativo
   oob -X POST "$COLMENA_URL/admin/killswitch/level" -d '{
     "level": 1,
     "reason": "PB-01: enjambre supera el aislamiento automático",
     "targets": ["zone:public"],
     "confirm": "ACTIVAR"
   }'
   ```

4. Si hay indicios de acceso al núcleo → **PB-03 (L2/L3)**.

### Verificación

```bash
oob "$COLMENA_URL/admin/status" | jq '{
  level: .killSwitch.level,
  action: .swarm.last.action,
  quarantined: (.quarantine | length),
  blocked: .audit.valid
}'
```

Criterio de cierre: 30 minutos sin nuevas cuarentenas y `swarm.last.action`
vuelve a `ALLOW` o `MONITOR`.

### Post-incidente

- Exporta las entradas de auditoría del periodo.
- Identifica las subredes/ASN implicados y valora bloqueo permanente en el WAF.
- Ajusta umbrales **solo** con evidencia: bajar `subnetThreshold` sin datos
  produce falsos positivos contra usuarios móviles.

---

## PB-02 — Token comprometido o sospecha de credencial

### Señales

- Uso de un token desde una zona o ASN incoherente.
- `auth.failed` repetido con el mismo `jti` o sujeto.
- Un token aparece en logs, repositorio o conversación.

### Diagnóstico

```bash
# Inspecciona el token sin ejecutarlo
oob -X POST "$COLMENA_URL/admin/tokens/introspect" \
  -d '{"token":"c1...."}' | jq

# Busca su actividad
oob "$COLMENA_URL/admin/audit?limit=500" \
  | jq --arg sub "svc-nucleo" '.entries[] | select(.data.subject == $sub)'
```

### Acción según alcance

| Caso | Acción |
| --- | --- |
| Un token concreto | `POST /admin/tokens/revoke` con `jti`. |
| Un sujeto entero | `POST /admin/tokens/revoke` con `subject`. |
| Toda la flota / no sabes el alcance | **Rotación de clave** (revoca todo). |

```bash
# Revocación quirúrgica
oob -X POST "$COLMENA_URL/admin/tokens/revoke" \
  -d '{"subject":"svc-nucleo"}'

# Revocación total: rota la clave de firma
COLMENA_OOB_SECRET="$COLMENA_OOB_SECRET" \
  ./scripts/rotate_jwt_signing_keys.sh --force
```

La rotación **no requiere reinicio**: el `kid` activo cambia y todos los tokens
anteriores dejan de verificar.

### Verificación

```bash
oob -X POST "$COLMENA_URL/admin/tokens/introspect" \
  -d '{"token":"<token-antiguo>"}' | jq '.valid'   # debe ser false
```

### Post-incidente

- Revisa cómo se emitió el token (`origin` en los claims).
- Si se emitió desde `admin-oob`, revisa el acceso al plano OOB.
- Añade el `jti` comprometido a la lista de denegación permanente si el sistema
  lo soporta en tu despliegue.

---

## PB-03 — Activación del Kill Switch

### Antes de cortar: elige el nivel mínimo suficiente

| Situación | Nivel | Qué conserva |
| --- | --- | --- |
| Un objetivo concreto (IP, subred, ASN, zona) | **1** | Todo lo demás operativo. |
| Integridad en duda, escrituras no confiables | **2** | Lectura y copia estática. |
| Núcleo comprometido, datos exfiltrados o en riesgo | **3** | Solo `/healthz`. |

**No empieces por L3.** Un airgap total es un incidente de disponibilidad y
debe justificarse. Si dudas entre L2 y L3, elige L2 y escala.

### Nivel 1 — Cuarentena quirúrgica

```bash
oob -X POST "$COLMENA_URL/admin/killswitch/level" -d '{
  "level": 1,
  "reason": "PB-03: actividad maliciosa desde 203.0.113.0/24",
  "targets": ["203.0.113.0/24", "AS-64500", "zone:public"],
  "confirm": "ACTIVAR"
}'
```

Objetivos válidos: IP, subred CIDR, ASN (`AS-xxxxx`), `zone:<zona>` y nombre de
sandbox.

### Nivel 2 — Modo estático

```bash
COLMENA_OOB_SECRET="$COLMENA_OOB_SECRET" \
  ./scripts/waf_enable_static_fallback.sh
```

Efecto: solo lectura, formularios e integraciones externas congelados, tráfico
público servido desde la copia estática inmutable. El atacante no obtiene un
error accionable.

Si la API no responde:

```bash
./scripts/waf_enable_static_fallback.sh --trigger-only
# El proceso aplica el trigger en el siguiente sondeo (COLMENA_TRIGGER_POLL_MS).
```

### Nivel 3 — Airgap

```bash
oob -X POST "$COLMENA_URL/admin/killswitch/level" -d '{
  "level": 3,
  "reason": "PB-03: compromiso confirmado del núcleo transaccional",
  "confirm": "ACTIVAR"
}'
```

Todo responde `503` salvo `/healthz`. El estado persiste en disco: **reiniciar
no desactiva el corte**.

### Verificación

```bash
oob "$COLMENA_URL/admin/killswitch" | jq '{level, name, reason, staticMode, airgap}'
curl -fsS "$COLMENA_URL/healthz" | jq
```

### Desactivación

Solo cuando la causa esté confirmada y el sistema esté sano:

```bash
oob -X POST "$COLMENA_URL/admin/killswitch/deactivate" \
  -d '{"confirm":"DESACTIVAR"}'
```

> `deactivate` limpia las cuarentenas de origen `kill-switch`, pero **mantiene**
> las del detector de enjambre. Si el enjambre sigue activo, volverá a aislar.
> Eso es intencionado.

---

## PB-04 — Recuperación tras un corte

### Secuencia obligatoria

1. **Confirma la causa.** No reabras sin saber qué pasó. Un corte que se
   desactiva "porque ya va" es un corte que se repetirá.
2. **Verifica integridad de datos** antes de aceptar escrituras:

   ```bash
   oob "$COLMENA_URL/admin/audit/verify" | jq
   oob "$COLMENA_URL/admin/backup" | jq '.verification'
   ```

3. **Comprueba el estado del hexágono**:

   ```bash
   npm run cli -- status
   ```

   `balanced: false` con V5 en rojo es normal si no hay copia reciente: ejecuta
   un backup antes de reabrir.

4. **Baja un nivel cada vez**, con 10 minutos de observación entre pasos:

   ```bash
   # L3 -> L2
   oob -X POST "$COLMENA_URL/admin/killswitch/level" \
     -d '{"level":2,"reason":"PB-04: bajada controlada L3->L2","confirm":"ACTIVAR"}'

   # L2 -> L1 (si procede)
   # L1 -> L0
   oob -X POST "$COLMENA_URL/admin/killswitch/deactivate" \
     -d '{"confirm":"DESACTIVAR"}'
   ```

5. **Limpia cuarentenas obsoletas** solo si el objetivo ya no es hostil:

   ```bash
   oob -X DELETE "$COLMENA_URL/admin/isolation/quarantine/203.0.113.0%2F24"
   ```

### Criterios de reapertura

- `swarm.last.action` en `ALLOW` o `MONITOR` durante 30 minutos.
- Tasa de `5xx` < 1 % y `429` estable.
- Auditoría verificada (`valid: true`).
- Última copia conforme 3-2-1-1-0 y verificada.
- Ninguna cuarentena nueva del detector en los últimos 15 minutos.

---

## PB-05 — Backup, verificación y restauración

### Crear y verificar

```bash
npm run cli -- backup
# o por API:
oob -X POST "$COLMENA_URL/admin/backup/run" | jq '.verification'
```

La respuesta incluye el manifiesto, la conformidad 3-2-1-1-0 y el resultado de
la verificación SHA-256 de cada fichero.

### Comprobar el estado

```bash
oob "$COLMENA_URL/admin/backup" | jq '{
  copies: .copies,
  compliant: .compliant,
  verification: .verification,
  lockedUntil: .last.lockedUntil
}'
```

### Restauración (procedimiento de referencia)

1. **No restaures sobre el sistema en caliente.** Aísla la instancia
   (`zone:core` en cuarentena) o levanta una instancia limpia.
2. Localiza la copia más reciente **verificada**:

   ```bash
   ls -1t backups/ | head
   cat backups/<id>/manifest.json | jq '.compliance, .lockedUntil'
   ```

3. Copia el contenido de la copia inmutable al directorio de datos.
4. Recalcula hashes y compara con el manifiesto:

   ```bash
   oob "$COLMENA_URL/admin/backup" | jq '.verification.ok'
   ```

5. Arranca en modo lectura (L2), valida con un `GET` de transacciones y solo
   entonces vuelve a L0.

### Borrado

`DELETE /admin/backup/:id` responde `409` si la copia está dentro de su ventana
de retención. **Es el comportamiento correcto.** No intentes forzarlo: en
producción Object Lock lo impide incluso para root.

---

## PB-06 — Rotación programada de claves

Aunque el Kill Switch L2 la ejecuta en incidente, la rotación debe ser rutinaria
(p. ej. cada 90 días o tras cualquier cambio de personal con acceso OOB).

```bash
# 1. Comprueba que el plano OOB responde
oob "$COLMENA_URL/admin/status" >/dev/null && echo "OOB OK"

# 2. Rota
COLMENA_OOB_SECRET="$COLMENA_OOB_SECRET" \
  ./scripts/rotate_jwt_signing_keys.sh --force

# 3. Verifica que los tokens antiguos ya no valen
oob -X POST "$COLMENA_URL/admin/tokens/introspect" \
  -d '{"token":"<token-antiguo>"}' | jq '.valid'   # false

# 4. Confirma que los servicios re-emiten tokens con la clave nueva
oob "$COLMENA_URL/admin/status" | jq '.tokens'
```

**Ventana de impacto:** todos los servicios con token en vuelo reciben `401`
hasta que re-emiten. Coordínalo con los equipos o hazlo en una ventana de
mantenimiento. En un incidente, el impacto es aceptable: es precisamente el
objetivo.

---

## PB-07 — Auditoría: verificación y respuesta a manipulación

### Verificación rutinaria

```bash
npm run cli -- audit
oob "$COLMENA_URL/admin/audit/verify" | jq
```

Respuesta sana: `{ "valid": true, "entries": N }`.

### Si `valid: false`

1. **No reinicies el proceso.** El fichero es la evidencia.
2. Copia `var/audit.log` a almacenamiento inmutable.
3. Localiza `brokenAt`: todo lo anterior a ese punto sigue siendo confiable;
   desde ahí, no. `reason` indica si fue JSON inválido, hash manipulado,
   cadena rota o secuencia alterada.
4. Compara con la copia de la última verificación buena.
5. Trata el evento como **SEV-1**: alguien con acceso de escritura al
   filesystem alteró la evidencia.
6. Rota claves OOB y revisa accesos al host.

### Exportación para SIEM

```bash
oob "$COLMENA_URL/admin/audit?limit=500" \
  | jq -c '.entries[]' > auditoria-$(date +%Y%m%d).jsonl
```

---

## Anexo A — Matriz de decisión rápida

| Síntoma | Vértice | Playbook | Acción inicial |
| --- | --- | --- | --- |
| Muchos 428/429 | V3/V4 | PB-01 | Observar; la fricción trabaja. |
| `403 ENJAMBRE_DETECTADO` en aumento | V3 | PB-01 | Verificar cuarentenas; L1 si escala. |
| Token usado desde otra zona | V2 | PB-02 | Revocar sujeto; rotar si hay duda. |
| Escrituras no confiables | V6 | PB-03 | L2 (modo estático). |
| Núcleo comprometido | V6 | PB-03 | L3 (airgap). |
| Backup no conforme | V5 | PB-05 | Reejecutar; no borrar el último bueno. |
| Auditoría inválida | V5 | PB-07 | SEV-1; preservar y rotar claves. |
| Servicio caído | — | PB-04 | Restaurar copia verificada. |

## Anexo B — Checklist de cierre de incidente

- [ ] Causa raíz identificada y documentada.
- [ ] Nivel de Kill Switch de vuelta a 0 (o justificado).
- [ ] Cuarentenas revisadas: las hostiles se mantienen, las obsoletas se borran.
- [ ] Tokens comprometidos revocados o clave rotada.
- [ ] Backup verificado y conforme tras el incidente.
- [ ] Auditoría verificada (`valid: true`) y exportada.
- [ ] Umbrales ajustados solo con evidencia.
- [ ] Lecciones aprendidas y acción con dueño y fecha.
