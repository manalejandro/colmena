#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Colmena v2.0 — Activación del modo estático de solo lectura (V6-L2)
#
# Paso 2 del Kill Switch nivel 2: congela escrituras, formularios e
# integraciones externas y redirige el tráfico público a una copia estática
# inmutable (CDN/WAF). No depende del plano de control de los agentes.
#
# Uso:
#   COLMENA_OOB_SECRET=... ./scripts/waf_enable_static_fallback.sh [--dry-run]
#
# Variables:
#   COLMENA_URL              Base de la API (por defecto https://127.0.0.1:8443).
#   COLMENA_OOB_SECRET       Secreto fuera de banda (obligatorio salvo --trigger-only).
#   COLMENA_OOB_HEADER       Cabecera OOB (por defecto x-colmena-oob-key).
#   COLMENA_CURL_OPTS        Opciones extra para curl (p. ej. --insecure en lab).
#   COLMENA_KILLSWITCH_TRIGGER  Fichero de trigger (por defecto ./var/killswitch.trigger).
#
# Si la API no es alcanzable, escribe el trigger en disco: el proceso lo
# aplicará en el siguiente sondeo (COLMENA_TRIGGER_POLL_MS).
# ---------------------------------------------------------------------------
set -euo pipefail

URL="${COLMENA_URL:-https://127.0.0.1:8443}"
OOB_HEADER="${COLMENA_OOB_HEADER:-x-colmena-oob-key}"
OOB_SECRET="${COLMENA_OOB_SECRET:-}"
CURL_OPTS="${COLMENA_CURL_OPTS:-}"
TRIGGER_FILE="${COLMENA_KILLSWITCH_TRIGGER:-./var/killswitch.trigger}"
DRY_RUN=0
TRIGGER_ONLY=0
REASON="waf_enable_static_fallback.sh: modo estático de solo lectura"

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --trigger-only) TRIGGER_ONLY=1 ;;
    -h|--help)
      sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Opción desconocida: $arg" >&2
      exit 2
      ;;
  esac
done

write_trigger() {
  local target_dir
  target_dir="$(dirname "$TRIGGER_FILE")"
  mkdir -p "$target_dir"
  local tmp
  tmp="$(mktemp "${TRIGGER_FILE}.XXXXXX")"
  cat >"$tmp" <<JSON
{
  "level": 2,
  "reason": "${REASON}",
  "actor": "waf-static-fallback",
  "targets": []
}
JSON
  chmod 600 "$tmp"
  mv -f "$tmp" "$TRIGGER_FILE"
  echo "OK: trigger L2 escrito en ${TRIGGER_FILE}."
}

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] POST ${URL%/}/admin/killswitch/level (nivel 2, confirm=ACTIVAR)"
  echo "[dry-run] fallback: escribir trigger en ${TRIGGER_FILE}"
  echo "[dry-run] efecto: solo lectura + caché estática inmutable + sin integraciones externas."
  exit 0
fi

if [[ "$TRIGGER_ONLY" -eq 1 ]]; then
  write_trigger
  exit 0
fi

if [[ -z "$OOB_SECRET" ]]; then
  echo "ERROR: COLMENA_OOB_SECRET es obligatorio (usa --trigger-only sin API)." >&2
  exit 1
fi

ENDPOINT="${URL%/}/admin/killswitch/level"
payload='{"level":2,"reason":"waf_enable_static_fallback.sh: modo estatico de solo lectura","confirm":"ACTIVAR"}'

# shellcheck disable=SC2086
if response="$(curl --fail --silent --show-error --max-time 10 \
    ${CURL_OPTS} \
    -X POST "$ENDPOINT" \
    -H "${OOB_HEADER}: ${OOB_SECRET}" \
    -H 'content-type: application/json' \
    -d "$payload" 2>/dev/null)"; then
  echo "$response"
  echo "OK: Kill Switch nivel 2 activo. Sirve ahora la copia estática inmutable."
else
  echo "AVISO: la API no respondió; se usa el trigger fuera de banda." >&2
  write_trigger
fi
