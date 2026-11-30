#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Colmena v2.0 — Rotación de claves de firma de tokens (POL-COL-02 / V6-L2)
#
# Invalida al instante todas las sesiones y tokens de servicio emitidos con la
# clave anterior. Se invoca desde el plano fuera de banda (OOB) y es el paso 1
# del Kill Switch nivel 2.
#
# Uso:
#   COLMENA_OOB_SECRET=... ./scripts/rotate_jwt_signing_keys.sh [--force] [--dry-run]
#
# Variables:
#   COLMENA_URL            Base de la API (por defecto https://127.0.0.1:8443).
#   COLMENA_OOB_SECRET     Secreto fuera de banda (obligatorio).
#   COLMENA_OOB_HEADER     Cabecera OOB (por defecto x-colmena-oob-key).
#   COLMENA_CURL_OPTS      Opciones extra para curl (p. ej. --insecure en lab).
#
# --force se acepta por compatibilidad con el protocolo Colmena: la rotación
# siempre es forzosa e inmediata, no existe rotación "suave".
# ---------------------------------------------------------------------------
set -euo pipefail

URL="${COLMENA_URL:-https://127.0.0.1:8443}"
OOB_HEADER="${COLMENA_OOB_HEADER:-x-colmena-oob-key}"
OOB_SECRET="${COLMENA_OOB_SECRET:-}"
CURL_OPTS="${COLMENA_CURL_OPTS:-}"
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --force)
      # La rotación ya es forzosa; se acepta para no romper playbooks.
      ;;
    --dry-run)
      DRY_RUN=1
      ;;
    -h|--help)
      sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Opción desconocida: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$OOB_SECRET" ]]; then
  echo "ERROR: COLMENA_OOB_SECRET es obligatorio (plano fuera de banda)." >&2
  exit 1
fi

ENDPOINT="${URL%/}/admin/tokens/rotate"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] POST $ENDPOINT"
  echo "[dry-run] cabecera: ${OOB_HEADER}: ***"
  echo "[dry-run] efecto: rota la clave activa y revoca todos los tokens previos."
  exit 0
fi

echo "Rotando clave de firma en ${ENDPOINT} ..."
# shellcheck disable=SC2086
response="$(curl --fail --silent --show-error --max-time 10 \
  ${CURL_OPTS} \
  -X POST "$ENDPOINT" \
  -H "${OOB_HEADER}: ${OOB_SECRET}" \
  -H 'content-type: application/json' \
  -d '{"reason":"rotate_jwt_signing_keys.sh"}')"

echo "$response"
echo "OK: clave rotada. Todas las sesiones anteriores quedan revocadas."
