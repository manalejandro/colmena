# ---------------------------------------------------------------------------
# Colmena v2.0 — V2 Confianza Cero (POL-COL-02)
#
# Política OPA de referencia. Es el mismo contrato que implementa
# src/vertices/v2-zero-trust/policy-engine.ts:
#   * Deny-by-default.
#   * mTLS obligatorio en toda la API.
#   * Tokens efímeros: 0 < ttl_seconds <= 900.
#   * MFA para operaciones de núcleo y administración.
#   * Alcance (scope) mínimo por ruta y método.
#   * Profundidad de delegación <= 3 (anti-cadena de agentes).
#
# Entrada esperada (input):
# {
#   "request":  { "method": "GET", "path": "/api/v1/core/transactions" },
#   "context":  { "zone": "dmz", "chain_depth": 0 },
#   "mtls":     { "verified": true },
#   "token":    { "ttl_seconds": 300, "mfa_verified": true,
#                 "scopes": ["core:transactions:read"] }
# }
#
# Probar:
#   opa eval -d infra/opa/colmena.rego -i entrada.json 'data.colmena.zerotrust'
# ---------------------------------------------------------------------------
package colmena.zerotrust

import future.keywords.if
import future.keywords.in

default allow := false

# --- Condiciones transversales ---------------------------------------------

mtls_ok if {
	input.mtls.verified == true
}

ttl_ok if {
	input.token.ttl_seconds > 0
	input.token.ttl_seconds <= 900
}

chain_ok if {
	input.context.chain_depth <= 3
}

has_scope(required) if {
	required in input.token.scopes
}

is_core_path if {
	startswith(input.request.path, "/api/v1/core/transactions")
}

is_public_stats if {
	startswith(input.request.path, "/api/v1/public/stats")
}

# --- Reglas de autorización por ruta ---------------------------------------

public_stats if {
	input.request.method == "GET"
	is_public_stats
	input.context.zone in ["public", "dmz"]
	has_scope("public:stats:read")
}

core_read if {
	input.request.method == "GET"
	is_core_path
	input.context.zone == "dmz"
	input.token.mfa_verified == true
	has_scope("core:transactions:read")
}

core_write if {
	input.request.method == "POST"
	is_core_path
	input.context.zone == "dmz"
	input.token.mfa_verified == true
	has_scope("core:transactions:write")
}

admin_oob if {
	startswith(input.request.path, "/admin/")
	input.context.zone == "oob"
	input.token.mfa_verified == true
	has_scope("admin:oob")
}

allow if {
	mtls_ok
	ttl_ok
	chain_ok
	public_stats
}

allow if {
	mtls_ok
	ttl_ok
	chain_ok
	core_read
}

allow if {
	mtls_ok
	ttl_ok
	chain_ok
	core_write
}

allow if {
	mtls_ok
	ttl_ok
	chain_ok
	admin_oob
}

# --- Motivos de denegación (para auditoría y respuesta HTTP) ---------------

deny[msg] if {
	not input.token.sub
	msg := "BLOQUEO_COLMENA: token ausente o no verificado"
}

deny[msg] if {
	input.token.sub
	not mtls_ok
	msg := "BLOQUEO_COLMENA: mTLS no verificado"
}

deny[msg] if {
	input.token.sub
	not ttl_ok
	msg := "BLOQUEO_COLMENA: token de larga duración o caducado (POL-COL-02)"
}

deny[msg] if {
	not chain_ok
	msg := "BLOQUEO_COLMENA: profundidad de delegación excesiva"
}

deny[msg] if {
	is_core_path
	input.context.zone != "dmz"
	msg := "BLOQUEO_COLMENA: el núcleo solo es accesible desde DMZ"
}

deny[msg] if {
	is_core_path
	not input.token.mfa_verified == true
	msg := "BLOQUEO_COLMENA: MFA obligatorio para el núcleo"
}

deny[msg] if {
	input.request.method == "GET"
	is_core_path
	not has_scope("core:transactions:read")
	msg := "BLOQUEO_COLMENA: alcance core:transactions:read ausente"
}

deny[msg] if {
	input.request.method == "POST"
	is_core_path
	not has_scope("core:transactions:write")
	msg := "BLOQUEO_COLMENA: alcance core:transactions:write ausente"
}

deny[msg] if {
	is_public_stats
	not has_scope("public:stats:read")
	msg := "BLOQUEO_COLMENA: alcance public:stats:read ausente"
}

deny[msg] if {
	startswith(input.request.path, "/admin/")
	input.context.zone != "oob"
	msg := "BLOQUEO_COLMENA: el plano de administración exige red OOB"
}
