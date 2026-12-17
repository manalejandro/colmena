# ---------------------------------------------------------------------------
# Colmena — Controles de borde Cloudflare (V4 + V6)
#
# Este fichero aterriza en el borde los mismos controles que
# `infra/nginx/colmena.conf` aplica en origen:
#
#   * Rate limiting multinivel: IP, token y ASN.
#   * Fricción 429 con `Retry-After` para User-Agents triviales.
#   * mTLS de cliente obligatorio para `/api/v1/core/`.
#   * `/admin/` y el host OOB nunca se sirven por el borde público.
#   * Fallback estático inmutable cuando el origen devuelve 502/503/504.
#   * Deny-by-default: toda ruta no declarada responde 404.
#   * Cabeceras de seguridad y TLS moderno.
#
# El proveedor oficial `cloudflare/cloudflare` v5 solo recibe el token desde
# `CLOUDFLARE_API_TOKEN`. El account ID y el zone ID se pasan como variables
# no secretas (por ejemplo desde `TF_VAR_cloudflare_account_id` y
# `TF_VAR_cloudflare_zone_id`); si se omiten, se descubren por el nombre de
# zona. Nunca se versionan credenciales.
# ---------------------------------------------------------------------------

variable "cloudflare_account_id" {
  description = "ID de cuenta Cloudflare. Si está vacío se descubre desde la zona."
  type        = string
  default     = ""
}

variable "cloudflare_zone_id" {
  description = "ID de zona Cloudflare. Si está vacío se descubre por `cloudflare_zone_name`."
  type        = string
  default     = ""
}

variable "cloudflare_zone_name" {
  description = "Zona DNS (normalmente el dominio apex) que contiene el hostname público."
  type        = string
  default     = "ejemplo.es"

  validation {
    condition     = length(trimspace(var.cloudflare_zone_name)) > 0
    error_message = "cloudflare_zone_name no puede estar vacío."
  }
}

variable "cloudflare_hostname" {
  description = "Hostname público de Colmena dentro de la zona."
  type        = string
  default     = "portal.ejemplo.es"

  validation {
    condition     = length(trimspace(var.cloudflare_hostname)) > 0
    error_message = "cloudflare_hostname no puede estar vacío."
  }
}

variable "cloudflare_oob_hostname" {
  description = "Hostname lógico del plano OOB. No debe resolverse por el borde público."
  type        = string
  default     = "colmena-oob.internal"
}

variable "cloudflare_mtls_ca_pem" {
  description = "CA de cliente en PEM para mTLS (BYOCA). Vacío usa la CA gestionada por Cloudflare."
  type        = string
  default     = ""
}

variable "cloudflare_mtls_certificate_id" {
  description = "ID de una CA mTLS ya subida a Cloudflare. Tiene prioridad sobre `cloudflare_mtls_ca_pem`."
  type        = string
  default     = ""
}

provider "cloudflare" {
  # `api_token` se toma de CLOUDFLARE_API_TOKEN. No se escribe en HCL.
  rps     = 4
  retries = 4
}

# --- Descubrimiento de zona/cuenta -----------------------------------------
# Se usa `cloudflare_zone` cuando hay zone ID explícito y `cloudflare_zones`
# cuando solo hay nombre. Así el token no necesita permisos de listado si el
# operador ya conoce el ID.
data "cloudflare_zone" "colmena" {
  count   = var.cloudflare_zone_id != "" ? 1 : 0
  zone_id = var.cloudflare_zone_id
}

data "cloudflare_zones" "colmena" {
  count     = var.cloudflare_zone_id == "" ? 1 : 0
  name      = var.cloudflare_zone_name
  max_items = 1
}

locals {
  zone_id  = var.cloudflare_zone_id != "" ? data.cloudflare_zone.colmena[0].id : data.cloudflare_zones.colmena[0].result[0].id
  hostname = var.cloudflare_hostname

  account_id = var.cloudflare_account_id != "" ? var.cloudflare_account_id : (
    var.cloudflare_zone_id != "" ? data.cloudflare_zone.colmena[0].account.id : data.cloudflare_zones.colmena[0].result[0].account.id
  )

  # Respuesta uniforme de fricción. El `Retry-After` real lo añade la regla de
  # transformación de cabeceras, para que también cubra 429 generados por
  # productos de Cloudflare.
  rate_limit_response = {
    content = jsonencode({
      error       = "rate_limited"
      message     = "Demasiadas solicitudes. Reintenta más tarde."
      retry_after = 5
    })
    content_type = "application/json"
    status_code  = 429
  }

  # La copia estática no revela si el corte es por Kill Switch, por caída o
  # por mantenimiento. No incluye enlaces ni formularios accionables.
  static_fallback_html = <<-HTML
    <!doctype html>
    <html lang="es">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Servicio en modo estático</title>
      </head>
      <body>
        <main>
          <h1>Servicio en modo estático</h1>
          <p>La plataforma está temporalmente en modo de solo lectura. Vuelve a intentarlo más tarde.</p>
        </main>
      </body>
    </html>
  HTML
}

# --- TLS y ajustes de zona -------------------------------------------------
resource "cloudflare_zone_setting" "ssl" {
  zone_id    = local.zone_id
  setting_id = "ssl"
  value      = "strict"
}

resource "cloudflare_zone_setting" "min_tls_version" {
  zone_id    = local.zone_id
  setting_id = "min_tls_version"
  value      = "1.2"
}

# TLS 1.3 sin 0-RTT: 0-RTT reenvía datos y no es aceptable para una API con
# efectos laterales. NGINX también desactiva las tickets de sesión.
resource "cloudflare_zone_setting" "tls_1_3" {
  zone_id    = local.zone_id
  setting_id = "tls_1_3"
  value      = "on"
}

resource "cloudflare_zone_setting" "always_use_https" {
  zone_id    = local.zone_id
  setting_id = "always_use_https"
  value      = "on"
}

resource "cloudflare_zone_setting" "automatic_https_rewrites" {
  zone_id    = local.zone_id
  setting_id = "automatic_https_rewrites"
  value      = "on"
}

resource "cloudflare_zone_setting" "http2" {
  zone_id    = local.zone_id
  setting_id = "http2"
  value      = "on"
}

resource "cloudflare_zone_setting" "http3" {
  zone_id    = local.zone_id
  setting_id = "http3"
  value      = "on"
}

resource "cloudflare_zone_setting" "security_level" {
  zone_id    = local.zone_id
  setting_id = "security_level"
  value      = "medium"
}

resource "cloudflare_zone_setting" "browser_check" {
  zone_id    = local.zone_id
  setting_id = "browser_check"
  value      = "on"
}

# HSTS + `X-Content-Type-Options: nosniff` a nivel de zona. El resto de
# cabeceras se aplican en la regla de transformación de respuesta.
resource "cloudflare_zone_setting" "security_header" {
  zone_id    = local.zone_id
  setting_id = "security_header"

  value = {
    strict_transport_security = {
      enabled            = true
      include_subdomains = true
      max_age            = 63072000
      nosniff            = true
      preload            = true
    }
  }
}

# Mantiene el mismo tiempo de lectura que el proxy de NGINX.
resource "cloudflare_zone_setting" "proxy_read_timeout" {
  zone_id    = local.zone_id
  setting_id = "proxy_read_timeout"
  value      = "15"
}

# --- mTLS de cliente -------------------------------------------------------
# Si se aporta una CA BYOCA se sube y se asocia al hostname. Si no, se deja
# `mtls_certificate_id` nulo para usar la CA gestionada por Cloudflare.
resource "cloudflare_mtls_certificate" "colmena_ca" {
  count = trimspace(var.cloudflare_mtls_ca_pem) != "" && var.cloudflare_mtls_certificate_id == "" ? 1 : 0

  account_id   = local.account_id
  ca           = true
  certificates = var.cloudflare_mtls_ca_pem
  name         = "colmena-client-ca"
}

locals {
  mtls_certificate_id = var.cloudflare_mtls_certificate_id != "" ? var.cloudflare_mtls_certificate_id : one(cloudflare_mtls_certificate.colmena_ca[*].id)
}

resource "cloudflare_certificate_authorities_hostname_associations" "colmena" {
  zone_id             = local.zone_id
  hostnames           = [local.hostname]
  mtls_certificate_id = local.mtls_certificate_id
}

# --- Reglas WAF personalizadas --------------------------------------------
# El orden importa: fricción de bots, mTLS de núcleo, superficies OOB y,
# finalmente, deny-by-default.
resource "cloudflare_ruleset" "waf_custom" {
  zone_id = local.zone_id
  name    = "Colmena WAF custom rules"
  kind    = "zone"
  phase   = "http_request_firewall_custom"

  rules = [
    {
      ref         = "suspicious_user_agent_friction"
      description = "Fricción 429 para User-Agents triviales en /api/"
      enabled     = true
      action      = "block"
      expression  = <<-EOT
        http.host eq "${local.hostname}"
        and starts_with(http.request.uri.path, "/api/")
        and (
          http.user_agent eq ""
          or lower(http.user_agent) contains "python-requests"
          or lower(http.user_agent) contains "python-urllib"
          or lower(http.user_agent) contains "curl"
          or lower(http.user_agent) contains "wget"
          or lower(http.user_agent) contains "headless"
          or lower(http.user_agent) contains "playwright"
          or lower(http.user_agent) contains "puppeteer"
          or lower(http.user_agent) contains "selenium"
          or lower(http.user_agent) contains "scrapy"
        )
      EOT

      action_parameters = {
        response = {
          content = jsonencode({
            error       = "rate_limited"
            message     = "Demasiadas solicitudes. Reintenta más tarde."
            retry_after = 5
          })
          content_type = "application/json"
          status_code  = 429
        }
      }
    },
    {
      ref         = "core_mtls_required"
      description = "El núcleo solo acepta certificados de cliente verificados"
      enabled     = true
      action      = "block"
      expression  = <<-EOT
        http.host eq "${local.hostname}"
        and starts_with(http.request.uri.path, "/api/v1/core/")
        and not cf.tls_client_auth.cert_verified
      EOT

      action_parameters = {
        response = {
          content = jsonencode({
            error   = "mtls_required"
            message = "Certificado de cliente requerido para el núcleo."
          })
          content_type = "application/json"
          status_code  = 403
        }
      }
    },
    {
      ref         = "admin_never_public"
      description = "El plano de administración no existe en el borde público"
      enabled     = true
      action      = "block"
      expression  = <<-EOT
        http.host eq "${local.hostname}"
        and (
          http.request.uri.path eq "/admin"
          or starts_with(http.request.uri.path, "/admin/")
        )
      EOT

      action_parameters = {
        response = {
          content      = "<!doctype html><title>404</title><h1>404 Not Found</h1>"
          content_type = "text/html"
          status_code  = 404
        }
      }
    },
    {
      ref         = "oob_host_never_public"
      description = "El host OOB no se sirve por el borde público"
      enabled     = true
      action      = "block"
      expression  = "http.host eq \"${var.cloudflare_oob_hostname}\""

      action_parameters = {
        response = {
          content      = "<!doctype html><title>404</title><h1>404 Not Found</h1>"
          content_type = "text/html"
          status_code  = 404
        }
      }
    },
    {
      ref         = "deny_by_default"
      description = "Cualquier ruta no declarada cae en 404"
      enabled     = true
      action      = "block"
      expression  = <<-EOT
        http.host eq "${local.hostname}"
        and not (
          http.request.uri.path eq "/"
          or http.request.uri.path eq "/index.html"
          or http.request.uri.path eq "/healthz"
          or http.request.uri.path eq "/favicon.ico"
          or http.request.uri.path eq "/robots.txt"
          or http.request.uri.path eq "/api"
          or starts_with(http.request.uri.path, "/api/")
          or starts_with(http.request.uri.path, "/assets/")
          or starts_with(http.request.uri.path, "/static/")
          or starts_with(http.request.uri.path, "/cdn-cgi/")
        )
      EOT

      action_parameters = {
        response = {
          content      = "<!doctype html><title>404</title><h1>404 Not Found</h1>"
          content_type = "text/html"
          status_code  = 404
        }
      }
    },
  ]
}

# --- Rate limiting multinivel ---------------------------------------------
# Equivalencias con NGINX:
#   5r/s por IP      -> 50 solicitudes / 10 s
#   20r/s por token  -> 200 solicitudes / 10 s
#   50r/s por ASN    -> 500 solicitudes / 10 s
resource "cloudflare_ruleset" "rate_limits" {
  zone_id = local.zone_id
  name    = "Colmena rate limits"
  kind    = "zone"
  phase   = "http_ratelimit"

  rules = [
    {
      ref         = "rate_ip"
      description = "5 r/s por IP en /api/"
      enabled     = true
      action      = "block"
      expression  = "http.host eq \"${local.hostname}\" and starts_with(http.request.uri.path, \"/api/\")"

      ratelimit = {
        characteristics     = ["ip.src"]
        period              = 10
        requests_per_period = 50
        mitigation_timeout  = 0
      }

      action_parameters = {
        response = local.rate_limit_response
      }
    },
    {
      ref         = "rate_token"
      description = "20 r/s por token en /api/"
      enabled     = true
      action      = "block"
      expression  = <<-EOT
        http.host eq "${local.hostname}"
        and starts_with(http.request.uri.path, "/api/")
        and len(http.request.headers["authorization"]) > 0
      EOT

      ratelimit = {
        characteristics = [
          "http.request.headers[\"authorization\"]",
        ]
        period              = 10
        requests_per_period = 200
        mitigation_timeout  = 0
      }

      action_parameters = {
        response = local.rate_limit_response
      }
    },
    {
      ref         = "rate_asn"
      description = "50 r/s por ASN en /api/"
      enabled     = true
      action      = "block"
      expression  = "http.host eq \"${local.hostname}\" and starts_with(http.request.uri.path, \"/api/\")"

      ratelimit = {
        characteristics     = ["ip.src.asnum"]
        period              = 10
        requests_per_period = 500
        mitigation_timeout  = 0
      }

      action_parameters = {
        response = local.rate_limit_response
      }
    },
  ]
}

# --- Cabeceras de seguridad, Retry-After y modo estático -------------------
resource "cloudflare_ruleset" "response_headers" {
  zone_id = local.zone_id
  name    = "Colmena response headers"
  kind    = "zone"
  phase   = "http_response_headers_transform"

  rules = [
    {
      ref         = "security_headers"
      description = "Cabeceras de seguridad en las respuestas de Colmena"
      enabled     = true
      action      = "rewrite"
      expression  = "http.host eq \"${local.hostname}\""

      action_parameters = {
        headers = {
          "X-Frame-Options" = {
            operation = "set"
            value     = "DENY"
          }
          "Referrer-Policy" = {
            operation = "set"
            value     = "no-referrer"
          }
          "Content-Security-Policy" = {
            operation = "set"
            value     = "default-src 'self'; frame-ancestors 'none'"
          }
        }
      }
    },
    {
      ref         = "retry_after_429"
      description = "Fricción: indica cuándo reintentar"
      enabled     = true
      action      = "rewrite"
      expression  = "http.host eq \"${local.hostname}\" and http.response.code eq 429"

      action_parameters = {
        headers = {
          "Retry-After" = {
            operation = "set"
            value     = "5"
          }
        }
      }
    },
    {
      ref         = "static_fallback_headers"
      description = "Copia estática inmutable y no cacheable más allá de 60 s"
      enabled     = true
      action      = "rewrite"
      expression  = "http.host eq \"${local.hostname}\" and http.response.code in {502 503 504 520 521 522 523 524 525 526} and not starts_with(http.request.uri.path, \"/api/\")"

      action_parameters = {
        headers = {
          "Cache-Control" = {
            operation = "set"
            value     = "public, max-age=60, immutable"
          }
          "Retry-After" = {
            operation = "set"
            value     = "60"
          }
          "X-Colmena-Mode" = {
            operation = "set"
            value     = "static-fallback"
          }
        }
      }
    },
  ]
}

# --- Fallback estático (Kill Switch L2) ------------------------------------
# Se activa cuando el origen devuelve 502/503/504 o Cloudflare genera un error
# 52x en rutas no-API. Cloudflare sirve el HTML inline con estado 503 y las
# cabeceras de la regla anterior.
resource "cloudflare_ruleset" "custom_errors" {
  zone_id = local.zone_id
  name    = "Colmena custom errors"
  kind    = "zone"
  phase   = "http_custom_errors"

  rules = [
    {
      ref         = "static_fallback"
      description = "Fallback estático inmutable para Kill Switch L2"
      enabled     = true
      action      = "serve_error"
      expression  = "http.host eq \"${local.hostname}\" and http.response.code in {502 503 504 520 521 522 523 524 525 526} and not starts_with(http.request.uri.path, \"/api/\")"

      action_parameters = {
        content      = local.static_fallback_html
        content_type = "text/html"
        status_code  = 503
      }
    },
  ]
}

# --- Salidas ---------------------------------------------------------------
output "cloudflare_zone_id" {
  value       = local.zone_id
  description = "Zona Cloudflare gestionada."
}

output "cloudflare_hostname" {
  value       = local.hostname
  description = "Hostname público protegido por el borde."
}

output "cloudflare_account_id" {
  value       = local.account_id
  description = "Cuenta Cloudflare usada para mTLS."
}

output "cloudflare_waf_ruleset_id" {
  value       = cloudflare_ruleset.waf_custom.id
  description = "Ruleset WAF personalizado."
}

output "cloudflare_rate_limit_ruleset_id" {
  value       = cloudflare_ruleset.rate_limits.id
  description = "Ruleset de rate limiting."
}