# Infraestructura Colmena

Artefactos declarativos que aterrizan los seis vértices en infraestructura real.
La aplicación Node de `src/` implementa el mismo contrato en proceso; estos
ficheros son la capa de plataforma para producción.

| Fichero | Vértice | Qué garantiza |
| --- | --- | --- |
| `k8s/networkpolicy.yaml` | V1 | Deny-by-default, núcleo solo accesible por proxy de inspección, sandboxes sin egreso. |
| `opa/colmena.rego` | V2 | mTLS, tokens ≤ 900 s, MFA, scopes y profundidad de delegación ≤ 3. |
| `nginx/colmena.conf` | V4 + V6 | Rate limiting multinivel, fricción 429, mTLS de núcleo y fallback estático L2. |
| `terraform/cloudflare.tf` | V4 + V6 | Rate limiting IP/token/ASN, fricción 429, mTLS de núcleo, cabeceras, fallback estático y deny-by-default en el borde. |
| `terraform/worm.tf` | V5 | Object Lock COMPLIANCE, réplica offsite, KMS y rol de backup sin borrado. |

## Validación local

```bash
# Kubernetes (sin aplicar)
kubectl apply --dry-run=client -f infra/k8s/networkpolicy.yaml

# OPA
opa eval -d infra/opa/colmena.rego -i infra/opa/ejemplo-entrada.json \
  'data.colmena.zerotrust'

# NGINX
sudo nginx -t -c /etc/nginx/nginx.conf

# Terraform
terraform -chdir=infra/terraform init -backend=false
terraform -chdir=infra/terraform fmt -check
terraform -chdir=infra/terraform validate
```

`terraform validate` no llama a Cloudflare ni a AWS: comprueba el esquema del
proveedor y la configuración en local. El `plan` y el `apply` sí necesitan
credenciales reales.

## Cloudflare Terraform

El bloque `terraform` de `worm.tf` declara los proveedores AWS y Cloudflare.
`cloudflare.tf` solo recibe el token desde el entorno; los IDs de cuenta y zona
son variables no secretas:

```bash
export CLOUDFLARE_API_TOKEN=...                 # nunca se versiona
export TF_VAR_cloudflare_account_id="$CLOUDFLARE_ACCOUNT_ID"
export TF_VAR_cloudflare_zone_id="$CLOUDFLARE_ZONE_ID"
export TF_VAR_cloudflare_zone_name="ejemplo.es"       # zona DNS / apex
export TF_VAR_cloudflare_hostname="portal.ejemplo.es" # hostname público
```

Si el token ya tiene acceso a la zona pero no se quiere dar permiso de listado,
basta con pasar `cloudflare_zone_id`. Si se omite, `cloudflare_zones` descubre
la zona por `cloudflare_zone_name` (el apex, no el hostname). Las reglas WAF,
el rate limiting y la asociación mTLS se aplican a `cloudflare_hostname`.

Controles aplicados en el borde:

- **Rate limiting**: 5 r/s por IP, 20 r/s por `Authorization` y 50 r/s por ASN
  sobre `/api/`, con respuesta 429 y `Retry-After`.
- **Fricción**: los User-Agents triviales (`curl`, `wget`, `python-requests`,
  `playwright`, etc.) reciben 429 en `/api/` en lugar de un 403 accionable.
- **mTLS de núcleo**: `/api/v1/core/` exige
  `cf.tls_client_auth.cert_verified`. La asociación de hostname usa la CA
  gestionada por Cloudflare salvo que se aporte una CA BYOCA:
  `TF_VAR_cloudflare_mtls_ca_pem` o `TF_VAR_cloudflare_mtls_certificate_id`.
- **Superficies OOB**: `/admin/` y el host `colmena-oob.internal` responden 404
  en el borde público. El listener `9443` sigue siendo el único que expone el
  panel real y mantiene su mTLS estricto en NGINX.
- **Fallback estático L2**: si el origen devuelve 502/503/504 o Cloudflare
  genera un error 52x en una ruta no API, Cloudflare sirve una copia HTML
  inline con estado 503, `Retry-After: 60` y
  `Cache-Control: public, max-age=60, immutable`.
- **Deny-by-default**: solo `/`, `/index.html`, `/healthz`, `/favicon.ico`,
  `/robots.txt`, `/api/`, `/assets/`, `/static/` y `/cdn-cgi/` están
  declarados; el resto responde 404.
- **Cabeceras**: HSTS (`max-age=63072000; includeSubDomains; preload`),
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, CSP
  `default-src 'self'; frame-ancestors 'none'` y `X-Content-Type-Options:
  nosniff`.

La copia estática es deliberadamente genérica: no revela si el corte es por
Kill Switch, por caída del origen o por mantenimiento, y no ofrece enlaces ni
formularios accionables. Cloudflare no expone un equivalente directo a
`limit_conn`; ese límite de conexiones simultáneas y el PoW de aplicación
permanecen en NGINX y en la aplicación. Terraform solo cubre los controles de
borde documentados y no declara implementado el PoW.

Dos avisos antes de aplicar:

- **mTLS es inmediato.** Al asociar el hostname, cualquier cliente sin un
  certificado válido recibirá `403` en `/api/v1/core/`. Emite y distribuye los
  certificados antes de aplicar, o usa un `plan` controlado para revisar el
  cambio.
- **Los ajustes de zona son globales.** `ssl`, `min_tls_version`, HSTS, HTTP/3
  y el resto de `cloudflare_zone_setting` afectan a todos los hostnames de
  `cloudflare_zone_name`. Si la zona comparte otros servicios, revisa cada
  ajuste antes de aplicarlo. HSTS con `preload` obliga a que todos los
  subdominios servidos por HTTPS sean válidos; no lo actives si no puedes
  garantizarlo. Las reglas WAF, de rate limiting, de cabeceras y la asociación
  mTLS sí se limitan a `cloudflare_hostname`.

## Notas de seguridad

- `__COLMENA_GATEWAY_SECRET__` debe sustituirse desde un Secret de Kubernetes o
  un gestor de secretos. Nunca se versiona en claro.
- El listener `9443` es el único que expone `/admin/`; el listener público
  devuelve 404 para esa ruta.
- El bucket WORM no lo puede borrar ni root mientras la retención COMPLIANCE
  esté vigente. `terraform destroy` fallará por diseño.
- Las NetworkPolicy de Cilium son opcionales; se incluyen para bloquear el
  endpoint de metadata cloud desde los sandboxes.
